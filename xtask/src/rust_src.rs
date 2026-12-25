// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/rust_src.rs

//! Assembles an in-project sysroot under `target/seraph-toolchain/` so
//! `-Z build-std` can compile `std` with our `std::sys::seraph` overlay,
//! without touching the real rustup toolchain or rustup metadata.
//!
//! # Mechanism
//!
//! Cargo has no public way to redirect `-Z build-std` at an alternate
//! rust-src path. But `rustc --sysroot=<path>` does override the whole
//! sysroot, and build-std reads `<sysroot>/lib/rustlib/src/rust/library/`.
//! We therefore:
//!
//!   1. Materialise a mirror of the real toolchain at
//!      `target/seraph-toolchain/`, using symlinks for everything except
//!      the `lib/rustlib/src/rust/library/` tree, whose files are hard
//!      links to the real ones, or copies where a link fails (see § Why
//!      hard-link-mirror the library/ tree below).
//!   2. Apply the seraph overlay to the mirror's `library/` tree, each
//!      patched or added file written unlink-then-write so its hard link
//!      to the real file is broken first — no upstream rust-src is
//!      touched.
//!   3. Install the `seraph-wrapper-shim` native binary at
//!      `target/seraph-toolchain/bin/rustc` (and the same binary again
//!      as `bin/ws-clippy`). The shim dispatches on argv[0] basename,
//!      reads its config from `SERAPH_SHIM_*` env vars set by the
//!      caller, and execs the real rustc / clippy-driver with the
//!      right flags so every rustc invocation (including `rustc
//!      --print sysroot` which cargo uses internally) reports and
//!      uses our sysroot. The shim replaces the previous `#!/bin/sh`
//!      wrappers — a native binary works on every host without
//!      shebang interpretation, POSIX shell, or chmod.
//!   4. Callers route `cargo build` / `cargo clippy` through the
//!      mirror by calling `SeraphToolchain::apply_env(&mut cmd)`,
//!      which sets `RUSTC`, `RUSTC_WORKSPACE_WRAPPER`, the three
//!      `SERAPH_SHIM_*` config vars, `RUSTC_BOOTSTRAP=1`, Cargo's
//!      build directory (`target/seraph-build-1/`, [`BUILD_DIR`]), the
//!      lint arguments (`CLIPPY_ARGS`, [`CLIPPY_ARGS`]), and the digest of
//!      the sources of the workspace crates std depends on
//!      ([`STD_DEPS_DIGEST_VAR`]) in one go. No rustup-level state is modified;
//!      `target/seraph-toolchain/` is a pure build artifact under
//!      `target/`.
//!
//! # Invariants
//!
//!   * Idempotent — re-running a build is a no-op once the mirror exists
//!     and overlays are applied. Toolchain-version drift invalidates the
//!     mirror (a stamp file records the rustc version).
//!   * Self-contained — everything lives under `target/`. `cargo xtask
//!     clean` keeps the mirror; `cargo xtask clean --all` wipes it along
//!     with the rest of `target/` (acceptable — next build rebuilds it).
//!   * Minimum-surface overlay — anchor-match small inserts; each site
//!     carries a `// seraph-overlay:` marker for idempotency.
//!
//! # Why hard-link-mirror the library/ tree
//!
//! Cargo canonicalises source paths before invoking rustc (deterministic
//! caching). If `library/core/src/lib.rs` in the mirror is a symlink to
//! the real toolchain file, cargo resolves it back to the real path and
//! passes that to rustc — our overlay is bypassed. Hard links have the
//! same inode but distinct path entries: `realpath(3)` stops at the
//! mirror path. Both filesystems must be identical (verified at mirror
//! assembly time); our overlays apply to files by unlink-then-write so
//! the shared inode with the real toolchain is never mutated.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Context, Result, bail};

use crate::context::Context as BuildContext;
use crate::fs_compat::link_or_copy;
use crate::layers;
use crate::util::{require_tool, run_cmd, step};

/// Substring placed in every patched source file for idempotency
/// detection. Single marker per file suffices; atomic-per-file edits.
const MARKER: &str = "// seraph-overlay:";

/// Name of the toolchain mirror directory under `target/`.
const MIRROR_DIR: &str = "seraph-toolchain";

/// The stem of the name of [`BUILD_DIR`], which a build directory of every
/// format carries.
const BUILD_DIR_STEM: &str = "seraph-build";

/// The format of [`BUILD_DIR`]: the rules by which its units are judged
/// current, raised with every change of those rules. A unit compiled under
/// older rules can pass as current under newer ones, and nothing in the unit
/// tells it apart, so each format builds in a directory of its own, named for
/// it, which no xtask of another format writes into. Format 1 is the first
/// whose units of the workspace crates std depends on read
/// [`STD_DEPS_DIGEST_VAR`]; the builds before it used [`BUILD_DIR_STEM`]
/// alone, format 0 here.
const BUILD_DIR_FORMAT: u32 = 1;

/// Cargo's build directory under `target/` for the builds the mirror's
/// rustc compiles, [`BUILD_DIR_STEM`] and [`BUILD_DIR_FORMAT`]: their host
/// build scripts (`compiler_builtins`'s among them) are built from the
/// mirror's sources, and sharing `target/<profile>/build/` with the builds
/// from the toolchain's own sources would make each kind rebuild what the
/// other built.
pub(crate) const BUILD_DIR: &str = "seraph-build-1";

/// The environment variable that carries [`std_deps_digest`] to the units of
/// the workspace crates std depends on ([`STD_WORKSPACE_DEPS`]).
///
/// Cargo records no source file of a `-Z build-std` unit: it does not count
/// such a unit as local, and drops every path of its dep-info under the
/// package's root, so a change to a source of one of these crates would leave
/// its unit, std, and every `StdUser` crate as they were. Cargo records and
/// checks the environment variables a unit reads for every unit, though. Each
/// of these crates reads this variable under `rustc-dep-of-std`, which only
/// `-Z build-std` enables, and [`SeraphToolchain::apply_env`] sets it, so a
/// change to any of their files but Markdown, which no unit reads, changes its
/// value and rebuilds their units and every unit that depends on them.
const STD_DEPS_DIGEST_VAR: &str = "SERAPH_STD_DEPS_DIGEST";

/// The lint arguments `clippy-driver` reads from `CLIPPY_ARGS`: `-D warnings`,
/// split on `__CLIPPY_HACKERY__`, the encoding `cargo clippy` uses to forward
/// the arguments after its `--`.
///
/// [`SeraphToolchain::apply_env`] gives every cargo invocation through the
/// mirror this one value, the lint pass's, the build's and a `--skip-lints`
/// build's alike. `clippy-driver` records `CLIPPY_ARGS` as an input of each
/// unit it compiles, and the workspace crates `std` depends on are units both
/// the lint pass and the build compile; a value that differed between them
/// would make each rebuild those crates, `std`, and every `StdUser` crate
/// after the other. In the build, as in the lint pass, a `StdUser` crate's
/// clippy warning is an error.
pub(crate) const CLIPPY_ARGS: &str =
    "__CLIPPY_HACKERY__-D__CLIPPY_HACKERY__warnings__CLIPPY_HACKERY__";

/// Rustc-version stamp: invalidates the mirror if the underlying
/// toolchain changes (`rustc --version --verbose` output).
const VERSION_STAMP: &str = ".seraph-toolchain-stamp";

// ── Public entry point ────────────────────────────────────────────────────────

/// Paths and shim config callers route their cargo invocations
/// through for `StdUser` builds.
///
/// `rustc` and `ws_clippy` point at the installed shim under
/// `target/seraph-toolchain/bin/` (the same binary, installed under
/// two names, dispatched by argv[0] basename). `real_rustc`,
/// `real_clippy`, and `mirror_sysroot` are the absolute paths the
/// shim needs to do its job — exposed here so `apply_env` can wire
/// them into cargo's environment.
pub struct SeraphToolchain
{
    pub rustc: PathBuf,
    pub ws_clippy: PathBuf,
    real_rustc: PathBuf,
    real_clippy: PathBuf,
    mirror_sysroot: PathBuf,
    build_dir: PathBuf,
    std_deps_digest: String,
}

impl SeraphToolchain
{
    /// Set every env var the shim and cargo need to route a `StdUser`
    /// build through the seraph toolchain mirror: `RUSTC` and
    /// `RUSTC_WORKSPACE_WRAPPER` (mirror entry points), the three
    /// `SERAPH_SHIM_*` config vars (so the shim knows what to exec),
    /// `RUSTC_BOOTSTRAP=1`, `CARGO_BUILD_BUILD_DIR` ([`BUILD_DIR`]), where
    /// the final artifacts still land in `target/<triple>/<profile>/`,
    /// `CLIPPY_ARGS` ([`CLIPPY_ARGS`]), and the digest of the sources of the
    /// workspace crates std depends on ([`STD_DEPS_DIGEST_VAR`]).
    ///
    /// `RUSTC_BOOTSTRAP=1` unlocks the unstable features that
    /// `-Zbuild-std` and the std overlay's workspace deps
    /// (`process-abi`, `syscall`, `ipc`, `shmem`, `log`) require —
    /// `rustc_private` and the `rustc-dep-of-std` machinery. The
    /// `seraph` OS is recognised as a std target by an overlay on std's
    /// `build.rs` (see `apply_restricted_std_overlay`), so `std` is not
    /// `restricted_std`-gated and service/program sources carry no
    /// `#![feature(restricted_std)]` opt-in.
    pub fn apply_env(&self, cmd: &mut Command)
    {
        cmd.env("RUSTC", &self.rustc);
        cmd.env("RUSTC_WORKSPACE_WRAPPER", &self.ws_clippy);
        cmd.env("SERAPH_SHIM_REAL_RUSTC", &self.real_rustc);
        cmd.env("SERAPH_SHIM_REAL_CLIPPY", &self.real_clippy);
        cmd.env("SERAPH_SHIM_MIRROR_SYSROOT", &self.mirror_sysroot);
        cmd.env("RUSTC_BOOTSTRAP", "1");
        cmd.env("CARGO_BUILD_BUILD_DIR", &self.build_dir);
        cmd.env("CLIPPY_ARGS", CLIPPY_ARGS);
        cmd.env(STD_DEPS_DIGEST_VAR, &self.std_deps_digest);
    }
}

/// Ensure the seraph sysroot mirror exists under `target/` with
/// overlays applied and the wrapper shim installed, and return the
/// `SeraphToolchain` callers route their cargo invocations through.
pub fn ensure_seraph_toolchain(ctx: &BuildContext) -> Result<SeraphToolchain>
{
    let real = probe_real_sysroot().context("locating real rustc sysroot")?;
    let rust_src = real.join("lib/rustlib/src/rust");
    if !rust_src.exists()
    {
        bail!(
            "rust-src component not installed at {}; add \"rust-src\" to \
             components in rust-toolchain.toml or run \
             `rustup component add rust-src`",
            rust_src.display()
        );
    }

    let overlay_root = ctx.root.join("runtime").join("ruststd").join("src");
    if !overlay_root.exists()
    {
        bail!(
            "ruststd overlay directory not found at {}",
            overlay_root.display()
        );
    }

    let mirror = ctx.target_dir.join(MIRROR_DIR);
    ensure_mirror(&real, &mirror, &overlay_root, &ctx.root)
        .context("assembling seraph-toolchain mirror")?;
    apply_all_overlays(&mirror, &overlay_root).context("applying seraph overlays")?;
    let real_clippy = real.join("bin/clippy-driver");
    if !real_clippy.exists()
    {
        bail!(
            "clippy-driver not found at {}; add \"clippy\" to components \
             in rust-toolchain.toml or run `rustup component add clippy`",
            real_clippy.display()
        );
    }
    install_wrappers(ctx, &mirror).context("installing wrapper shim")?;

    let real_rustc = real
        .join("bin/rustc")
        .canonicalize()
        .context("canonicalising real rustc")?;
    let real_clippy = real_clippy
        .canonicalize()
        .context("canonicalising real clippy-driver")?;
    let mirror_sysroot = mirror
        .canonicalize()
        .context("canonicalising seraph mirror")?;
    let build_dir = ctx.target_dir.join(BUILD_DIR);
    remove_older_build_dirs(&ctx.target_dir)
        .context("removing the build directories of older formats")?;
    let std_deps_digest =
        std_deps_digest(&ctx.root).context("hashing the workspace crates std depends on")?;

    Ok(SeraphToolchain {
        rustc: mirror.join("bin/rustc"),
        ws_clippy: mirror.join("bin/ws-clippy"),
        real_rustc,
        real_clippy,
        mirror_sysroot,
        build_dir,
        std_deps_digest,
    })
}

/// The format of the build directory named `name`: 0 for [`BUILD_DIR_STEM`]
/// alone, `<n>` for `<stem>-<n>`, and `None` for any other name.
fn build_dir_format(name: &str) -> Option<u32>
{
    let rest = name.strip_prefix(BUILD_DIR_STEM)?;
    if rest.is_empty()
    {
        return Some(0);
    }
    let digits = rest.strip_prefix('-')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

/// Remove each build directory under `target_dir` of a format older than
/// [`BUILD_DIR_FORMAT`]: no build of this format reads it. One of a newer
/// format is kept, for the checkout's return to a commit of that format.
fn remove_older_build_dirs(target_dir: &Path) -> Result<()>
{
    let entries =
        fs::read_dir(target_dir).with_context(|| format!("reading {}", target_dir.display()))?;
    for entry in entries
    {
        let entry = entry.with_context(|| format!("reading {}", target_dir.display()))?;
        let older = entry
            .file_name()
            .to_str()
            .and_then(build_dir_format)
            .is_some_and(|format| format < BUILD_DIR_FORMAT);
        let path = entry.path();
        if older && path.is_dir()
        {
            step(&format!(
                "seraph-toolchain: removing {}, a build directory of an older format",
                path.display()
            ));
            fs::remove_dir_all(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

/// The SHA-512 digest, in hex, of every file of every crate of
/// [`STD_WORKSPACE_DEPS`] under `project_root`, Markdown aside: each crate's
/// path, then the names and contents of the files and directories under it
/// ([`feed_tree`]). A change to the content, the name, or the presence of any
/// of them changes it, whether or not the crate's compilation reads the file.
fn std_deps_digest(project_root: &Path) -> Result<String>
{
    let mut hasher = crypto::Sha512::new();
    for (_, rel, _) in STD_WORKSPACE_DEPS
    {
        feed_bytes(&mut |bytes| hasher.update(bytes), rel.as_bytes());
        feed_tree(&project_root.join(rel), &mut |bytes| hasher.update(bytes))?;
    }
    let mut hex = String::with_capacity(2 * crypto::sha512::DIGEST_LEN);
    for byte in hasher.finalize()
    {
        write!(hex, "{byte:02x}")?;
    }
    Ok(hex)
}

// ── Mirror assembly ───────────────────────────────────────────────────────────

/// Materialise `mirror` as a selective copy of `real`: everything is a
/// symlink to `real` except the `lib/rustlib/src/rust/library/` tree, whose
/// files are hard links to `real`'s (copies where a link fails), so the
/// overlays can replace them in the mirror alone.
///
/// Idempotent — a version-stamp file records the underlying rustc
/// identity plus the overlay content footprint; if it matches, the
/// mirror is left alone.
fn ensure_mirror(real: &Path, mirror: &Path, overlay_root: &Path, project_root: &Path)
-> Result<()>
{
    let want_stamp = compute_stamp(real, overlay_root, project_root)?;
    let stamp_path = mirror.join(VERSION_STAMP);
    if mirror.exists()
    {
        if let Ok(existing) = fs::read_to_string(&stamp_path)
            && existing.trim() == want_stamp
        {
            return Ok(()); // mirror up to date
        }
        // Stale mirror — scrap and rebuild. Safer than trying to patch.
        fs::remove_dir_all(mirror)
            .with_context(|| format!("removing stale mirror {}", mirror.display()))?;
    }

    step(&format!(
        "seraph-toolchain: assembling mirror at {}",
        mirror.display()
    ));
    fs::create_dir_all(mirror).with_context(|| format!("creating {}", mirror.display()))?;

    // Top-level + descent: symlink every sibling at each level, except
    // the path we're descending. We shadow down to
    // `lib/rustlib/src/rust/library/`.
    symlink_siblings_except(real, mirror, "lib")?;
    let lib_real = real.join("lib");
    let lib_mirror = mirror.join("lib");
    fs::create_dir_all(&lib_mirror)
        .with_context(|| format!("creating {}", lib_mirror.display()))?;
    symlink_siblings_except(&lib_real, &lib_mirror, "rustlib")?;

    let rustlib_real = lib_real.join("rustlib");
    let rustlib_mirror = lib_mirror.join("rustlib");
    fs::create_dir_all(&rustlib_mirror)
        .with_context(|| format!("creating {}", rustlib_mirror.display()))?;
    symlink_siblings_except(&rustlib_real, &rustlib_mirror, "src")?;

    let src_real = rustlib_real.join("src");
    let src_mirror = rustlib_mirror.join("src");
    fs::create_dir_all(&src_mirror)
        .with_context(|| format!("creating {}", src_mirror.display()))?;
    symlink_siblings_except(&src_real, &src_mirror, "rust")?;

    let rust_real = src_real.join("rust");
    let rust_mirror = src_mirror.join("rust");
    fs::create_dir_all(&rust_mirror)
        .with_context(|| format!("creating {}", rust_mirror.display()))?;
    symlink_siblings_except(&rust_real, &rust_mirror, "library")?;

    // Hard-link-mirror the library/ tree. Cargo canonicalises source
    // paths, so a symlinked `library/core/src/lib.rs` resolves back to
    // the real toolchain and bypasses the overlay. Hard links share the
    // inode but keep the mirror path as realpath's fixed point.
    let library_real = rust_real.join("library");
    let library_mirror = rust_mirror.join("library");
    hard_link_tree(&library_real, &library_mirror).context("hard-linking library/ subtree")?;

    fs::write(&stamp_path, format!("{want_stamp}\n"))
        .with_context(|| format!("writing {}", stamp_path.display()))?;
    Ok(())
}

/// For every direct-child entry in `real` whose name differs from
/// `skip`, materialise it in `mirror` via the cheapest mechanism the
/// host supports (symlink on Unix/macOS, falls back to hard-link or
/// copy on Windows via `fs_compat::link_or_copy`). Idempotent:
/// entries already present are left alone.
fn symlink_siblings_except(real: &Path, mirror: &Path, skip: &str) -> Result<()>
{
    for entry in fs::read_dir(real).with_context(|| format!("reading {}", real.display()))?
    {
        let entry = entry?;
        let entry_name = entry.file_name();
        if entry_name == skip
        {
            continue;
        }
        let dst = mirror.join(&entry_name);
        if dst.symlink_metadata().is_ok()
        {
            continue;
        }
        link_or_copy(&entry.path(), &dst).with_context(|| {
            format!(
                "materialising {} -> {}",
                dst.display(),
                entry.path().display()
            )
        })?;
    }
    Ok(())
}

/// Recursively mirror `src` -> `dst` using mkdir for directories and
/// hard links for regular files. Symlinks encountered within `src` are
/// re-created as symlinks in the mirror with the same target.
fn hard_link_tree(src: &Path, dst: &Path) -> Result<()>
{
    fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let dst_path = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_dir()
        {
            hard_link_tree(&path, &dst_path)?;
        }
        else if ft.is_symlink()
        {
            // Symlinks inside library/ are vanishingly rare in the
            // shipped rust-src today but are not formally forbidden.
            // Files inside library/ MUST NOT appear as symlinks to
            // upstream (cargo canonicalises source paths and would
            // bypass the overlay) so we resolve and physically copy
            // the linked content into the mirror — the same
            // invariant the regular-file branch enforces. Hard-link
            // is the natural choice but the symlink target may live
            // on a different filesystem; fall through to copy if so.
            if dst_path.symlink_metadata().is_err()
            {
                let target = fs::canonicalize(&path)
                    .with_context(|| format!("resolving library/ symlink {}", path.display()))?;
                if fs::hard_link(&target, &dst_path).is_err()
                {
                    fs::copy(&target, &dst_path).with_context(|| {
                        format!(
                            "copying library/ symlink target {} -> {}",
                            target.display(),
                            dst_path.display()
                        )
                    })?;
                }
            }
        }
        else
        {
            // Hard link the file. If a destination already exists,
            // see whether we can detect (on Unix) that it already
            // shares our inode; otherwise replace to refresh. Cargo
            // canonicalises source paths and bypasses overlays
            // through symlinks, so files inside library/ MUST be
            // hard-linked or physically copied — never symlinked.
            if let Ok(_dst_meta) = dst_path.symlink_metadata()
            {
                if same_inode(&path, &dst_path)
                {
                    continue;
                }
                fs::remove_file(&dst_path)
                    .with_context(|| format!("removing stale {}", dst_path.display()))?;
            }
            // Hard link first (cheap, no copy). On Windows we may
            // fall back to a physical `fs::copy` if the file systems
            // don't support hard links across the mirror tree —
            // semantically equivalent for cargo. Symlinks are
            // forbidden here per the module's "Why hard-link-mirror
            // the library/ tree" section.
            if fs::hard_link(&path, &dst_path).is_err()
            {
                fs::copy(&path, &dst_path).with_context(|| {
                    format!("copying {} -> {}", path.display(), dst_path.display())
                })?;
            }
        }
    }
    Ok(())
}

/// Returns true when `a` and `b` are known to share a hard-link inode
/// (only computable on Unix; conservatively returns false elsewhere
/// so the caller does a refresh).
#[cfg(unix)]
fn same_inode(a: &Path, b: &Path) -> bool
{
    use std::os::unix::fs::MetadataExt;
    match (a.symlink_metadata(), b.symlink_metadata())
    {
        (Ok(ma), Ok(mb)) => ma.ino() == mb.ino() && ma.dev() == mb.dev(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_inode(_a: &Path, _b: &Path) -> bool
{
    false
}

/// Identity string for the mirror. Combines the underlying rustc version
/// with a content fingerprint for the overlay sources (`runtime/ruststd/src/`,
/// Markdown aside, [`feed_tree`]) and the patch logic
/// (`xtask/src/rust_src.rs`). Any change to those invalidates the mirror,
/// triggering a clean rebuild.
fn compute_stamp(real: &Path, overlay_root: &Path, project_root: &Path) -> Result<String>
{
    let rustc = real.join("bin/rustc");
    let out = Command::new(&rustc)
        .args(["--version", "--verbose"])
        .output()
        .with_context(|| format!("invoking {}", rustc.display()))?;
    if !out.status.success()
    {
        bail!(
            "rustc --version --verbose failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let rustc_ident = String::from_utf8(out.stdout)
        .context("rustc version output not UTF-8")?
        .trim()
        .to_owned();

    let overlay_hash = hash_dir_content(overlay_root)?;
    let patch_logic_path = project_root.join("xtask/src/rust_src.rs");
    let patch_logic_hash = hash_file(&patch_logic_path)?;

    Ok(format!(
        "{rustc_ident}\noverlay: {overlay_hash:016x}\npatch-logic: {patch_logic_hash:016x}"
    ))
}

/// 64-bit FNV-1a over every file and directory under `root`
/// ([`feed_tree`]). Used as a cheap content fingerprint.
fn hash_dir_content(root: &Path) -> Result<u64>
{
    let mut state = FNV_OFFSET;
    feed_tree(root, &mut |bytes| {
        for b in bytes
        {
            fnv_mix(&mut state, *b);
        }
    })?;
    Ok(state)
}

/// Feed `bytes` to `feed` after their length, so that no two different
/// sequences of fed items make one stream.
fn feed_bytes(feed: &mut dyn FnMut(&[u8]), bytes: &[u8])
{
    feed(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    feed(bytes);
}

/// Feed every entry under `dir` to `feed`, in the lexicographic order of
/// their names: a byte for its kind and its name, then a file's content, a
/// symbolic link's target and the content of the file it resolves to, if any,
/// or a directory's entries and an end byte. So a change to the content, the
/// name or the presence of any of them changes what is fed.
///
/// A Markdown file, or a link named as one ([`layers::is_markdown`]), is
/// left out: no unit reads it, so a change to it alone owes no build job (the
/// cells, and the build carry's key, leave it out by the same rule), and a
/// hash that saw it would make the units that record the hash differ from the
/// carried ones after a merge that saved no carry entry.
fn feed_tree(dir: &Path, feed: &mut dyn FnMut(&[u8])) -> Result<()>
{
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::io::Result<_>>()
        .with_context(|| format!("reading entries of {}", dir.display()))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries
    {
        let path = entry.path();
        let ft = entry
            .file_type()
            .with_context(|| format!("reading the type of {}", path.display()))?;
        if !ft.is_dir() && layers::is_markdown(&path)
        {
            continue;
        }
        let read =
            |path: &Path| fs::read(path).with_context(|| format!("hashing {}", path.display()));
        if ft.is_dir()
        {
            feed(b"d");
            feed_bytes(feed, entry.file_name().as_encoded_bytes());
            feed_tree(&path, feed)?;
            feed(b"e");
        }
        else if ft.is_symlink()
        {
            feed(b"l");
            feed_bytes(feed, entry.file_name().as_encoded_bytes());
            let target =
                fs::read_link(&path).with_context(|| format!("reading {}", path.display()))?;
            feed_bytes(feed, target.as_os_str().as_encoded_bytes());
            if path.is_file()
            {
                feed_bytes(feed, &read(&path)?);
            }
        }
        else
        {
            feed(b"f");
            feed_bytes(feed, entry.file_name().as_encoded_bytes());
            feed_bytes(feed, &read(&path)?);
        }
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<u64>
{
    let bytes = fs::read(path).with_context(|| format!("hashing {}", path.display()))?;
    let mut state = FNV_OFFSET;
    for b in &bytes
    {
        fnv_mix(&mut state, *b);
    }
    Ok(state)
}

// FNV-1a 64-bit constants.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv_mix(state: &mut u64, byte: u8)
{
    *state ^= u64::from(byte);
    *state = state.wrapping_mul(FNV_PRIME);
}

// ── Wrapper-shim installation ────────────────────────────────────────────────

/// Name of the shim crate inside the workspace. Built once per
/// `ensure_seraph_toolchain` call; cargo will no-op when nothing
/// changed.
const SHIM_PACKAGE: &str = "seraph-wrapper-shim";

/// Wrapper-binary names installed in `mirror/bin/`. The shim
/// dispatches by argv[0] basename, so both names point at the same
/// physical binary.
const WRAPPER_NAMES: &[&str] = &["rustc", "ws-clippy"];

/// Build the `seraph-wrapper-shim` crate once for the host triple
/// (no-op when nothing changed), then install its binary into
/// `mirror/bin/` under both wrapper names.
///
/// The previous implementation wrote `#!/bin/sh` heredoc scripts and
/// `chmod +x`'d them — both Unix-only mechanisms. The shim binary
/// works on every host with a native executable format. Wrapper
/// behavior is parameterised via the `SERAPH_SHIM_*` env vars that
/// `SeraphToolchain::apply_env` sets before invoking cargo.
fn install_wrappers(ctx: &BuildContext, mirror: &Path) -> Result<()>
{
    let bin_dir = mirror.join("bin");
    materialise_bin_dir(&bin_dir).context("materialising mirror bin/")?;

    let shim_binary = build_shim_binary(ctx)?;
    for &name in WRAPPER_NAMES
    {
        let dst = bin_dir.join(install_name_for(name));
        if dst.symlink_metadata().is_ok()
        {
            fs::remove_file(&dst).with_context(|| format!("removing {}", dst.display()))?;
        }
        // Copy outright — hard-linking would let the shim binary's
        // mode bits / atime tracking diverge across the two install
        // names, and dir-symlinking is not what we want here.
        fs::copy(&shim_binary, &dst).with_context(|| {
            format!(
                "installing wrapper shim {} -> {}",
                shim_binary.display(),
                dst.display()
            )
        })?;
    }
    step(&format!(
        "seraph-toolchain: installed wrapper shim into {}",
        bin_dir.display()
    ));
    Ok(())
}

/// The shim's install name for the fuzz build's `RUSTC_WORKSPACE_WRAPPER`.
pub const SANCOV_WRAPPER: &str = "sancov-rustc";

/// The shim's install name for the riscv64 kernel build's `RUSTC_WRAPPER`.
pub const SHADOW_STACK_WRAPPER: &str = "shadow-stack-rustc";

/// Build the `seraph-wrapper-shim` crate (a no-op when nothing changed) and
/// install it as `name`, [`SANCOV_WRAPPER`] or [`SHADOW_STACK_WRAPPER`], in
/// `target/xtask/<dir>/`; return the installed path. Neither mode needs a
/// toolchain mirror: cargo passes the wrapper the rustc it runs.
pub fn install_rustc_wrapper(ctx: &BuildContext, dir: &str, name: &str) -> Result<PathBuf>
{
    let dir = ctx.target_dir.join("xtask").join(dir);
    let shim_binary = build_shim_binary(ctx)?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let dst = dir.join(install_name_for(name));
    if dst.symlink_metadata().is_ok()
    {
        fs::remove_file(&dst).with_context(|| format!("removing {}", dst.display()))?;
    }
    fs::copy(&shim_binary, &dst).with_context(|| {
        format!(
            "installing wrapper shim {} -> {}",
            shim_binary.display(),
            dst.display()
        )
    })?;
    Ok(dst)
}

/// Cargo builds shims into `target/release/<name><EXE>`. Encode the
/// per-host exe suffix here so the path lookup is portable.
fn install_name_for(name: &str) -> String
{
    if std::env::consts::EXE_SUFFIX.is_empty()
    {
        name.to_owned()
    }
    else
    {
        format!("{name}{}", std::env::consts::EXE_SUFFIX)
    }
}

/// The shim's `cargo build --release -p seraph-wrapper-shim`, run in `root`
/// with [`crate::util::CI_CARGO_ENV`], as every cargo command of
/// `cargo xtask build` is.
fn shim_build_command(cargo: &Path, root: &Path) -> Command
{
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root).envs(crate::util::CI_CARGO_ENV).args([
        "build",
        "--release",
        "-p",
        SHIM_PACKAGE,
    ]);
    cmd
}

/// `cargo build --release -p seraph-wrapper-shim`. Returns the path
/// to the produced binary. cargo is a no-op when nothing changed.
fn build_shim_binary(ctx: &BuildContext) -> Result<PathBuf>
{
    let cargo = require_tool("cargo")?;
    run_cmd(&mut shim_build_command(&cargo, &ctx.root)).context("building seraph-wrapper-shim")?;

    let mut binary = ctx.target_dir.join("release");
    binary.push(format!(
        "{SHIM_PACKAGE}{suffix}",
        suffix = std::env::consts::EXE_SUFFIX,
    ));
    if !binary.is_file()
    {
        bail!(
            "expected seraph-wrapper-shim binary at {} after build",
            binary.display()
        );
    }
    Ok(binary)
}

/// If `bin_dir` is currently a symlink to the real toolchain's
/// `bin/`, replace it with a real directory and populate it with
/// mirror entries for every binary in the real `bin/` (so cargo's
/// `rustc --print sysroot` path-resolution still finds the rest of
/// the toolchain). If already a real directory, leave it alone.
fn materialise_bin_dir(bin_dir: &Path) -> Result<()>
{
    let is_symlink = bin_dir
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink());
    if !is_symlink
    {
        return Ok(());
    }

    let real_bin = bin_dir
        .canonicalize()
        .with_context(|| format!("canonicalising {}", bin_dir.display()))?;
    fs::remove_file(bin_dir).with_context(|| format!("removing {}", bin_dir.display()))?;
    fs::create_dir_all(bin_dir).with_context(|| format!("creating {}", bin_dir.display()))?;
    for entry in
        fs::read_dir(&real_bin).with_context(|| format!("reading {}", real_bin.display()))?
    {
        let entry = entry?;
        let dst = bin_dir.join(entry.file_name());
        if dst.symlink_metadata().is_ok()
        {
            continue;
        }
        link_or_copy(&entry.path(), &dst).with_context(|| {
            format!(
                "materialising {} -> {}",
                dst.display(),
                entry.path().display()
            )
        })?;
    }
    Ok(())
}

// ── Overlays ──────────────────────────────────────────────────────────────────

fn apply_all_overlays(mirror: &Path, overlay_root: &Path) -> Result<()>
{
    let rust_src = mirror.join("lib/rustlib/src/rust");
    // overlay_root = <project_root>/runtime/ruststd/src — walk up 3 levels.
    let project_root = overlay_root
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .context("deriving project root from overlay_root")?;
    apply_sys_reserve_decl_overlay(&rust_src).context("sys/mod.rs reserve declaration overlay")?;
    apply_std_cargo_deps_overlay(&rust_src, project_root).context("std Cargo.toml deps overlay")?;
    apply_restricted_std_overlay(&rust_src).context("restricted_std OS-recognition overlay")?;
    apply_alloc_overlay(&rust_src, overlay_root).context("alloc overlay")?;
    apply_reserve_overlay(&rust_src, overlay_root).context("reserve overlay")?;
    apply_io_error_overlay(&rust_src).context("io/error overlay")?;
    apply_random_overlay(&rust_src, overlay_root).context("random overlay")?;
    apply_thread_local_overlay(&rust_src).context("thread_local overlay")?;
    apply_stdio_overlay(&rust_src, overlay_root).context("stdio overlay")?;
    apply_exit_overlay(&rust_src).context("exit overlay")?;
    apply_os_overlay(&rust_src, overlay_root).context("os overlay")?;
    apply_thread_overlay(&rust_src, overlay_root).context("thread overlay")?;
    apply_sync_mutex_overlay(&rust_src, overlay_root).context("sync/mutex overlay")?;
    apply_sync_rwlock_overlay(&rust_src, overlay_root).context("sync/rwlock overlay")?;
    apply_sync_once_overlay(&rust_src, overlay_root).context("sync/once overlay")?;
    apply_sync_condvar_overlay(&rust_src, overlay_root).context("sync/condvar overlay")?;
    apply_sync_thread_parking_overlay(&rust_src, overlay_root)
        .context("sync/thread_parking overlay")?;
    apply_time_overlay(&rust_src, overlay_root).context("time overlay")?;
    apply_args_overlay(&rust_src, overlay_root).context("args overlay")?;
    apply_env_overlay(&rust_src, overlay_root).context("env overlay")?;
    apply_paths_overlay(&rust_src).context("sys/paths overlay")?;
    apply_process_overlay(&rust_src, overlay_root).context("process overlay")?;
    apply_pipe_overlay(&rust_src, overlay_root).context("pipe overlay")?;
    apply_fs_overlay(&rust_src, overlay_root).context("fs overlay")?;
    Ok(())
}

/// The workspace crates std depends on when built for seraph: the dependency
/// name, its path under the project root, and its package name when that
/// differs from the dependency name (written as the `package` key of its
/// `library/std/Cargo.toml` line).
const STD_WORKSPACE_DEPS: [(&str, &str, Option<&str>); 15] = [
    ("syscall-abi", "abi/syscall", None),
    ("syscall", "shared/syscall", None),
    ("ipc", "shared/ipc", None),
    ("log", "shared/log", None),
    ("process-abi", "abi/process-abi", None),
    ("process-layout", "shared/process-layout", None),
    ("shmem", "shared/shmem", None),
    ("namespace-protocol", "shared/namespace-protocol", None),
    ("registry-client", "shared/registry-client", None),
    (
        "argv-env",
        "runtime/ruststd/argv-env",
        Some("ruststd-argv-env"),
    ),
    (
        "death-queues",
        "runtime/ruststd/death-queues",
        Some("ruststd-death-queues"),
    ),
    (
        "fs-sessions",
        "runtime/ruststd/fs-sessions",
        Some("ruststd-fs-sessions"),
    ),
    (
        "heap-fit",
        "runtime/ruststd/heap-fit",
        Some("ruststd-heap-fit"),
    ),
    (
        "pool-funding",
        "runtime/ruststd/pool-funding",
        Some("ruststd-pool-funding"),
    ),
    (
        "spin-wait",
        "runtime/ruststd/spin-wait",
        Some("ruststd-spin-wait"),
    ),
];

/// The package names of the workspace crates std depends on when built for
/// seraph ([`STD_WORKSPACE_DEPS`]).
///
/// Lints are capped on every crate a `-Z build-std` build compiles as a
/// dependency of std, so the `StdUser` lint pass checks each of these as a
/// workspace member as well: a crate no workspace member depends on is
/// checked nowhere else.
pub(crate) fn std_workspace_packages() -> impl Iterator<Item = &'static str>
{
    STD_WORKSPACE_DEPS
        .iter()
        .map(|(name, _, package)| package.unwrap_or(name))
}

/// Add target-conditional path dependencies on the workspace crates
/// [`STD_WORKSPACE_DEPS`] names to `library/std/Cargo.toml` when building for
/// seraph. Mirrors the hermit-abi / fortanix-sgx-abi pattern — std calls
/// into the ABI crate directly, eliminating duplicated `asm!` syscall
/// wrappers inside the overlay.
fn apply_std_cargo_deps_overlay(rust_src: &Path, project_root: &Path) -> Result<()>
{
    let cargo_toml = rust_src.join("library/std/Cargo.toml");
    let mut block = String::from(
        "\n\
         # seraph-overlay: workspace ABI crates as std deps.\n\
         # Mirrors hermit-abi / fortanix-sgx-abi pattern. Absolute paths are\n\
         # baked here because the mirror lives under target/ and this file\n\
         # is hard-linked on assembly — relative paths would point the wrong\n\
         # way. Regenerated whenever the mirror's content stamp changes.\n\
         [target.'cfg(target_os = \"seraph\")'.dependencies]\n",
    );
    for (name, rel, package) in STD_WORKSPACE_DEPS
    {
        let path = project_root
            .join(rel)
            .canonicalize()
            .with_context(|| format!("canonicalising {rel}"))?;
        let package = package.map_or_else(String::new, |p| format!(", package = \"{p}\""));
        writeln!(
            block,
            "{name} = {{ path = \"{}\"{package}, features = [\"rustc-dep-of-std\"] }}",
            path.display()
        )?;
    }

    let text = fs::read_to_string(&cargo_toml)
        .with_context(|| format!("reading {}", cargo_toml.display()))?;
    // Cargo.toml uses `#` comments, not `//`; MARKER was tuned for Rust
    // sources. Match the comment-stripped marker body instead. If the
    // marker is present but a known dep line is missing (added in a
    // later overlay revision), strip the old block and re-apply.
    let marker = "seraph-overlay: workspace ABI crates";
    let has_every_dep = STD_WORKSPACE_DEPS
        .iter()
        .all(|(name, _, _)| text.contains(&format!("{name} = {{ path")));
    if text.contains(marker) && has_every_dep
    {
        return Ok(());
    }
    let patched = if let Some((before_marker, _)) = text.split_once(marker)
    {
        // Old block present but stale — locate the start of the comment
        // line that contains the marker (one '\n' before the marker, or
        // the file head) and truncate from there. The block extends to
        // EOF in our format.
        let mut head = String::from(before_marker.trim_end_matches(|c| c != '\n'));
        head.push_str(&block);
        head
    }
    else
    {
        text + &block
    };
    write_new_file(&cargo_toml, &patched)?;
    step(&format!(
        "seraph-toolchain: patched {}",
        cargo_toml.display()
    ));
    Ok(())
}

/// Add `target_os = "seraph"` to the recognised-OS list in std's
/// `build.rs`, alongside `hermit`/`redox` and the other tier-3 std
/// targets. Seraph ships a complete `std::sys::seraph` backend (the
/// overlays in this module), so `std` is built `#![stable]` rather than
/// `restricted_std`-gated, and downstream bins consume it with no
/// `#![feature(restricted_std)]` opt-in.
fn apply_restricted_std_overlay(rust_src: &Path) -> Result<()>
{
    let build_rs = rust_src.join("library/std/build.rs");
    patch_file(
        &build_rs,
        "std/build.rs",
        "        || target_os == \"vexos\"\n",
        "        || target_os == \"vexos\"\n        // seraph-overlay: seraph ships a full std::sys backend; treat it as a recognised std OS\n        || target_os == \"seraph\"\n",
    )
}

/// Declare the seraph-only `pub(crate) mod reserve;` (the page-reservation
/// allocator) in `sys/mod.rs`, beside upstream's `pub mod alloc;`, through
/// which `std::os::seraph` reaches the seraph PAL's public helpers.
fn apply_sys_reserve_decl_overlay(rust_src: &Path) -> Result<()>
{
    let mod_rs = rust_src.join("library/std/src/sys/mod.rs");
    patch_file(
        &mod_rs,
        "sys/mod.rs",
        "pub mod alloc;\n",
        "pub mod alloc;\n\
         // seraph-overlay: page-reservation allocator (seraph-only)\n\
         #[cfg(target_os = \"seraph\")]\n\
         pub(crate) mod reserve;\n",
    )
}

fn apply_alloc_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let alloc_dir = rust_src.join("library/std/src/sys/alloc");
    let mod_rs = alloc_dir.join("mod.rs");
    let seraph_rs_dst = alloc_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/alloc/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "alloc/seraph.rs")?;

    patch_file(
        &mod_rs,
        "alloc/mod.rs",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        use zkvm as imp;\n    }\n",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        use zkvm as imp;\n    }\n    \
         // seraph-overlay: seraph alloc (pub(crate) so os::seraph can reach it)\n    \
         target_os = \"seraph\" => {\n        pub(crate) mod seraph;\n        \
         use seraph as imp;\n    }\n",
    )
}

/// Install the seraph-only page-reservation allocator at
/// `library/std/src/sys/reserve.rs`. The module declaration lives in
/// `sys/mod.rs` (added by `apply_sys_reserve_decl_overlay`); this overlay
/// supplies the implementation. The overlay source is kept under the
/// conventional `sys/reserve/seraph.rs` name in the project tree even
/// though the toolchain destination is a single `reserve.rs` file —
/// `reserve` exists only on seraph, so a per-target `seraph.rs` would
/// be redundant.
fn apply_reserve_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dst = rust_src.join("library/std/src/sys/reserve.rs");
    let src = overlay_root.join("sys/reserve/seraph.rs");
    write_if_changed(&src, &dst, "sys/reserve.rs")
}

fn apply_io_error_overlay(rust_src: &Path) -> Result<()>
{
    let mod_rs = rust_src.join("library/std/src/sys/io/error/mod.rs");
    patch_file(
        &mod_rs,
        "io/error/mod.rs",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::*;\n    }\n",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::*;\n    }\n    \
         // seraph-overlay: seraph io errors via generic\n    \
         target_os = \"seraph\" => {\n        mod generic;\n        \
         pub use generic::*;\n    }\n",
    )
}

fn apply_random_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let random_dir = rust_src.join("library/std/src/sys/random");
    let mod_rs = random_dir.join("mod.rs");
    let seraph_rs_dst = random_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/random/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sys/random/seraph.rs")?;

    let orig =
        fs::read_to_string(&mod_rs).with_context(|| format!("reading {}", mod_rs.display()))?;
    if !orig.contains(MARKER)
    {
        patch_random_mod(&mod_rs, &orig)?;
    }
    apply_hash_keys_overlay(rust_src)
}

/// Route `sys/random` to seraph's module, which exports the key cell and its
/// reseed beside `fill_bytes`.
fn patch_random_mod(mod_rs: &Path, orig: &str) -> Result<()>
{
    let a1 = "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::fill_bytes;\n    }\n";
    let a1r = "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::fill_bytes;\n    }\n    \
               // seraph-overlay: seraph random via SYS_GETRANDOM (see sys/random/seraph.rs)\n    \
               target_os = \"seraph\" => {\n        mod seraph;\n        \
               pub use seraph::{HASHMAP_KEYS, fill_bytes, hashmap_random_keys, reseed_hashmap_keys};\n    }\n";

    let a2 = ")))]\npub fn hashmap_random_keys()";
    let a2r = "    target_os = \"seraph\",\n)))]\npub fn hashmap_random_keys()";

    if !orig.contains(a1) || !orig.contains(a2)
    {
        bail!(
            "random/mod.rs anchors not found — upstream layout changed at {}",
            mod_rs.display()
        );
    }
    let patched = orig.replace(a1, a1r).replace(a2, a2r);
    write_new_file(mod_rs, &patched)?;
    step(&format!("seraph-toolchain: patched {}", mod_rs.display()));
    Ok(())
}

/// Make `RandomState`'s per-thread key cell seraph's `HASHMAP_KEYS`, which
/// the restore entry draws again (`reseed_hashmap_keys`), so maps the
/// restores of one checkpoint create take distinct keys. The file carries its
/// own marker, so a run stopped after `sys/random/mod.rs` was patched still
/// patches it on the next build.
fn apply_hash_keys_overlay(rust_src: &Path) -> Result<()>
{
    let random_rs = rust_src.join("library/std/src/hash/random.rs");
    let text = fs::read_to_string(&random_rs)
        .with_context(|| format!("reading {}", random_rs.display()))?;
    if text.contains(MARKER)
    {
        return Ok(());
    }
    let k1 = "use crate::cell::Cell;\n";
    let k1r = "#[cfg(not(target_os = \"seraph\"))]\nuse crate::cell::Cell;\n";
    let k2 = "use crate::sys::random::hashmap_random_keys;\n";
    let k2r = "#[cfg(not(target_os = \"seraph\"))]\nuse crate::sys::random::hashmap_random_keys;\n";
    let k3 = "        thread_local!(static KEYS: Cell<(u64, u64)> = {\n            \
              Cell::new(hashmap_random_keys())\n        });\n";
    let k3r = "        // seraph-overlay: the key cell the restore entry draws again\n        \
               #[cfg(target_os = \"seraph\")]\n        \
               use crate::sys::random::HASHMAP_KEYS as KEYS;\n        \
               #[cfg(not(target_os = \"seraph\"))]\n        \
               thread_local!(static KEYS: Cell<(u64, u64)> = {\n            \
               Cell::new(hashmap_random_keys())\n        });\n";
    if !text.contains(k1) || !text.contains(k2) || !text.contains(k3)
    {
        bail!(
            "hash/random.rs anchors not found — upstream layout changed at {}",
            random_rs.display()
        );
    }
    let patched = text
        .replacen(k1, k1r, 1)
        .replacen(k2, k2r, 1)
        .replacen(k3, k3r, 1);
    write_new_file(&random_rs, &patched)?;
    step(&format!(
        "seraph-toolchain: patched {}",
        random_rs.display()
    ));
    Ok(())
}

/// Route `std::sys::args` through a seraph module that reads argv from
/// the read-only `ProcessInfo` page. See
/// `runtime/ruststd/src/sys/args/seraph.rs` for the backing.
fn apply_args_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let args_dir = rust_src.join("library/std/src/sys/args");
    let mod_rs = args_dir.join("mod.rs");
    let seraph_rs_dst = args_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/args/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sys/args/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sys/args/mod.rs",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::*;\n    }\n",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::*;\n    }\n    \
         // seraph-overlay: argv via ProcessInfo page (populated by procmgr at spawn)\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::*;\n    }\n",
    )
}

/// Route `std::sys::process` through a seraph module that implements
/// `Command::spawn` via procmgr `CREATE_FROM_FILE` plus death notifications
/// bound to the child's main thread. See `runtime/ruststd/src/sys/process/seraph.rs`.
fn apply_process_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let process_dir = rust_src.join("library/std/src/sys/process");
    let mod_rs = process_dir.join("mod.rs");
    let seraph_rs_dst = process_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/process/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sys/process/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sys/process/mod.rs",
        "    target_os = \"motor\" => {\n        mod motor;\n        use motor as imp;\n    }\n",
        "    target_os = \"motor\" => {\n        mod motor;\n        use motor as imp;\n    }\n    \
         // seraph-overlay: std::process::Command via procmgr CREATE_FROM_FILE + EventQueue\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         use seraph as imp;\n    }\n",
    )
}

/// Route `std::sys::env` through a seraph module that owns a process-global
/// `Mutex<BTreeMap<OsString, OsString>>`. See `runtime/ruststd/src/sys/env/seraph.rs`.
fn apply_env_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let env_dir = rust_src.join("library/std/src/sys/env");
    let mod_rs = env_dir.join("mod.rs");
    let seraph_rs_dst = env_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/env/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sys/env/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sys/env/mod.rs",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::*;\n    }\n",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::*;\n    }\n    \
         // seraph-overlay: env via process-global Mutex<BTreeMap>\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::*;\n    }\n",
    )
}

/// Route `std::env::current_dir`, `std::env::set_current_dir` and
/// `std::env::current_exe` through the seraph env-imp module on seraph.
/// Upstream dispatches them to `sys::paths::{getcwd, chdir, current_exe}`,
/// whose fallback arm returns `Unsupported`. A seraph arm in
/// `sys/paths/mod.rs` takes those three from `crate::sys::env::seraph`, which
/// bridges to the cap-native cwd surface in `crate::os::seraph` and reads the
/// executable's name from `ProcessInfo`, and the rest of the paths surface
/// from upstream's `unsupported` module.
fn apply_paths_overlay(rust_src: &Path) -> Result<()>
{
    let mod_rs = rust_src.join("library/std/src/sys/paths/mod.rs");
    patch_file(
        &mod_rs,
        "sys/paths/mod.rs",
        "    target_os = \"windows\" => {\n        mod windows;\n        use windows as imp;\n    }\n",
        "    target_os = \"windows\" => {\n        mod windows;\n        use windows as imp;\n    }\n    \
         // seraph-overlay: cwd and current_exe through sys::env::seraph\n    \
         target_os = \"seraph\" => {\n        \
         #[expect(dead_code)]\n        \
         mod unsupported;\n        \
         mod imp {\n            \
         pub use crate::sys::env::{chdir, current_exe, getcwd};\n            \
         pub use super::unsupported::{\n                \
         JoinPathsError, SplitPaths, SplitPathsRef, home_dir, join_paths, split_paths,\n                \
         split_paths_ref, temp_dir,\n            \
         };\n        \
         }\n    \
         }\n",
    )
}

fn apply_stdio_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let stdio_dir = rust_src.join("library/std/src/sys/stdio");
    let mod_rs = stdio_dir.join("mod.rs");
    let seraph_rs_dst = stdio_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/stdio/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "stdio/seraph.rs")?;

    patch_file(
        &mod_rs,
        "stdio/mod.rs",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::*;\n    }\n",
        "    target_os = \"zkvm\" => {\n        mod zkvm;\n        pub use zkvm::*;\n    }\n    \
         // seraph-overlay: seraph stdio via log endpoint (pub(crate) so os::seraph can reach log_init)\n    \
         target_os = \"seraph\" => {\n        pub(crate) mod seraph;\n        \
         pub use seraph::*;\n    }\n",
    )
}

/// Patch `library/std/src/sys/exit.rs` to route `exit(code)` through
/// `syscall::process_exit(code)` on seraph, so `std::process::exit` terminates
/// the process and carries the code (via the kernel exit-reason encoding)
/// instead of trapping via `intrinsics::abort()` (the unsupported-fallback
/// behaviour). Sends `FS_CLOSE` for every open `File` first, so the fs driver
/// drops their opens, then closes stdio pipes so any parent blocked on a
/// `read_to_end` / `write` observes EOF / `BrokenPipe` instead of hanging.
fn apply_exit_overlay(rust_src: &Path) -> Result<()>
{
    let exit_rs = rust_src.join("library/std/src/sys/exit.rs");
    patch_file(
        &exit_rs,
        "sys/exit.rs",
        "        target_os = \"xous\" => crate::os::xous::ffi::exit(code as u32),\n",
        "        target_os = \"xous\" => crate::os::xous::ffi::exit(code as u32),\n        \
         // seraph-overlay: exit the process via SYS_ASPACE_EXIT, forwarding the code\n        \
         target_os = \"seraph\" => {\n            \
         crate::sys::fs::close_open_files();\n            \
         crate::sys::stdio::seraph::close_all();\n            \
         syscall::process_exit(code as u32)\n        }\n",
    )
}

fn apply_os_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let os_dir = rust_src.join("library/std/src/os");
    let mod_rs = os_dir.join("mod.rs");
    let seraph_rs_dst = os_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("os/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "os/seraph.rs")?;

    patch_file(
        &mod_rs,
        "os/mod.rs",
        "#[cfg(target_os = \"xous\")]\npub mod xous;\n",
        "#[cfg(target_os = \"xous\")]\npub mod xous;\n\
         // seraph-overlay: std::os::seraph module\n\
         #[cfg(target_os = \"seraph\")]\npub mod seraph;\n",
    )
}

fn apply_thread_local_overlay(rust_src: &Path) -> Result<()>
{
    // Target JSON sets `has-thread-local: true`, so std picks up the
    // `target_thread_local` branch and uses the `native` backend —
    // rustc emits real `#[thread_local]` accesses (`%fs:TPOFF` on x86-64
    // / `tp-relative` on RISC-V) against the per-thread block allocated
    // by procmgr (main thread) or `alloc_thread_tls` (spawned threads).
    //
    // Only the `guard::enable` helper needs a seraph arm, a no-op: std's
    // spawned-thread trampoline (`thread_entry` in
    // runtime/ruststd/src/sys/thread/seraph.rs) runs the TLS destructors
    // and `rt::thread_cleanup` itself before signalling join, as hermit's
    // `thread_start` does.
    let mod_rs = rust_src.join("library/std/src/sys/thread_local/mod.rs");
    let orig =
        fs::read_to_string(&mod_rs).with_context(|| format!("reading {}", mod_rs.display()))?;
    if orig.contains(MARKER)
    {
        return Ok(());
    }

    let a2 = "            target_os = \"vexos\",\n        ) => {\n            \
              pub(crate) fn enable() {";
    let a2r = "            target_os = \"vexos\",\n            \
               // seraph-overlay: guard::enable is a no-op on seraph\n            \
               target_os = \"seraph\",\n        ) => {\n            \
               pub(crate) fn enable() {";

    if !orig.contains(a2)
    {
        bail!(
            "thread_local/mod.rs anchors not found — upstream layout changed at {}",
            mod_rs.display()
        );
    }
    let patched = orig.replace(a2, a2r);
    write_new_file(&mod_rs, &patched)?;
    step(&format!("seraph-toolchain: patched {}", mod_rs.display()));
    Ok(())
}

fn apply_thread_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let thread_dir = rust_src.join("library/std/src/sys/thread");
    let mod_rs = thread_dir.join("mod.rs");
    let seraph_rs_dst = thread_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/thread/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "thread/seraph.rs")?;

    patch_file(
        &mod_rs,
        "thread/mod.rs",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::{DEFAULT_MIN_STACK_SIZE, Thread, available_parallelism, sleep, yield_now};\n\n        #[expect(dead_code)]\n        mod unsupported;\n        pub use unsupported::{current_os_id, set_name};\n    }\n",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::{DEFAULT_MIN_STACK_SIZE, Thread, available_parallelism, sleep, yield_now};\n\n        #[expect(dead_code)]\n        mod unsupported;\n        pub use unsupported::{current_os_id, set_name};\n    }\n    \
         // seraph-overlay: seraph thread via Notification caps\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::{Thread, available_parallelism, current_os_id, set_name, sleep, yield_now, DEFAULT_MIN_STACK_SIZE};\n        \
         pub(crate) use seraph::rebind_threads;\n    }\n",
    )?;

    // seraph stays off the cfg list that excludes platforms with their own
    // `sleep_until`, so it takes the generic sleep-loop fallback; the marker
    // comment records that choice beside the fallback in the mirror.
    let cfg_anchor = ")))]\npub fn sleep_until";
    let cfg_replacement = ")))]\n// seraph-overlay: keep seraph on the generic sleep_until fallback\npub fn sleep_until";
    let text =
        fs::read_to_string(&mod_rs).with_context(|| format!("reading {}", mod_rs.display()))?;
    if !text.contains("// seraph-overlay: keep seraph on the generic sleep_until fallback")
        && text.contains(cfg_anchor)
    {
        let patched = text.replace(cfg_anchor, cfg_replacement);
        write_new_file(&mod_rs, &patched)?;
    }
    Ok(())
}

fn apply_sync_mutex_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dir = rust_src.join("library/std/src/sys/sync/mutex");
    let mod_rs = dir.join("mod.rs");
    let seraph_rs_dst = dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/sync/mutex/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sync/mutex/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sync/mutex/mod.rs",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::Mutex;\n    }\n",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::Mutex;\n    }\n    \
         // seraph-overlay: seraph mutex is the queue rwlock's write side (per-thread parking)\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::Mutex;\n    }\n",
    )
}

fn apply_sync_rwlock_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dir = rust_src.join("library/std/src/sys/sync/rwlock");
    let mod_rs = dir.join("mod.rs");
    let seraph_rs_dst = dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/sync/rwlock/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sync/rwlock/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sync/rwlock/mod.rs",
        "    target_os = \"solid_asp3\" => {\n        mod solid;\n        pub use solid::RwLock;\n    }\n",
        "    target_os = \"solid_asp3\" => {\n        mod solid;\n        pub use solid::RwLock;\n    }\n    \
         // seraph-overlay: seraph rwlock is upstream queue.rs (per-thread parking)\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::RwLock;\n    }\n",
    )
}

fn apply_sync_once_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dir = rust_src.join("library/std/src/sys/sync/once");
    let mod_rs = dir.join("mod.rs");
    let seraph_rs_dst = dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/sync/once/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sync/once/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sync/once/mod.rs",
        "    any(\n        windows,\n        target_family = \"unix\",\n        all(target_vendor = \"fortanix\", target_env = \"sgx\"),\n        target_os = \"solid_asp3\",\n        target_os = \"xous\",\n    ) => {\n        mod queue;\n        pub use queue::{Once, OnceState};\n    }\n",
        "    any(\n        windows,\n        target_family = \"unix\",\n        all(target_vendor = \"fortanix\", target_env = \"sgx\"),\n        target_os = \"solid_asp3\",\n        target_os = \"xous\",\n    ) => {\n        mod queue;\n        pub use queue::{Once, OnceState};\n    }\n    \
         // seraph-overlay: seraph once is upstream queue.rs (per-thread parking)\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::{Once, OnceState};\n    }\n",
    )
}

fn apply_sync_condvar_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dir = rust_src.join("library/std/src/sys/sync/condvar");
    let mod_rs = dir.join("mod.rs");
    let seraph_rs_dst = dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/sync/condvar/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sync/condvar/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sync/condvar/mod.rs",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::Condvar;\n    }\n",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::Condvar;\n    }\n    \
         // seraph-overlay: seraph condvar via per-waiter thread parking\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::Condvar;\n    }\n",
    )
}

fn apply_time_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dir = rust_src.join("library/std/src/sys/time");
    let mod_rs = dir.join("mod.rs");
    let seraph_rs_dst = dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/time/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "time/seraph.rs")?;

    patch_file(
        &mod_rs,
        "sys/time/mod.rs",
        "    target_os = \"xous\" => {\n        mod xous;\n        use xous as imp;\n    }\n",
        "    target_os = \"xous\" => {\n        mod xous;\n        use xous as imp;\n    }\n    \
         // seraph-overlay: Instant via SYS_SYSTEM_INFO ElapsedUs\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         use seraph as imp;\n        \
         pub(crate) use seraph::rebind_timed;\n    }\n",
    )
}

fn apply_pipe_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let pipe_dir = rust_src.join("library/std/src/sys/pipe");
    let mod_rs = pipe_dir.join("mod.rs");
    let seraph_rs_dst = pipe_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/pipe/seraph.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "pipe/seraph.rs")?;

    patch_file(
        &mod_rs,
        "pipe/mod.rs",
        "    target_os = \"motor\" => {\n        mod motor;\n        pub use motor::{Pipe, pipe};\n    }\n",
        "    target_os = \"motor\" => {\n        mod motor;\n        pub use motor::{Pipe, pipe};\n    }\n    \
         // seraph-overlay: shmem-backed Stdio::piped via SPSC ring + signal caps\n    \
         target_os = \"seraph\" => {\n        pub mod seraph;\n        \
         pub use seraph::{Pipe, pipe};\n    }\n",
    )
}

/// Route `std::sys::fs` through a seraph module that implements
/// `std::fs::File` against vfsd / fs-driver IPC. Three source files: the
/// public `seraph.rs` and the inner `release_handler.rs` and `session.rs`
/// (declared from `seraph.rs` as `mod release_handler;` and `mod session;`). See
/// `runtime/ruststd/src/sys/fs/seraph.rs`.
fn apply_fs_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let fs_dir = rust_src.join("library/std/src/sys/fs");
    let mod_rs = fs_dir.join("mod.rs");
    let seraph_rs_dst = fs_dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/fs/seraph.rs");
    let release_handler_rs_dst = fs_dir.join("release_handler.rs");
    let release_handler_rs_src = overlay_root.join("sys/fs/release_handler.rs");
    let session_rs_dst = fs_dir.join("session.rs");
    let session_rs_src = overlay_root.join("sys/fs/session.rs");

    write_if_changed(&seraph_rs_src, &seraph_rs_dst, "sys/fs/seraph.rs")?;
    write_if_changed(
        &release_handler_rs_src,
        &release_handler_rs_dst,
        "sys/fs/release_handler.rs",
    )?;
    write_if_changed(&session_rs_src, &session_rs_dst, "sys/fs/session.rs")?;

    patch_file(
        &mod_rs,
        "sys/fs/mod.rs",
        "    target_os = \"motor\" => {\n        mod motor;\n        use motor as imp;\n    }\n",
        "    target_os = \"motor\" => {\n        mod motor;\n        use motor as imp;\n    }\n    \
         // seraph-overlay: std::fs::File via vfsd OPEN + fs-driver FS_READ/FS_READ_FRAME\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         use seraph as imp;\n        \
         pub(crate) use seraph::{close_open_files, rebind_fs_sessions, rebind_release_handler, session_copy, walk_path_to_file, write_frame_memmgr_calls, ns_lookup_calls, walk_path_to_dir, walk_path_to_dir_with_rights, WalkedFile, WalkedDir};\n    }\n",
    )
}

fn apply_sync_thread_parking_overlay(rust_src: &Path, overlay_root: &Path) -> Result<()>
{
    let dir = rust_src.join("library/std/src/sys/sync/thread_parking");
    let mod_rs = dir.join("mod.rs");
    let seraph_rs_dst = dir.join("seraph.rs");
    let seraph_rs_src = overlay_root.join("sys/sync/thread_parking/seraph.rs");

    write_if_changed(
        &seraph_rs_src,
        &seraph_rs_dst,
        "sync/thread_parking/seraph.rs",
    )?;

    patch_file(
        &mod_rs,
        "sync/thread_parking/mod.rs",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::Parker;\n    }\n",
        "    target_os = \"xous\" => {\n        mod xous;\n        pub use xous::Parker;\n    }\n    \
         // seraph-overlay: seraph parker via Notification caps\n    \
         target_os = \"seraph\" => {\n        mod seraph;\n        \
         pub use seraph::Parker;\n    }\n",
    )
}

// ── shared helpers ────────────────────────────────────────────────────────────

fn patch_file(path: &Path, short: &str, anchor: &str, replacement: &str) -> Result<()>
{
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if text.contains(MARKER)
    {
        return Ok(());
    }
    if !text.contains(anchor)
    {
        bail!(
            "{short} anchor not found — upstream layout likely changed at {}",
            path.display()
        );
    }
    if !replacement.contains(MARKER)
    {
        bail!("overlay replacement for {short} is missing the idempotency marker");
    }
    let patched = text.replace(anchor, replacement);
    // The mirror hard-links from the toolchain rust-src. Writing to a
    // hard link would corrupt the shared inode; unlink first so the
    // subsequent write creates a new file reachable only via the mirror.
    write_new_file(path, &patched)?;
    step(&format!("seraph-toolchain: patched {}", path.display()));
    Ok(())
}

/// Remove `path` if it exists (breaking any hard link) then write
/// `content`. Used by overlays so toolchain rust-src files that are
/// hard-linked into the mirror are never mutated.
fn write_new_file(path: &Path, content: &str) -> Result<()>
{
    if path.symlink_metadata().is_ok()
    {
        fs::remove_file(path).with_context(|| format!("removing {}", path.display()))?;
    }
    fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn write_if_changed(src: &Path, dst: &Path, short: &str) -> Result<()>
{
    if !src.exists()
    {
        bail!("overlay source not found at {}", src.display());
    }
    let desired = fs::read_to_string(src).with_context(|| format!("reading {}", src.display()))?;
    let needs_copy = match fs::read_to_string(dst)
    {
        Ok(current) => current != desired,
        Err(_) => true,
    };
    if needs_copy
    {
        write_new_file(dst, &desired)?;
        step(&format!(
            "seraph-toolchain: wrote {} ({})",
            dst.display(),
            short
        ));
    }
    Ok(())
}

pub(crate) fn probe_real_sysroot() -> Result<PathBuf>
{
    let rustc = require_tool("rustc")?;
    let out = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .context("invoking rustc --print sysroot")?;
    if !out.status.success()
    {
        bail!(
            "rustc --print sysroot failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let path = String::from_utf8(out.stdout)
        .context("rustc sysroot output not UTF-8")?
        .trim()
        .to_owned();
    Ok(PathBuf::from(path))
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The repository's root.
    fn repo_root() -> PathBuf
    {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .canonicalize()
            .unwrap()
    }

    /// The patterns of the build carry's key's `hashFiles` call, in order.
    fn key_patterns(root: &Path) -> Vec<String>
    {
        let action = fs::read_to_string(root.join(".github/actions/carry/action.yml")).unwrap();
        let call = &action[action.find("hashFiles(").unwrap()..];
        let call = &call[..call.find(')').unwrap()];
        call.split('\'')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    /// Whether the key's `hashFiles` call hashes `path` (a file, or a
    /// directory a `<dir>/**` pattern holds), as `@actions/glob` reads the
    /// patterns: in order, a later one deciding, `!` excluding. The forms
    /// read are a path, `<dir>/**`, and `!**/*.<ext>`; another form fails
    /// the test, so its reading is added here first.
    fn key_hashes(patterns: &[String], path: &str) -> bool
    {
        let mut hashed = false;
        for pattern in patterns
        {
            if let Some(excluded) = pattern.strip_prefix('!')
            {
                let ext = excluded
                    .strip_prefix("**/*.")
                    .unwrap_or_else(|| panic!("an exclusion this test cannot read: {pattern}"));
                if path.ends_with(&format!(".{ext}"))
                {
                    hashed = false;
                }
            }
            else if pattern.trim_end_matches("/**").contains('*')
            {
                panic!("a pattern this test cannot read: {pattern}");
            }
            else if let Some(dir) = pattern.strip_suffix("/**")
            {
                hashed |= path == dir || path.starts_with(&format!("{dir}/"));
            }
            else
            {
                hashed |= path == pattern;
            }
        }
        hashed
    }

    // Defect caught: an input of the carried build units that Cargo's
    // checksums do not cover (a target spec, the Cargo configuration, the
    // action, the wrapper shim, whose arguments to rustc and clippy-driver
    // Cargo never sees) left out of the build carry's key, so a change to it
    // restores units built under the old one as current; or another source
    // file of the tree hashed, which Cargo's checksums do cover, so that
    // every change to it misses master's entry and rebuilds everything.
    #[test]
    fn the_carry_key_hashes_the_inputs_the_checksums_do_not_cover_and_no_other_source()
    {
        let root = repo_root();
        let patterns = key_patterns(&root);
        for input in [
            ".cargo/config.toml",
            "xtask/targets/x86_64-seraph-none.json",
            "xtask/targets/riscv64imac-seraph-uefi.json",
            ".github/actions/carry/action.yml",
            "xtask/wrapper-shim/src/main.rs",
            "xtask/wrapper-shim/Cargo.toml",
        ]
        {
            assert!(key_hashes(&patterns, input), "{input}: {patterns:?}");
        }
        let out = Command::new("git")
            .arg("ls-files")
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(out.status.success());
        let files = String::from_utf8(out.stdout).unwrap();
        let sources: Vec<&str> = files
            .lines()
            .filter(|f| {
                let path = Path::new(f);
                path.file_name().is_some_and(|n| n == "Cargo.toml")
                    || path.extension().is_some_and(|e| e == "rs" || e == "ld")
            })
            .filter(|f| !f.starts_with("xtask/wrapper-shim/") && key_hashes(&patterns, f))
            .collect();
        assert!(sources.is_empty(), "the key hashes sources: {sources:?}");
    }

    // Defect caught: a file the build carry's key hashes whose change alone
    // owes the build job of some tree no run: a `master` merge changing only
    // it changes the key but runs no job that saves that tree's entry under
    // it, so every later pull request misses the carry until a merge owes
    // that build.
    #[test]
    fn a_change_to_a_file_the_carry_key_hashes_owes_the_build_jobs_that_save_it()
    {
        use crate::affected::Workspace;
        use crate::commands::cells::{build_trees, owed_by};
        use crate::layers::{Presence, place};

        let root = repo_root();
        let patterns = key_patterns(&root);
        let ws = Workspace::load(&root).unwrap();
        let out = Command::new("git")
            .arg("ls-files")
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(out.status.success());
        let files = String::from_utf8(out.stdout).unwrap();
        let hashed: Vec<&str> = files.lines().filter(|f| key_hashes(&patterns, f)).collect();
        assert_ne!(hashed.len(), 0, "the key hashes no tracked file");
        let short: Vec<String> = hashed
            .iter()
            .filter_map(|file| {
                let placed = place(&ws, file, Presence::Present).unwrap();
                let owed = owed_by(placed.class);
                (build_trees(owed).len() != 4)
                    .then(|| format!("{file}: {} ({})", placed.class.label(), placed.why))
            })
            .collect();
        assert!(
            short.is_empty(),
            "files the key hashes that owe not every build job: {short:#?}"
        );
    }

    // Defect caught: a file of a crate std depends on, or of std's overlay,
    // whose change alone owes no build job but changes the digest or the
    // mirror's stamp, so a `master` merge changing only it saves no carry
    // entry and every later pull request's build jobs rebuild std and every
    // std user; or a file the walk leaves out that a unit reads, whose change
    // rebuilds nothing.
    #[test]
    fn the_digest_and_the_stamp_hash_exactly_the_files_whose_change_owes_every_build_job()
    {
        use crate::affected::Workspace;
        use crate::commands::cells::{build_trees, owed_by};
        use crate::layers::{Presence, place};

        let root = repo_root();
        let ws = Workspace::load(&root).unwrap();
        // The trees [`feed_tree`] walks: the crates of the digest, and std's
        // overlay, which the mirror's stamp hashes.
        let rels: Vec<&str> = STD_WORKSPACE_DEPS
            .iter()
            .map(|(_, rel, _)| *rel)
            .chain(["runtime/ruststd/src"])
            .collect();
        let out = Command::new("git")
            .arg("ls-files")
            .arg("--")
            .args(&rels)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(out.status.success());
        let files = String::from_utf8(out.stdout).unwrap();
        assert_ne!(files.lines().count(), 0, "the crates hold no tracked file");
        let wrong: Vec<String> = files
            .lines()
            .filter_map(|file| {
                let hashed = !layers::is_markdown(Path::new(file));
                let placed = place(&ws, file, Presence::Present).unwrap();
                let owes_every_build = build_trees(owed_by(placed.class)).len() == 4;
                (hashed != owes_every_build).then(|| {
                    format!(
                        "{file}: hashed {hashed}, placed {} ({})",
                        placed.class.label(),
                        placed.why
                    )
                })
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "files the digest or the stamp judges otherwise than the cells: {wrong:#?}"
        );
    }

    /// A fresh directory under the system's temporary directory.
    fn scratch_dir(name: &str) -> PathBuf
    {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "seraph-xtask-rust-src-{name}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // Defect caught: a crate std depends on that does not read the digest
    // under `rustc-dep-of-std`, so Cargo records nothing of its sources in its
    // `-Z build-std` unit, and a change to them leaves that unit, std and
    // every `StdUser` crate built from the old ones.
    #[test]
    fn each_crate_std_depends_on_reads_the_digest_of_their_sources()
    {
        let root = repo_root();
        let read = format!(
            "#[cfg(feature = \"rustc-dep-of-std\")]\n\
             const _: &str = core::env!(\"{STD_DEPS_DIGEST_VAR}\");\n"
        );
        for (_, rel, _) in STD_WORKSPACE_DEPS
        {
            let lib = fs::read_to_string(root.join(rel).join("src/lib.rs")).unwrap();
            assert!(
                lib.contains(&read),
                "{rel}/src/lib.rs does not read the digest"
            );
        }
    }

    // Defect caught: a crate std reaches through a path dependency of one of
    // the crates it depends on, which the digest does not cover, so a change
    // to it rebuilds nothing.
    #[test]
    fn the_crates_std_depends_on_are_closed_under_path_dependencies()
    {
        use json::Value;

        let root = repo_root();
        let listed: Vec<PathBuf> = STD_WORKSPACE_DEPS
            .iter()
            .map(|(_, rel, _)| root.join(rel).canonicalize().unwrap())
            .collect();
        // Cargo resolves every form a manifest can give a dependency in
        // (inline, a dotted table, `workspace = true`) to the path it names.
        let output = Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(output.status.success(), "cargo metadata failed");
        let metadata = json::parse(&String::from_utf8_lossy(&output.stdout)).unwrap();
        let Some(Value::Array(packages)) = metadata.get("packages")
        else
        {
            panic!("cargo metadata lists no packages");
        };
        let mut seen = 0;
        for package in packages
        {
            let manifest = package
                .get("manifest_path")
                .and_then(Value::as_str)
                .unwrap();
            let dir = Path::new(manifest)
                .parent()
                .unwrap()
                .canonicalize()
                .unwrap();
            if !listed.contains(&dir)
            {
                continue;
            }
            seen += 1;
            let Some(Value::Array(deps)) = package.get("dependencies")
            else
            {
                panic!("cargo metadata gives {manifest} no dependency list");
            };
            for dep in deps
            {
                if dep.get("kind").and_then(Value::as_str) == Some("dev")
                {
                    continue;
                }
                let Some(path) = dep.get("path").and_then(Value::as_str)
                else
                {
                    continue;
                };
                assert!(
                    listed.contains(&Path::new(path).canonicalize().unwrap()),
                    "{manifest} depends on {path}, which STD_WORKSPACE_DEPS does not list"
                );
            }
        }
        assert_eq!(
            seen,
            listed.len(),
            "a listed crate is not a workspace package"
        );
    }

    // Defect caught: a change to a file of a crate std depends on that leaves
    // the digest as it was, so the crate's `-Z build-std` unit and std are not
    // rebuilt; or a digest that differs between two runs over the same files,
    // so a build with no change is never a no-op.
    #[test]
    fn the_digest_changes_with_every_change_to_a_file_of_a_crate_std_depends_on()
    {
        let root = scratch_dir("digest");
        for (_, rel, _) in STD_WORKSPACE_DEPS
        {
            fs::create_dir_all(root.join(rel).join("src")).unwrap();
            fs::write(root.join(rel).join("Cargo.toml"), "[package]\n").unwrap();
            fs::write(root.join(rel).join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        }
        let base = std_deps_digest(&root).unwrap();
        assert_eq!(std_deps_digest(&root).unwrap(), base);
        assert_eq!(base.len(), 128);

        let (_, rel, _) = STD_WORKSPACE_DEPS[STD_WORKSPACE_DEPS.len() - 1];
        let lib = root.join(rel).join("src/lib.rs");
        let added = root.join(rel).join("src/added.rs");
        let renamed = root.join(rel).join("src/lib2.rs");
        let manifest = root.join(rel).join("Cargo.toml");
        let check = |what: &str,
                     change: &dyn Fn() -> std::io::Result<()>,
                     undo: &dyn Fn() -> std::io::Result<()>| {
            change().unwrap();
            assert_ne!(std_deps_digest(&root).unwrap(), base, "{what}");
            undo().unwrap();
            assert_eq!(std_deps_digest(&root).unwrap(), base, "{what} undone");
        };
        check("content", &|| fs::write(&lib, "pub fn g() {}\n"), &|| {
            fs::write(&lib, "pub fn f() {}\n")
        });
        check("an added file", &|| fs::write(&added, ""), &|| {
            fs::remove_file(&added)
        });
        check("a rename", &|| fs::rename(&lib, &renamed), &|| {
            fs::rename(&renamed, &lib)
        });
        check(
            "a removed manifest",
            &|| fs::remove_file(&manifest),
            &|| fs::write(&manifest, "[package]\n"),
        );

        // Markdown is no unit's input: adding, changing or removing it leaves
        // the digest as it was.
        for readme in ["README.md", "src/NOTES.MD"]
        {
            fs::write(root.join(rel).join(readme), "# a\n").unwrap();
            assert_eq!(std_deps_digest(&root).unwrap(), base, "{readme} added");
            fs::write(root.join(rel).join(readme), "# b\n").unwrap();
            assert_eq!(std_deps_digest(&root).unwrap(), base, "{readme} changed");
            fs::remove_file(root.join(rel).join(readme)).unwrap();
        }

        // Moving bytes between a file's name and its content, or between two
        // files, is a change too.
        fs::write(&lib, "").unwrap();
        fs::write(root.join(rel).join("src/a"), "b").unwrap();
        let split = std_deps_digest(&root).unwrap();
        fs::remove_file(root.join(rel).join("src/a")).unwrap();
        fs::write(root.join(rel).join("src/ab"), "").unwrap();
        assert_ne!(std_deps_digest(&root).unwrap(), split);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_digest_covers_the_crates_of_the_tree()
    {
        assert_eq!(std_deps_digest(&repo_root()).unwrap().len(), 128);
    }

    // Defect caught: a build of this format in a directory an xtask of another
    // format also builds in, whose units, compiled there without the digest
    // after this format's last build, this format would keep as current.
    #[test]
    fn the_build_directory_is_named_for_its_format()
    {
        assert_eq!(BUILD_DIR, format!("{BUILD_DIR_STEM}-{BUILD_DIR_FORMAT}"));
        assert_eq!(build_dir_format(BUILD_DIR), Some(BUILD_DIR_FORMAT));
        assert_eq!(build_dir_format(BUILD_DIR_STEM), Some(0));
        assert_eq!(build_dir_format("seraph-build-12"), Some(12));
        for other in [
            "seraph-build-",
            "seraph-build-1a",
            "seraph-builds",
            "seraph-toolchain",
        ]
        {
            assert_eq!(build_dir_format(other), None, "{other}");
        }
    }

    // Defect caught: a build directory of an older format left in place, or
    // a directory of this or a newer format, or one of another name, removed.
    #[test]
    fn the_build_directories_of_older_formats_are_removed()
    {
        let root = scratch_dir("format");
        let newer = format!("{BUILD_DIR_STEM}-{}", BUILD_DIR_FORMAT + 1);
        let kept = [
            BUILD_DIR,
            newer.as_str(),
            "seraph-toolchain",
            "seraph-builds",
        ];
        for dir in kept.iter().chain(&[BUILD_DIR_STEM])
        {
            fs::create_dir_all(root.join(dir).join("debug")).unwrap();
        }
        remove_older_build_dirs(&root).unwrap();
        assert!(!root.join(BUILD_DIR_STEM).exists(), "format 0 is kept");
        for dir in kept
        {
            assert!(root.join(dir).join("debug").exists(), "{dir} is removed");
        }
        let _ = fs::remove_dir_all(&root);
    }

    // Defect caught: `sys/random/mod.rs`'s marker guarding `hash/random.rs`
    // too, so a run stopped between the two writes left the key cell
    // upstream's for every later build.
    #[test]
    fn the_hash_key_cell_is_patched_after_a_run_that_patched_only_the_random_module()
    {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "seraph-xtask-rust-src-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&root);
        let rust_src = root.join("rust-src");
        let overlay = root.join("overlay");
        let write = |path: PathBuf, text: &str| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write(overlay.join("sys/random/seraph.rs"), "// seraph random\n");
        let module = format!("{MARKER} seraph random via SYS_GETRANDOM\n");
        write(rust_src.join("library/std/src/sys/random/mod.rs"), &module);
        let upstream = "use crate::cell::Cell;\n\
                        use crate::sys::random::hashmap_random_keys;\n\
                        \x20       thread_local!(static KEYS: Cell<(u64, u64)> = {\n\
                        \x20           Cell::new(hashmap_random_keys())\n\
                        \x20       });\n";
        let random_rs = rust_src.join("library/std/src/hash/random.rs");
        write(random_rs.clone(), upstream);

        apply_random_overlay(&rust_src, &overlay).unwrap();
        let patched = fs::read_to_string(&random_rs).unwrap();
        assert!(
            patched.contains("use crate::sys::random::HASHMAP_KEYS as KEYS;"),
            "{patched}"
        );
        apply_random_overlay(&rust_src, &overlay).unwrap();
        assert_eq!(fs::read_to_string(&random_rs).unwrap(), patched);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_shim_builds_with_the_ci_cargo_environment()
    {
        let cmd = shim_build_command(Path::new("cargo"), Path::new("."));
        let incremental = cmd
            .get_envs()
            .find(|(key, _)| *key == "CARGO_INCREMENTAL")
            .and_then(|(_, value)| value);
        assert_eq!(incremental, Some(std::ffi::OsStr::new("0")));
    }

    /// Each std dependency's package name is the one its manifest declares,
    /// and the crate is a workspace member, so the `StdUser` lint pass's
    /// `-p` of it names a package `cargo check` selects.
    #[test]
    fn each_std_workspace_package_is_the_workspace_member_at_its_path()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask sits under the project root");
        let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("the root manifest");
        let packages: Vec<&str> = std_workspace_packages().collect();
        assert_eq!(packages.len(), STD_WORKSPACE_DEPS.len());
        for ((_, rel, _), package) in STD_WORKSPACE_DEPS.iter().zip(packages)
        {
            assert!(
                workspace.contains(&format!("    \"{rel}\",\n")),
                "{rel} is not a workspace member"
            );
            let manifest =
                fs::read_to_string(root.join(rel).join("Cargo.toml")).expect("the crate manifest");
            assert!(
                manifest.contains(&format!("\nname = \"{package}\"\n")),
                "{rel}/Cargo.toml does not name the package {package}"
            );
        }
    }

    // Defect caught: the lint pass and the build giving `clippy-driver`
    // different `CLIPPY_ARGS`, which it records as an input of each unit, so
    // that each pass rebuilds the workspace crates `std` depends on, `std`,
    // and every `StdUser` crate after the other, and a no-change build is
    // never a no-op.
    #[test]
    fn every_cargo_invocation_through_the_mirror_gives_clippy_one_lint_argument_set()
    {
        let toolchain = SeraphToolchain {
            rustc: PathBuf::from("rustc"),
            ws_clippy: PathBuf::from("ws-clippy"),
            real_rustc: PathBuf::from("real-rustc"),
            real_clippy: PathBuf::from("real-clippy"),
            mirror_sysroot: PathBuf::from("mirror"),
            build_dir: PathBuf::from("build"),
            std_deps_digest: String::from("digest"),
        };
        let mut cmd = Command::new("cargo");
        toolchain.apply_env(&mut cmd);
        let args = cmd
            .get_envs()
            .find(|(key, _)| *key == "CLIPPY_ARGS")
            .and_then(|(_, value)| value)
            .and_then(|value| value.to_str())
            .expect("apply_env sets CLIPPY_ARGS");
        assert_eq!(args, CLIPPY_ARGS);
        let words: Vec<&str> = args
            .split("__CLIPPY_HACKERY__")
            .filter(|w| !w.is_empty())
            .collect();
        assert_eq!(words, ["-D", "warnings"]);
        let digest = cmd
            .get_envs()
            .find(|(key, _)| *key == STD_DEPS_DIGEST_VAR)
            .and_then(|(_, value)| value);
        assert_eq!(digest, Some(std::ffi::OsStr::new("digest")));

        // No other xtask code sets the variable, so no pass can give it
        // another value.
        let setter = concat!(".env(\"CLIPPY", "_ARGS\"");
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        let mut dirs = vec![src];
        while let Some(dir) = dirs.pop()
        {
            for entry in fs::read_dir(&dir).unwrap()
            {
                let path = entry.unwrap().path();
                if path.is_dir()
                {
                    dirs.push(path);
                }
                else if path.extension().is_some_and(|e| e == "rs")
                    && fs::read_to_string(&path).unwrap().contains(setter)
                {
                    files.push(path.file_name().unwrap().to_string_lossy().into_owned());
                }
            }
        }
        assert_eq!(files, ["rust_src.rs"]);
    }
}
