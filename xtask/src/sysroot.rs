// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/sysroot.rs

//! Sysroot architecture consistency checks, arch and harness recording, and
//! rootfs installation, the repository's data files included.
//!
//! The sysroot is built for one architecture at a time. The active arch is
//! recorded in `sysroot/.arch`. Switching architectures requires `cargo xtask
//! clean` first to avoid mixing binaries. The harness whose bundle every pack
//! composes is recorded in `sysroot/.harness` ([`record_harness`]), and the
//! harnesses the image of the last complete pack boots, with the selection of
//! a focused ktest it holds, in `sysroot/.image-harness`
//! ([`record_image_harnesses`]). The selection of the installed ktest, a
//! focused build's, is in `sysroot/.ktest-selection`
//! ([`record_ktest_selection`]), which a pack reads into its record.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Context, Result, bail};

use crate::arch::Arch;
use crate::argparse::{Leaf as _, ValueEnum as _};
use crate::bundle::Harness;
use crate::context::Context as BuildContext;
use crate::util::step;

/// The sysroot file that records the harness every pack composes the bundle
/// of.
const HARNESS_FILE: &str = ".harness";

/// Record `harness` as the one whose bundle every later pack composes
/// (`crate::disk::create_disk_image`): `build` records the init harness,
/// `mkdisk --harness` the one it is given.
///
/// # Errors
///
/// On an I/O failure.
pub fn record_harness(ctx: &BuildContext, harness: Harness) -> Result<()>
{
    fs::create_dir_all(&ctx.sysroot)
        .with_context(|| format!("creating sysroot at {}", ctx.sysroot.display()))?;
    let path = ctx.sysroot.join(HARNESS_FILE);
    fs::write(&path, format!("{}\n", harness.name()))
        .with_context(|| format!("writing {}", path.display()))
}

/// The harness [`record_harness`] recorded, or the init harness when none
/// is.
///
/// # Errors
///
/// When the record cannot be read or names no harness.
pub fn recorded_harness(ctx: &BuildContext) -> Result<Harness>
{
    let path = ctx.sysroot.join(HARNESS_FILE);
    let text = match fs::read_to_string(&path)
    {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Harness::Init),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Harness::parse(text.trim()).map_err(|e| {
        crate::error::err!(
            "{} names no harness ({e}): run `cargo xtask mkdisk --harness <h>`",
            path.display()
        )
    })
}

/// The sysroot file that records the harnesses the image of the last complete
/// pack boots, and the selection of a focused ktest it holds
/// ([`record_image_harnesses`]).
const IMAGE_HARNESS_FILE: &str = ".image-harness";

/// A harness an image boots: a test or benchmark program whose boot ends with
/// its terminal marker, `[<name>] ALL TESTS PASSED` or
/// `[<name>] SOME TESTS FAILED` (docs/testing.md § Reporting marker).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageHarness
{
    /// The kernel-test harness, the ktest bundle's `init`.
    Ktest,
    /// The services harness, which svcmgr launches from its recipe.
    Svctest,
    /// The programs harness, which sessiond starts as the leader of the test
    /// profile's session.
    Usertest,
    /// The userspace benchmark suite, which svcmgr launches from its recipe.
    Ubench,
}

impl ImageHarness
{
    /// The harnesses a supervisor launches: svctest and ubench by svcmgr from
    /// their recipes, usertest by sessiond from the test profile
    /// ([`Self::staged`]).
    pub const SUPERVISED: [Self; 3] = [Self::Svctest, Self::Usertest, Self::Ubench];

    /// The harness's name: the `<name>` of its terminal marker, and, for a
    /// harness svcmgr launches, the service name svcmgr gives it, its
    /// recipe's file stem.
    #[must_use]
    pub fn name(self) -> &'static str
    {
        match self
        {
            Self::Ktest => "ktest",
            Self::Svctest => "svctest",
            Self::Usertest => "usertest",
            Self::Ubench => "ubench",
        }
    }

    /// The sysroot-relative path of the file whose presence stages the
    /// harness: the recipe svcmgr launches svctest or ubench from, and the
    /// test profile sessiond starts at boot, whose leader is usertest. `None`
    /// for ktest, which no supervisor launches.
    #[must_use]
    pub fn staged(self) -> Option<&'static str>
    {
        match self
        {
            Self::Ktest => None,
            Self::Svctest => Some("system/config/svcmgr/services/svctest.svc"),
            Self::Ubench => Some("system/config/svcmgr/services/ubench.svc"),
            Self::Usertest => Some("system/config/profiles/usertest.profile"),
        }
    }

    /// Whether svcmgr launches the harness from its recipe, so its failed
    /// launch or death is svcmgr's to log: svctest and ubench. sessiond starts
    /// usertest, as its test profile's leader, and powers the system off when
    /// it exits, so a usertest that ends before its marker ends the boot
    /// without one.
    #[must_use]
    pub fn launched_by_svcmgr(self) -> bool
    {
        matches!(self, Self::Svctest | Self::Ubench)
    }

    fn parse(name: &str) -> Option<Self>
    {
        [Self::Ktest, Self::Svctest, Self::Usertest, Self::Ubench]
            .into_iter()
            .find(|harness| harness.name() == name)
    }
}

/// The sysroot file that records the selection of the installed ktest, a focused build's
/// comma-separated test-name prefixes, or [`BENCH_KTEST`] for a bench-only build
/// ([`record_ktest_selection`]); absent when the installed ktest runs every test. A pack reads it
/// into the image's record ([`record_image_harnesses`]), and a run reads only that record, since a
/// build of ktest does not repack.
pub const KTEST_SELECTION_FILE: &str = ".ktest-selection";

/// The word the selection record and an image record's ktest line carry for
/// a bench-only ktest (`cargo xtask build --ktest-bench-only`), which runs
/// Tier 3 and Tier I alone, so that no run takes its pass marker for a full
/// ktest's; no selection holds `-` ([`check_ktest_selection`]).
pub const BENCH_KTEST: &str = "bench-only";

/// Check a ktest selection (`cargo xtask build --ktest-only`): one or more
/// comma-separated test-name prefixes, each non-empty and made of the
/// characters a ktest test name holds (ASCII letters, digits, `_` and `:`),
/// so a stray space or an empty item, which would select every test, is
/// refused rather than baked into a focused build.
///
/// # Errors
///
/// A message naming the item that is empty or the character a test name
/// cannot hold.
pub fn check_ktest_selection(selection: &str) -> std::result::Result<(), String>
{
    for prefix in selection.split(',')
    {
        if prefix.is_empty()
        {
            return Err(format!(
                "{selection:?} holds an empty prefix, which would select every test"
            ));
        }
        if let Some(c) = prefix
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == ':'))
        {
            return Err(format!(
                "prefix {prefix:?} holds {c:?}, which no ktest test name holds"
            ));
        }
    }
    Ok(())
}

/// Record `selection` as that of the ktest just installed in `sysroot`: the
/// focused build's prefixes, [`BENCH_KTEST`] for a bench-only build, or, with
/// `None`, no record, for a ktest that runs every test.
///
/// # Errors
///
/// On an I/O failure other than the absence of a record to remove.
pub fn record_ktest_selection(sysroot: &Path, selection: Option<&str>) -> Result<()>
{
    let path = sysroot.join(KTEST_SELECTION_FILE);
    match selection
    {
        Some(selection) => fs::write(&path, format!("{selection}\n"))
            .with_context(|| format!("writing {}", path.display())),
        None => match fs::remove_file(&path)
        {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound =>
            {
                Err(e).with_context(|| format!("removing {}", path.display()))
            }
            _ => Ok(()),
        },
    }
}

/// The selection [`record_ktest_selection`] recorded for the installed
/// ktest, `None` when it runs every test.
///
/// # Errors
///
/// When the record cannot be read or holds no valid selection
/// ([`check_ktest_selection`]).
pub fn recorded_ktest_selection(sysroot: &Path) -> Result<Option<String>>
{
    let path = sysroot.join(KTEST_SELECTION_FILE);
    let text = match fs::read_to_string(&path)
    {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let selection = text.trim();
    if selection != BENCH_KTEST
    {
        check_ktest_selection(selection)
            .map_err(|e| crate::error::err!("{}: {e}", path.display()))?;
    }
    Ok(Some(selection.to_string()))
}

/// Remove the record of the image's harnesses, so a pack that does not
/// complete leaves none ([`recorded_image_harnesses`]).
///
/// # Errors
///
/// On an I/O failure other than the record's absence.
pub fn forget_image_harnesses(sysroot: &Path) -> Result<()>
{
    let path = sysroot.join(IMAGE_HARNESS_FILE);
    match fs::remove_file(&path)
    {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound =>
        {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Record `harnesses` as those the image a pack has just written boots, one
/// name a line, none for an image that boots no harness. The ktest line
/// carries, after a space, the selection of the installed ktest
/// ([`recorded_ktest_selection`]), or [`FULL_KTEST`] for one that runs every
/// test: the pack has just signed that ktest into the image, so the record
/// names what the image runs whatever ktest a later build installs.
///
/// # Errors
///
/// On an I/O failure, or when the installed ktest's selection record cannot
/// be read.
pub fn record_image_harnesses(sysroot: &Path, harnesses: &[ImageHarness]) -> Result<()>
{
    let path = sysroot.join(IMAGE_HARNESS_FILE);
    let mut text = String::new();
    for harness in harnesses
    {
        text.push_str(harness.name());
        if *harness == ImageHarness::Ktest
        {
            text.push(' ');
            text.push_str(
                recorded_ktest_selection(sysroot)?
                    .as_deref()
                    .unwrap_or(FULL_KTEST),
            );
        }
        text.push('\n');
    }
    fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
}

/// The harnesses [`record_image_harnesses`] recorded for the image the last
/// complete pack wrote.
///
/// # Errors
///
/// When the sysroot holds no record (no pack completed since the record
/// was introduced, or the last one failed), the record cannot be read, or a
/// line names no harness.
pub fn recorded_image_harnesses(ctx: &BuildContext) -> Result<Vec<ImageHarness>>
{
    Ok(recorded_image(ctx)?.0)
}

/// The selection of the focused ktest the image the last complete pack wrote
/// boots, as [`record_image_harnesses`] recorded it; `None` for an image that
/// boots no ktest or a full one.
///
/// # Errors
///
/// As [`recorded_image_harnesses`], and when a recorded selection is not a
/// valid one ([`check_ktest_selection`]).
pub fn recorded_image_ktest_selection(ctx: &BuildContext) -> Result<Option<String>>
{
    Ok(recorded_image(ctx)?.1)
}

/// The word an image record's ktest line carries for a ktest that runs every
/// test; no selection holds `*` ([`check_ktest_selection`]).
const FULL_KTEST: &str = "*";

/// The image record [`record_image_harnesses`] wrote: its harnesses, and the
/// selection its ktest line carries.
fn recorded_image(ctx: &BuildContext) -> Result<(Vec<ImageHarness>, Option<String>)>
{
    let path = ctx.sysroot.join(IMAGE_HARNESS_FILE);
    let text = match fs::read_to_string(&path)
    {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
        {
            bail!(
                "{} records no harness the image boots: no pack of the image completed since \
                 the record was introduced; repack it (`cargo xtask mkdisk`, with the staging \
                 the boot needs)",
                path.display()
            )
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut harnesses = Vec::new();
    let mut selection = None;
    for line in text.lines()
    {
        let (name, focus) = match line.trim().split_once(' ')
        {
            Some((name, focus)) => (name, Some(focus)),
            None => (line.trim(), None),
        };
        let harness = ImageHarness::parse(name)
            .ok_or_else(|| crate::error::err!("{}: {line:?} names no harness", path.display()))?;
        match (harness, focus)
        {
            (ImageHarness::Ktest, None) => bail!(
                "{}: its ktest line names no selection, so a pack from before the record carried \
                 one wrote it; repack the image (`cargo xtask mkdisk`)",
                path.display()
            ),
            (ImageHarness::Ktest, Some(FULL_KTEST)) | (_, None) =>
            {}
            (ImageHarness::Ktest, Some(BENCH_KTEST)) =>
            {
                selection = Some(BENCH_KTEST.to_string());
            }
            (ImageHarness::Ktest, Some(focus)) =>
            {
                check_ktest_selection(focus)
                    .map_err(|e| crate::error::err!("{}: {e}", path.display()))?;
                selection = Some(focus.to_string());
            }
            (_, Some(_)) => bail!(
                "{}: {line:?}: only ktest carries a selection",
                path.display()
            ),
        }
        harnesses.push(harness);
    }
    Ok((harnesses, selection))
}

/// A file of the repository that the sysroot installs at `install`, outside
/// `rootfs/` since it lives beside the component that reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataFile
{
    /// The install path.
    pub install: &'static str,
    /// The repository-relative path of the file installed there.
    pub source: &'static str,
}

impl DataFile
{
    /// The sysroot-relative path of the installed file.
    pub fn relative(&self) -> String
    {
        self.install.trim_start_matches('/').to_owned()
    }
}

/// The log-level configuration init reads at boot
/// (`services/init/docs/bootstrap.md` § Log levels), on every architecture.
pub const LOG_LEVELS: DataFile = DataFile {
    install: "/system/config/init/log-levels.conf",
    source: "services/init/log-levels.conf",
};

/// Data files installed on one architecture only: the platform description
/// tables of the machines of that architecture, which list the devices no
/// firmware table describes (`services/devmgr/platform/`).
const ARCH_DATA_FILES: &[(Arch, DataFile)] = &[(
    Arch::Riscv64,
    DataFile {
        install: "/system/config/devmgr/platform/qemu-virt.platform",
        source: "services/devmgr/platform/qemu-virt.platform",
    },
)];

/// The data files the sysroot installs for `arch`: the architecture's
/// platform tables, then the log-level configuration.
pub fn data_files(arch: Arch) -> Vec<DataFile>
{
    ARCH_DATA_FILES
        .iter()
        .filter(|(a, _)| *a == arch)
        .map(|(_, file)| *file)
        .chain([LOG_LEVELS])
        .collect()
}

/// Check that the sysroot is either absent or was built for `arch`.
///
/// Returns an error on a mismatch and tells the user to run `cargo xtask clean`.
pub fn check_arch(ctx: &BuildContext, arch: Arch) -> Result<()>
{
    let arch_file = ctx.sysroot.join(".arch");
    if !arch_file.exists()
    {
        return Ok(());
    }
    let existing = fs::read_to_string(&arch_file)
        .with_context(|| format!("reading {}", arch_file.display()))?;
    let existing = existing.trim();
    if existing != arch.to_string()
    {
        bail!(
            "sysroot was built for '{existing}', not '{arch}'.\n\
             Run `cargo xtask clean` before switching architectures."
        );
    }
    Ok(())
}

/// Write `arch` to `sysroot/.arch`, creating the sysroot directory if needed.
pub fn record_arch(ctx: &BuildContext, arch: Arch) -> Result<()>
{
    fs::create_dir_all(&ctx.sysroot)
        .with_context(|| format!("creating sysroot at {}", ctx.sysroot.display()))?;
    let arch_file = ctx.sysroot.join(".arch");
    fs::write(&arch_file, arch.to_string())
        .with_context(|| format!("writing {}", arch_file.display()))?;
    Ok(())
}

/// Top-level sysroot subtrees the rootfs mirror owns exclusively: rootfs static
/// files, the repository's data files ([`install_data_files`]), the files the
/// file-system tests read (`system/tests/data/`) and the synthesised
/// `data/owners/svctest/` and `system/tests/data/bench.bin` fixtures, which
/// survive the prune because [`install_rootfs`] keeps each. The prune pass is
/// authoritative over these and only these. Build-owned trees (`system/kernel/`, `esp/`,
/// `system/services/`, `programs/`, the rest of `system/tests/`) and metadata
/// (`.arch`, `.harness`, `.image-harness`, `.ktest-selection`, `.built-from`,
/// `NvVars`) are deliberately absent, so a scoping mistake cannot delete a
/// binary.
const ROOTFS_MANAGED_ROOTS: &[&str] = &["system/config", "system/tests/data", "data"];

/// Directories the image holds empty, which `rootfs/` cannot carry since git
/// tracks no empty directory, the machine's state on the root partition
/// (docs/filesystem-layout.md § The machine's tree): `data/machine/crash/`,
/// where crashd writes cores (services/crashd/docs/operation.md § Core Dump),
/// `data/machine/log/`, where logdisk writes the log
/// (services/logdisk/README.md), and `data/machine/state/`, where svcmgr makes
/// each `state = yes` service's directory
/// (services/svcmgr/docs/service-definitions.md § `state`). The disk packer
/// holds each, empty or not, in every image whose kind holds its path, also
/// when the kind omits everything the sysroot puts in it (`crate::disk`).
pub const EMPTY_DIRS: &[&str] = &[
    "data/machine/crash",
    "data/machine/log",
    "data/machine/state",
];

/// Mirror `rootfs/` into the sysroot (skipping README.md), install the data
/// files of `arch` ([`install_data_files`]), create
/// [`EMPTY_DIRS`], then make the mirror authoritative over
/// [`ROOTFS_MANAGED_ROOTS`].
///
/// Each file's destination directory is created as needed. Files are processed
/// in sorted order for deterministic output. To add a new sysroot file, place
/// it under `rootfs/` at the path it should appear in the sysroot — no build
/// changes required.
///
/// After copying, files under the managed roots with no `rootfs/` source (nor a
/// data-file or synthesised-fixture origin) are removed, so deleting a file from `rootfs/` is
/// reflected in the sysroot and the disk image on the next build. Build-owned
/// subtrees are never touched. `mkdisk --repack-only` bypasses this whole step
/// to pack a hand-staged sysroot as it stands, except for the data files it
/// still installs ([`install_data_files`]), its objects re-signed as every pack
/// signs them.
pub fn install_rootfs(ctx: &BuildContext, arch: Arch) -> Result<()>
{
    let src_root = ctx.root.join("rootfs");
    let mut files = if src_root.exists()
    {
        collect_files(&src_root)?
    }
    else
    {
        Vec::new()
    };
    files.sort();

    let mut keep: HashSet<PathBuf> = HashSet::new();

    for src in files
    {
        // Skip documentation files that are not part of the sysroot image.
        let rel = src
            .strip_prefix(&src_root)
            .context("src must be under src_root")?;
        if rel.file_name().is_some_and(|n| n == "README.md")
        {
            continue;
        }

        let dst = ctx.sysroot.join(rel);
        if let Some(parent) = dst.parent()
        {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::copy(&src, &dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        step(&format!("Rootfs: {}", dst.display()));
        keep.insert(dst);
    }

    keep.extend(install_data_files(ctx, arch)?);
    keep.insert(synthesise_svctest_large_bin(ctx)?);
    keep.insert(synthesise_svctest_bench_bin(ctx)?);
    keep.insert(synthesise_svctest_verified(ctx)?);
    // Written by the pack's sign (`write_svctest_root_pin`).
    keep.insert(ctx.sysroot.join(SVCTEST_ROOT_PIN));
    synthesise_svctest_cold_names(ctx)?;
    // Each configuration and drivers directory's index, which every pack
    // writes afresh from the files the directory holds then.
    keep.extend(crate::signing::signed_indexes(&ctx.sysroot));
    // The image set and its sub-listings, which every pack writes afresh.
    keep.extend(crate::apps::image_set_files(&ctx.sysroot));
    // The test statement and the machine store, which every pack writes
    // afresh.
    keep.extend(crate::apps::statements::statement_files(&ctx.sysroot));
    for dir in EMPTY_DIRS
    {
        let dst = ctx.sysroot.join(dir);
        fs::create_dir_all(&dst).with_context(|| format!("creating {}", dst.display()))?;
        step(&format!("Rootfs: {} (empty directory)", dst.display()));
    }

    let roots: Vec<PathBuf> = ROOTFS_MANAGED_ROOTS
        .iter()
        .map(|r| ctx.sysroot.join(r))
        .collect();
    prune_stale(&roots, &keep)?;

    Ok(())
}

/// Install each data file of `arch` ([`data_files`]): copy its repository
/// source to its install path, unsigned, for the sign that precedes every
/// pack (`crate::signing::sign_sysroot`). Returns the installed paths, which
/// the prune pass keeps.
///
/// # Errors
///
/// When a source is missing or a copy fails.
pub fn install_data_files(ctx: &BuildContext, arch: Arch) -> Result<Vec<PathBuf>>
{
    let mut installed = Vec::new();
    for file in data_files(arch)
    {
        let src = ctx.root.join(file.source);
        let dst = ctx.sysroot.join(file.relative());
        if let Some(parent) = dst.parent()
        {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::copy(&src, &dst)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        step(&format!("Rootfs: {} (data file)", dst.display()));
        installed.push(dst);
    }
    Ok(installed)
}

const SVCTEST_LARGE_BIN_PAGES: usize = 4;
const SVCTEST_LARGE_BIN_PAGE_SIZE: usize = 4096;

/// Emit `/data/owners/svctest/large.bin`, a 16 KiB deterministic fixture
/// consumed by `svctest`'s `fs_release_on_close_phase`. Each 4 KiB page
/// is filled with the ASCII tag `PAGE_NN_` repeated, where `NN` is the
/// page index. The phase asserts the first 8 bytes equal `PAGE_00_` to
/// confirm content integrity across the `FS_READ_FRAME` / `mem_map` /
/// release sequence. Treated as a build artifact (synthesised here, not
/// shipped in `rootfs/`). Returns the destination path so `install_rootfs`
/// keeps it through the prune pass.
fn synthesise_svctest_large_bin(ctx: &BuildContext) -> Result<PathBuf>
{
    let dst = ctx.sysroot.join("data/owners/svctest/large.bin");
    if dst.exists()
    {
        return Ok(dst);
    }
    if let Some(parent) = dst.parent()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let total = SVCTEST_LARGE_BIN_PAGES * SVCTEST_LARGE_BIN_PAGE_SIZE;
    let mut buf = Vec::with_capacity(total);
    for page in 0..SVCTEST_LARGE_BIN_PAGES
    {
        let tag = format!("PAGE_{page:02}_");
        let tag_bytes = tag.as_bytes();
        buf.extend(tag_bytes.iter().cycle().take(SVCTEST_LARGE_BIN_PAGE_SIZE));
    }
    buf.truncate(total);
    fs::write(&dst, &buf).with_context(|| format!("writing {}", dst.display()))?;
    step(&format!("Rootfs: {} (synthesised, 16 KiB)", dst.display()));
    Ok(dst)
}

const SVCTEST_BENCH_BIN_SIZE: usize = 65536;

/// The path of `bench.bin`, relative to the sysroot and to the root partition, whose files
/// the root partition places first (`crate::disk`).
pub const BENCH_BIN: &str = "system/tests/data/bench.bin";

/// Emit `/system/tests/data/bench.bin`, a 64 KiB deterministic fixture
/// consumed by `fsbench` (the `FS_READ` vs `FS_READ_FRAME` crossover
/// benchmark) and held open by svctest's per-open eviction phase. Filled with a byte-position-derived pattern so any
/// read-path corruption shows up as a content mismatch at the byte
/// level. Treated as a build artifact, same pattern as `large.bin`.
/// Returns the destination path (kept through the prune pass).
fn synthesise_svctest_bench_bin(ctx: &BuildContext) -> Result<PathBuf>
{
    let dst = ctx.sysroot.join(BENCH_BIN);
    if dst.exists()
    {
        return Ok(dst);
    }
    if let Some(parent) = dst.parent()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(&dst, bench_bin_bytes()).with_context(|| format!("writing {}", dst.display()))?;
    step(&format!("Rootfs: {} (synthesised, 64 KiB)", dst.display()));
    Ok(dst)
}

/// The body of `/data/owners/svctest/signed/verified.dat`. Kept in sync with
/// `services/svctest/src/phases/verified_read.rs`, `VERIFIED_BODY`.
const SVCTEST_VERIFIED_BODY: &[u8] = b"seraph: the body procmgr's verified read returns\n";

/// Emit `/data/owners/svctest/signed/verified.dat`, the fixture svctest's
/// `procmgr_read_verified` phase reads through procmgr's verified read: a
/// file under a data tree, which the sign before every pack signs in the
/// data role under its install path (`crate::signing::sign_sysroot`).
/// Written unsigned on every install, as the installed data files are, so the
/// pack signs the body afresh and never meets a trailer an earlier format
/// signed. Returns the destination path (kept through the prune pass).
fn synthesise_svctest_verified(ctx: &BuildContext) -> Result<PathBuf>
{
    let dst = ctx.sysroot.join("data/owners/svctest/signed/verified.dat");
    if let Some(parent) = dst.parent()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(&dst, SVCTEST_VERIFIED_BODY).with_context(|| format!("writing {}", dst.display()))?;
    step(&format!(
        "Rootfs: {} (synthesised, data role)",
        dst.display()
    ));
    Ok(dst)
}

/// The install path, under the sysroot, of the root pin svctest's
/// `procmgr_read_verified` phase compares the pin of each verified read
/// against ([`write_svctest_root_pin`]).
const SVCTEST_ROOT_PIN: &str = "data/owners/svctest/signed/root.pin";

/// Write `/data/owners/svctest/signed/root.pin` beside the verified-read
/// fixture: the pin of the root the build's signing key chains to
/// (`Signer::root_pin`), as 128 lower-case hex digits and a newline. The
/// sign that follows signs it in the data role with the rest of its tree,
/// and svctest's `procmgr_read_verified` phase requires the root pin
/// procmgr reports for it, and for the fixture, to be the one it states.
/// Left alone when its body already holds the pin, so an unchanged identity
/// leaves the signed file as it is; nothing is written when the fixture's
/// directory is absent.
///
/// # Errors
///
/// Those of `Signer::root_pin`; when the file cannot be read or written.
pub(crate) fn write_svctest_root_pin(
    ctx: &BuildContext,
    signer: &crate::signing::Signer,
) -> Result<()>
{
    let path = ctx.sysroot.join(SVCTEST_ROOT_PIN);
    if !path.parent().is_some_and(Path::is_dir)
    {
        return Ok(());
    }
    let body = format!("{}\n", crate::signing::store::hex(&signer.root_pin()?));
    if path.is_file()
    {
        let held = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        if held.starts_with(body.as_bytes())
        {
            return Ok(());
        }
    }
    fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Emit the cold-name files, `svctest_fixtures::COLD_NAMES` empty files
/// named by `svctest_fixtures::cold_name` under
/// `svctest_fixtures::COLD_NAMES_DIR`, which svctest's `logd_reserve` phase
/// walks once each while memory is critical (services/svctest/README.md
/// § `logd_reserve`). Their install row is `system/tests/fixtures/`, a test
/// feature, so only an image that holds the test features packs them; the
/// directory is outside the managed roots, so the prune pass leaves it.
fn synthesise_svctest_cold_names(ctx: &BuildContext) -> Result<()>
{
    let dir = ctx.sysroot.join(svctest_fixtures::COLD_NAMES_DIR);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    for index in 0..svctest_fixtures::COLD_NAMES
    {
        let name = svctest_fixtures::cold_name(index);
        let dst = dir.join(std::str::from_utf8(&name).context("a cold name is ASCII")?);
        fs::write(&dst, b"").with_context(|| format!("writing {}", dst.display()))?;
    }
    step(&format!(
        "Rootfs: {} ({} empty files, synthesised)",
        dir.display(),
        svctest_fixtures::COLD_NAMES
    ));
    Ok(())
}

/// The content of `bench.bin`: byte `i` is `i` modulo 256.
fn bench_bin_bytes() -> Vec<u8>
{
    (0..=u8::MAX).cycle().take(SVCTEST_BENCH_BIN_SIZE).collect()
}

/// Make the rootfs mirror authoritative over `roots`: remove every regular file
/// under each root that is not in `keep`. Directories are left in place — an
/// empty `/system/config/svcmgr/services` is valid (svcmgr reads it at boot) and the
/// disk packer recreates directories as needed. A non-existent root is skipped.
fn prune_stale(roots: &[PathBuf], keep: &HashSet<PathBuf>) -> Result<()>
{
    for root in roots
    {
        if !root.exists()
        {
            continue;
        }
        for f in collect_files(root)?
        {
            if !keep.contains(&f)
            {
                fs::remove_file(&f).with_context(|| format!("pruning {}", f.display()))?;
                step(&format!("Rootfs: pruned {}", f.display()));
            }
        }
    }
    Ok(())
}

/// Recursively collect all regular files under `dir`.
fn collect_files(dir: &Path) -> Result<Vec<std::path::PathBuf>>
{
    let mut result = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?
    {
        let entry = entry.context("reading directory entry")?;
        let path = entry.path();
        if path.is_dir()
        {
            result.extend(collect_files(&path)?);
        }
        else
        {
            result.push(path);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A new, empty directory under the system temp dir, unique to this
    /// process and call. The tests run in parallel threads of one process,
    /// so the name carries a per-process sequence number rather than a clock
    /// reading two calls can share; a directory an earlier process of the
    /// same id left behind is removed first.
    fn scratch(tag: &str) -> PathBuf
    {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "seraph-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Two calls with one tag, which a clock reading of the same value used
    /// to give one directory, give two distinct directories, each present.
    #[test]
    fn scratch_gives_each_call_its_own_directory()
    {
        let (first, second) = (scratch("scratch-twice"), scratch("scratch-twice"));
        assert_ne!(first, second);
        assert!(first.is_dir() && second.is_dir());
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
    }

    /// `prune_stale` deletes files with no source, keeps those in `keep`
    /// (including a synthesised fixture under `data/owners/`), and never touches a
    /// build-owned tree that sits outside the managed roots.
    #[test]
    fn prune_stale_removes_unkept_spares_kept_and_unmanaged()
    {
        let sysroot = scratch("prune");

        let services = sysroot.join("system/config/svcmgr/services");
        let tests_dir = sysroot.join("system/config/svcmgr/tests");
        let data_fix = sysroot.join("data/owners/svctest");
        let build_tree = sysroot.join("system/services");
        for d in [&services, &tests_dir, &data_fix, &build_tree]
        {
            fs::create_dir_all(d).unwrap();
        }

        let kept = services.join("a.svc");
        let stale = services.join("b.svc");
        let stale_test = tests_dir.join("c.svc");
        let synth = data_fix.join("large.bin");
        let binary = build_tree.join("init");
        for f in [&kept, &stale, &stale_test, &synth, &binary]
        {
            fs::write(f, b"x").unwrap();
        }

        let mut keep = HashSet::new();
        keep.insert(kept.clone());
        keep.insert(synth.clone());

        let roots = vec![sysroot.join("system/config"), sysroot.join("data")];
        prune_stale(&roots, &keep).unwrap();

        assert!(kept.exists(), "recipe in keep survives");
        assert!(synth.exists(), "synth fixture in keep survives");
        assert!(binary.exists(), "binary outside managed roots untouched");
        assert!(!stale.exists(), "stale recipe pruned");
        assert!(
            !stale_test.exists(),
            "stale recipe in sibling subtree pruned"
        );

        fs::remove_dir_all(&sysroot).unwrap();
    }

    // Defect caught: a change to how `bench.bin` is generated that alters
    // its size or its position-derived pattern, which the readers compare
    // against.
    #[test]
    fn bench_bin_is_its_position_modulo_256()
    {
        let bytes = bench_bin_bytes();
        assert_eq!(bytes.len(), SVCTEST_BENCH_BIN_SIZE);
        assert!(
            bytes
                .iter()
                .enumerate()
                .all(|(i, &b)| usize::from(b) == i % 256)
        );
    }

    /// A managed root that does not exist on disk is skipped without error.
    #[test]
    fn prune_stale_skips_missing_root()
    {
        let sysroot = scratch("prune-missing");
        let roots = vec![sysroot.join("system/config")];
        prune_stale(&roots, &HashSet::new()).unwrap();
        fs::remove_dir_all(&sysroot).unwrap();
    }

    /// End-to-end: `install_rootfs` mirrors `rootfs/`, installs the
    /// repository's data files, synthesises the fixtures, and prunes a stale sysroot
    /// recipe while leaving a build-owned binary untouched. Covers `ROOTFS_MANAGED_ROOTS` and the keep-set construction —
    /// the pieces that make the prune safe — which the `prune_stale` unit tests,
    /// rebuilding roots and keep by hand, do not.
    #[test]
    fn install_rootfs_mirrors_synthesises_and_prunes()
    {
        let base = scratch("install");
        let root = base.join("root");
        let sysroot = base.join("sysroot");

        // Source rootfs/: one default recipe and one data file.
        let rootfs_services = root.join("rootfs/system/config/svcmgr/services");
        fs::create_dir_all(&rootfs_services).unwrap();
        fs::write(
            rootfs_services.join("procmgr.svc"),
            b"binary = /system/services/procmgr\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("rootfs/system/tests/data")).unwrap();
        fs::write(root.join("rootfs/system/tests/data/test.txt"), b"marker").unwrap();
        // The repository sources of the data files.
        let arch = Arch::Riscv64;
        let data = data_files(arch);
        for file in &data
        {
            let src = root.join(file.source);
            fs::create_dir_all(src.parent().unwrap()).unwrap();
            fs::write(&src, file.install.as_bytes()).unwrap();
        }

        // Pre-existing sysroot: a stale recipe under a managed root (no rootfs
        // source) and a build-owned binary outside the managed roots.
        let sys_services = sysroot.join("system/config/svcmgr/services");
        fs::create_dir_all(&sys_services).unwrap();
        fs::write(
            sys_services.join("stale.svc"),
            b"binary = /system/services/stale\n",
        )
        .unwrap();
        let bin_dir = sysroot.join("system/services");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("procmgr"), b"\x7fELF").unwrap();
        // The verified-read fixture as an earlier pack left it, its body
        // followed by a trailer: one of an earlier signature format, which
        // the signer before the next pack refuses.
        let verified = sysroot.join("data/owners/svctest/signed/verified.dat");
        fs::create_dir_all(verified.parent().unwrap()).unwrap();
        fs::write(
            &verified,
            [SVCTEST_VERIFIED_BODY, b"old trailer SERAPHSG"].concat(),
        )
        .unwrap();

        let ctx = BuildContext {
            root: root.clone(),
            sysroot: sysroot.clone(),
            target_dir: base.join("target"),
        };
        install_rootfs(&ctx, arch).unwrap();

        assert!(
            sys_services.join("procmgr.svc").exists(),
            "rootfs recipe mirrored"
        );
        assert!(
            sysroot.join("system/tests/data/test.txt").exists(),
            "rootfs data file mirrored"
        );
        assert!(
            sysroot.join("data/owners/svctest/large.bin").exists(),
            "large fixture kept"
        );
        assert!(
            sysroot.join("system/tests/data/bench.bin").exists(),
            "bench fixture kept"
        );
        let cold = sysroot.join(svctest_fixtures::COLD_NAMES_DIR);
        assert_eq!(
            fs::read_dir(&cold).unwrap().count(),
            svctest_fixtures::COLD_NAMES,
            "every cold-name file written"
        );
        assert_eq!(
            crate::layers::install_row(&format!("{}/c000", svctest_fixtures::COLD_NAMES_DIR))
                .map(|row| row.role),
            Some(crate::layers::Role::Test),
            "the cold-name files are a test feature"
        );
        assert_eq!(
            fs::read(sysroot.join("data/owners/svctest/signed/verified.dat")).unwrap(),
            SVCTEST_VERIFIED_BODY,
            "verified-read fixture written unsigned over the signed one"
        );
        assert!(
            !sys_services.join("stale.svc").exists(),
            "stale recipe pruned"
        );
        assert!(
            bin_dir.join("procmgr").exists(),
            "build-owned binary untouched"
        );
        for dir in EMPTY_DIRS
        {
            assert!(
                sysroot.join(dir).is_dir(),
                "empty image directory {dir} created"
            );
        }
        // Defect caught: a data file not installed, or pruned as a file with
        // no `rootfs/` source, so the bundle that names it cannot be composed.
        assert!(data.len() >= 2, "riscv64 installs a platform table");
        for file in &data
        {
            assert_eq!(
                fs::read(sysroot.join(file.relative())).unwrap(),
                file.install.as_bytes()
            );
        }

        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a data file whose source the repository does not hold,
    // an install path that is not one, or an architecture installing the
    // other's platform table.
    #[test]
    fn every_data_file_installs_a_repository_file_at_an_install_path()
    {
        let root = crate::signing::testing::work_tree();
        for arch in [Arch::X86_64, Arch::Riscv64]
        {
            for file in data_files(arch)
            {
                assert!(root.join(file.source).is_file(), "{}", file.source);
                assert!(objsig::name_is_install_path(file.install.as_bytes()));
                assert_eq!(file.relative(), &file.install[1..]);
            }
        }
        let platform = "/system/config/devmgr/platform/qemu-virt.platform";
        let installs = |arch| -> Vec<&str> { data_files(arch).iter().map(|f| f.install).collect() };
        assert!(installs(Arch::Riscv64).contains(&platform));
        assert!(!installs(Arch::X86_64).contains(&platform));
        for arch in [Arch::X86_64, Arch::Riscv64]
        {
            assert!(installs(arch).contains(&LOG_LEVELS.install));
        }
    }

    // Defect caught: a pack that composes another harness's bundle than the
    // one `build` or `mkdisk --harness` chose, or an unreadable record taken
    // for the init harness, which would sign and boot the wrong `init`.
    #[test]
    fn the_recorded_harness_is_the_last_one_recorded_and_init_by_default()
    {
        let base = scratch("harness");
        let ctx = BuildContext {
            root: base.clone(),
            sysroot: base.join("sysroot"),
            target_dir: base.join("target"),
        };
        assert_eq!(recorded_harness(&ctx).unwrap(), Harness::Init);
        record_harness(&ctx, Harness::Ktest).unwrap();
        assert_eq!(recorded_harness(&ctx).unwrap(), Harness::Ktest);
        record_harness(&ctx, Harness::Init).unwrap();
        assert_eq!(recorded_harness(&ctx).unwrap(), Harness::Init);
        fs::write(ctx.sysroot.join(HARNESS_FILE), "svctest\n").unwrap();
        recorded_harness(&ctx).unwrap_err();
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a record that reads back other harnesses than were
    // written, an absent record (an image packed before it, or a pack that
    // failed after forgetting it) read as an image with no harness, or a
    // line naming no harness skipped.
    #[test]
    fn the_image_harness_record_reads_back_and_an_absent_one_is_refused()
    {
        let base = scratch("image-harness");
        let ctx = BuildContext {
            root: base.clone(),
            sysroot: base.join("sysroot"),
            target_dir: base.join("target"),
        };
        fs::create_dir_all(&ctx.sysroot).unwrap();
        let absent = recorded_image_harnesses(&ctx).unwrap_err().to_string();
        assert!(absent.contains("repack"), "{absent}");
        for harnesses in [
            vec![],
            vec![ImageHarness::Ktest],
            vec![ImageHarness::Svctest, ImageHarness::Ubench],
            vec![ImageHarness::Usertest],
        ]
        {
            record_image_harnesses(&ctx.sysroot, &harnesses).unwrap();
            assert_eq!(recorded_image_harnesses(&ctx).unwrap(), harnesses);
        }
        forget_image_harnesses(&ctx.sysroot).unwrap();
        recorded_image_harnesses(&ctx).unwrap_err();
        // Forgetting an absent record is no error.
        forget_image_harnesses(&ctx.sysroot).unwrap();
        fs::write(ctx.sysroot.join(IMAGE_HARNESS_FILE), "init\n").unwrap();
        recorded_image_harnesses(&ctx).unwrap_err();
        fs::remove_dir_all(&base).unwrap();
    }

    // A sysroot with the image record of a ktest image, packed while the
    // installed ktest had `packed` as its selection, and `installed` the
    // selection of the ktest a later build installed without repacking.
    fn ktest_image_then_build(
        name: &str,
        packed: Option<&str>,
        installed: Option<&str>,
    ) -> (PathBuf, BuildContext)
    {
        let base = scratch(name);
        let ctx = BuildContext {
            root: base.clone(),
            sysroot: base.join("sysroot"),
            target_dir: base.join("target"),
        };
        fs::create_dir_all(&ctx.sysroot).unwrap();
        record_ktest_selection(&ctx.sysroot, packed).unwrap();
        record_image_harnesses(&ctx.sysroot, &[ImageHarness::Ktest]).unwrap();
        record_ktest_selection(&ctx.sysroot, installed).unwrap();
        (base, ctx)
    }

    // Defect caught: a run that reads the build's selection record rather
    // than the pack's refuses a full image once a focused ktest is built
    // without repacking.
    #[test]
    fn a_full_image_stays_full_after_a_focused_build_without_a_repack()
    {
        let (base, ctx) = ktest_image_then_build("image-full", None, Some("stress::waiter_"));
        assert_eq!(recorded_image_ktest_selection(&ctx).unwrap(), None);
        assert_eq!(
            recorded_image_harnesses(&ctx).unwrap(),
            [ImageHarness::Ktest]
        );
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a bench-only ktest's image recorded as a full ktest's,
    // so a run passes it on the full run's marker as if Tiers 1, 2 and S ran.
    #[test]
    fn a_bench_only_image_is_recorded_as_bench_only()
    {
        let (base, ctx) = ktest_image_then_build("image-bench", Some(BENCH_KTEST), None);
        assert_eq!(
            recorded_image_ktest_selection(&ctx).unwrap().as_deref(),
            Some(BENCH_KTEST)
        );
        record_ktest_selection(&ctx.sysroot, Some(BENCH_KTEST)).unwrap();
        assert_eq!(
            recorded_ktest_selection(&ctx.sysroot).unwrap().as_deref(),
            Some(BENCH_KTEST)
        );
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a run that reads the build's selection record rather
    // than the pack's takes a focused image for a full one, and judges it
    // on the full run's marker, once the full ktest is built without
    // repacking.
    #[test]
    fn a_focused_image_stays_focused_after_a_full_build_without_a_repack()
    {
        let (base, ctx) = ktest_image_then_build("image-focused", Some("stress::waiter_"), None);
        assert_eq!(
            recorded_image_ktest_selection(&ctx).unwrap().as_deref(),
            Some("stress::waiter_")
        );
        assert_eq!(
            recorded_image_harnesses(&ctx).unwrap(),
            [ImageHarness::Ktest]
        );
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a run that reads the build's selection record rather
    // than the pack's names an image focused on X by a later build's
    // selection Y, so its passes read as Y's tests passing.
    #[test]
    fn a_focused_image_keeps_its_selection_after_another_focused_build()
    {
        let (base, ctx) =
            ktest_image_then_build("image-other", Some("stress::waiter_"), Some("cap::"));
        assert_eq!(
            recorded_image_ktest_selection(&ctx).unwrap().as_deref(),
            Some("stress::waiter_")
        );
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a record from before the ktest line carried its
    // selection, which a focused image's pack wrote as a bare `ktest` too,
    // read as an image of the full ktest rather than refused for a repack.
    #[test]
    fn a_ktest_line_without_a_selection_is_refused_for_a_repack()
    {
        let base = scratch("image-bare-ktest");
        let ctx = BuildContext {
            root: base.clone(),
            sysroot: base.join("sysroot"),
            target_dir: base.join("target"),
        };
        fs::create_dir_all(&ctx.sysroot).unwrap();
        fs::write(ctx.sysroot.join(IMAGE_HARNESS_FILE), "ktest\n").unwrap();
        let error = recorded_image_harnesses(&ctx).unwrap_err().to_string();
        assert!(error.contains("repack"), "{error}");
        recorded_image_ktest_selection(&ctx).unwrap_err();
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: a selection recorded on a harness other than ktest, or
    // an invalid one, read as the image's focus.
    #[test]
    fn an_image_record_selection_is_ktest_s_and_valid()
    {
        let base = scratch("image-selection-shape");
        let ctx = BuildContext {
            root: base.clone(),
            sysroot: base.join("sysroot"),
            target_dir: base.join("target"),
        };
        fs::create_dir_all(&ctx.sysroot).unwrap();
        // A focused ktest installed beside an image of no ktest is not the
        // image's.
        record_ktest_selection(&ctx.sysroot, Some("cap::")).unwrap();
        record_image_harnesses(&ctx.sysroot, &[ImageHarness::Svctest]).unwrap();
        assert_eq!(recorded_image_ktest_selection(&ctx).unwrap(), None);
        for bad in [
            "svctest cap::\n",
            "ktest cap::,\n",
            "ktest cap:: x\n",
            "ktest *x\n",
        ]
        {
            fs::write(ctx.sysroot.join(IMAGE_HARNESS_FILE), bad).unwrap();
            recorded_image_harnesses(&ctx).unwrap_err();
        }
        fs::remove_dir_all(&base).unwrap();
    }

    // Defect caught: an empty item (`--ktest-only stress::,`), which ktest
    // would read as a prefix of every name, or a character no test name holds
    // (a space, a typo'd separator), accepted into a focused build that then
    // runs more, or other, tests than were asked for.
    #[test]
    fn a_ktest_selection_is_nonempty_prefixes_of_test_name_characters()
    {
        check_ktest_selection("stress::waiter_").unwrap();
        check_ktest_selection("stress::waiter_,cap::,ipc").unwrap();
        for bad in ["", ",", "stress::waiter_,", ",cap::", "cap::,,ipc"]
        {
            let error = check_ktest_selection(bad).unwrap_err();
            assert!(error.contains("empty prefix"), "{bad:?}: {error}");
        }
        for bad in ["stress::waiter_ ", "cap::;ipc", "stress::*"]
        {
            let error = check_ktest_selection(bad).unwrap_err();
            assert!(
                error.contains("no ktest test name holds"),
                "{bad:?}: {error}"
            );
        }
    }

    // Defect caught: a focused build's selection that does not read back, a
    // build of the full ktest that leaves the previous selection recorded (so
    // the next pack would record a full image as focused), or a tampered
    // record read as a valid selection.
    #[test]
    fn the_ktest_selection_record_reads_back_and_a_full_build_clears_it()
    {
        let base = scratch("ktest-selection");
        fs::create_dir_all(&base).unwrap();
        assert_eq!(recorded_ktest_selection(&base).unwrap(), None);
        record_ktest_selection(&base, Some("stress::waiter_,cap::")).unwrap();
        assert_eq!(
            recorded_ktest_selection(&base).unwrap().as_deref(),
            Some("stress::waiter_,cap::")
        );
        record_ktest_selection(&base, None).unwrap();
        assert_eq!(recorded_ktest_selection(&base).unwrap(), None);
        // Clearing an absent record is no error.
        record_ktest_selection(&base, None).unwrap();
        fs::write(base.join(KTEST_SELECTION_FILE), "stress::waiter_,\n").unwrap();
        recorded_ktest_selection(&base).unwrap_err();
        fs::remove_dir_all(&base).unwrap();
    }
}
