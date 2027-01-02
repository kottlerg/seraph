// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/wrapper-shim/src/main.rs

//! Tiny native binary installed into the seraph toolchain mirror as
//! both `rustc` and `ws-clippy`, for the fuzz build as
//! `sancov-rustc`, and for the riscv64 kernel build as
//! `shadow-stack-rustc`. Replaces the previous `#!/bin/sh`
//! wrapper scripts so the toolchain mirror works on every host with a
//! native executable format — no shebang interpretation, no POSIX
//! shell, no Unix permission bits beyond what the file system already
//! gives a compiled binary.
//!
//! Dispatches on argv[0] basename:
//!
//! - **`rustc`**: exec the real rustc with `--sysroot=<mirror>`
//!   prepended, unless the caller already supplied `--sysroot`. This
//!   makes cargo's internal invocations (which never supply
//!   `--sysroot`) pick up the overlaid mirror, while letting an
//!   explicit `rustc --sysroot=…` caller bypass.
//!
//! - **`ws-clippy`**: cargo invokes `RUSTC_WORKSPACE_WRAPPER` as
//!   `<wrapper> <rustc_path> <args...>`. Drop the cargo-prepended
//!   `rustc_path`, set `SYSROOT=<mirror>` in the env, and re-drive
//!   `clippy-driver` with both `<mirror>/bin/rustc` and an explicit
//!   `--sysroot=<mirror>` arg. clippy-driver bakes its rustup env
//!   vars at compile time, so both the env var and the flag are
//!   required to override its baked-in sysroot view.
//!
//! - **`sancov-rustc`**: the `RUSTC_WORKSPACE_WRAPPER` of `cargo xtask
//!   fuzz`, whose `RUSTFLAGS` carry the `SanitizerCoverage` flags for every
//!   unit. Drop the cargo-prepended `rustc_path` and exec it, without
//!   those flags for a crate `SERAPH_SHIM_UNINSTRUMENTED` names (the
//!   fuzzing engine, whose callbacks the instrumentation calls).
//!
//! - **`shadow-stack-rustc`**: the `RUSTC_WRAPPER` of the riscv64 kernel
//!   build, whose `RUSTFLAGS` carry [`SHADOW_STACK_PLACEHOLDER`]. The
//!   pinned rustc cannot ask LLVM for `sspush` and `sspopchk`
//!   (rust-lang/rust#165215), so each unit is compiled twice: once to
//!   LLVM IR before any pass, whose `define`s are the unit's functions, and
//!   once for its artifacts, with LLVM told to give each of those functions
//!   the `hw-shadow-stack` attribute. The attribute follows a function into
//!   every clone and merge LLVM makes of it.
//!
//! The first two modes read their configuration from three env vars set
//! by xtask before it invokes cargo. xtask is always the root of the process tree, so
//! the vars propagate naturally to every child cargo and rustc
//! spawn:
//!
//! - `SERAPH_SHIM_REAL_RUSTC` — absolute path to the real rustup
//!   rustc binary.
//! - `SERAPH_SHIM_REAL_CLIPPY` — absolute path to the real rustup
//!   clippy-driver binary.
//! - `SERAPH_SHIM_MIRROR_SYSROOT` — absolute path to the seraph
//!   toolchain mirror's root.

use std::env;
use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};

/// Env var: absolute path to the real rustup rustc binary.
const ENV_REAL_RUSTC: &str = "SERAPH_SHIM_REAL_RUSTC";

/// Env var: absolute path to the real rustup clippy-driver binary.
const ENV_REAL_CLIPPY: &str = "SERAPH_SHIM_REAL_CLIPPY";

/// Env var: absolute path to the seraph toolchain mirror root.
const ENV_MIRROR_SYSROOT: &str = "SERAPH_SHIM_MIRROR_SYSROOT";

/// Env var: comma-separated crate names `sancov-rustc` compiles without
/// `SanitizerCoverage`.
const ENV_UNINSTRUMENTED: &str = "SERAPH_SHIM_UNINSTRUMENTED";

/// The argument `shadow-stack-rustc` replaces with the one that names the
/// unit's own list. `RISCV64_KERNEL_RUSTFLAGS` of
/// `xtask/src/commands/build.rs` carries the same words. It
/// names no file, so a unit that reaches rustc without this shim stops in
/// LLVM instead of being built unprotected.
const SHADOW_STACK_PLACEHOLDER: &str = "-Cllvm-args=-forceattrs-csv-path=set-by-shadow-stack-rustc";

/// What LLVM prints about a list it cannot use as written: a name the module
/// does not hold, an attribute it does not know.
const LLVM_LIST_COMPLAINT: &[u8] = b"CSV file";

fn main() -> !
{
    let mut argv = env::args_os();
    let Some(argv0) = argv.next()
    else
    {
        die("argv[0] missing (impossible per POSIX/Windows)")
    };
    let argv_rest: Vec<OsString> = argv.collect();

    let basename = Path::new(&argv0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    match basename
    {
        "rustc" => exec_rustc(argv_rest),
        "ws-clippy" => exec_ws_clippy(argv_rest),
        "sancov-rustc" => exec_sancov_rustc(argv_rest),
        "shadow-stack-rustc" => shadow_stack_rustc(argv_rest),
        other => die(&format!(
            "seraph-wrapper-shim: unknown install name {other:?} \
             (expected 'rustc', 'ws-clippy', 'sancov-rustc' or 'shadow-stack-rustc')"
        )),
    }
}

/// Exec the real rustc with `--sysroot=<mirror>` prepended unless the
/// caller already supplied `--sysroot`. Never returns on success.
fn exec_rustc(args: Vec<OsString>) -> !
{
    let real = required_env_path(ENV_REAL_RUSTC);
    let mirror = required_env_path(ENV_MIRROR_SYSROOT);

    let has_sysroot = args.iter().any(|a| {
        let bytes = a.as_encoded_bytes();
        bytes == b"--sysroot" || bytes.starts_with(b"--sysroot=")
    });

    let mut cmd = Command::new(&real);
    if !has_sysroot
    {
        cmd.arg("--sysroot").arg(&mirror);
    }
    cmd.args(args);
    run_or_exec(cmd, "rustc")
}

/// Drop cargo's prepended `rustc_path` arg and re-drive clippy-driver
/// with both `SYSROOT` env and `--sysroot=` flag pointing at the
/// seraph mirror. Never returns on success.
fn exec_ws_clippy(mut args: Vec<OsString>) -> !
{
    let real_clippy = required_env_path(ENV_REAL_CLIPPY);
    let mirror = required_env_path(ENV_MIRROR_SYSROOT);

    if args.is_empty()
    {
        die(
            "ws-clippy: expected at least one arg (rustc_path injected by cargo's \
             RUSTC_WORKSPACE_WRAPPER)",
        );
    }
    args.remove(0);

    let mirror_rustc = mirror.join("bin").join("rustc");
    let sysroot_arg = format!("--sysroot={}", mirror.display());

    let mut cmd = Command::new(&real_clippy);
    cmd.env("SYSROOT", &mirror);
    cmd.arg(&mirror_rustc);
    cmd.arg(&sysroot_arg);
    cmd.args(args);
    run_or_exec(cmd, "clippy-driver")
}

/// Drop cargo's prepended `rustc_path` arg and exec it, without the
/// `SanitizerCoverage` flags when the unit's crate is one
/// `SERAPH_SHIM_UNINSTRUMENTED` names. Never returns on success.
fn exec_sancov_rustc(mut args: Vec<OsString>) -> !
{
    if args.is_empty()
    {
        die(
            "sancov-rustc: expected at least one arg (rustc_path injected by cargo's \
             RUSTC_WORKSPACE_WRAPPER)",
        );
    }
    let rustc = args.remove(0);
    let uninstrumented = env::var(ENV_UNINSTRUMENTED).unwrap_or_default();
    let mut cmd = Command::new(&rustc);
    cmd.args(unit_args(args, &uninstrumented));
    run_or_exec(cmd, "rustc")
}

/// The rustc arguments of a unit: `args` unchanged, or without the
/// `SanitizerCoverage` flags when `--crate-name` names a crate of the
/// comma-separated list `uninstrumented`.
fn unit_args(args: Vec<OsString>, uninstrumented: &str) -> Vec<OsString>
{
    let mut rest = args.iter();
    let crate_name = rest
        .by_ref()
        .find(|arg| *arg == "--crate-name")
        .and_then(|_| rest.next())
        .and_then(|name| name.to_str());
    let skip = crate_name.is_some_and(|name| uninstrumented.split(',').any(|s| s == name));
    if !skip
    {
        return args;
    }
    args.into_iter()
        .filter(|arg| {
            let bytes = arg.as_encoded_bytes();
            bytes != b"-Cpasses=sancov-module"
                && !bytes.starts_with(b"-Cllvm-args=-sanitizer-coverage-")
        })
        .collect()
}

/// Drop cargo's prepended `rustc_path` arg and run it on the unit, each of
/// the unit's functions given the `hw-shadow-stack` attribute. An invocation
/// that builds no code (cargo's probes, a host unit, which `RUSTFLAGS` do
/// not reach) is passed on unchanged.
fn shadow_stack_rustc(mut args: Vec<OsString>) -> !
{
    if args.is_empty()
    {
        die(
            "shadow-stack-rustc: expected at least one arg (rustc_path injected by cargo's \
             RUSTC_WRAPPER)",
        );
    }
    let rustc = args.remove(0);
    let Some(stem) = listed_unit(&args)
    else
    {
        let mut cmd = Command::new(&rustc);
        cmd.args(args);
        run_or_exec(cmd, "rustc")
    };

    let ir = stem.with_extension("functions.ll");
    let listing = Command::new(&rustc)
        .args(listing_args(&args, &ir))
        .output()
        .unwrap_or_else(|e| die(&format!("shadow-stack-rustc: running rustc failed: {e}")));
    if !listing.status.success()
    {
        // The unit's own errors, which its second compile would repeat.
        let _ = std::io::stderr().write_all(&listing.stderr);
        exit(listing.status.code().unwrap_or(2));
    }
    let text = std::fs::read_to_string(&ir).unwrap_or_else(|e| {
        die(&format!(
            "shadow-stack-rustc: reading {}: {e}",
            ir.display()
        ))
    });
    let _ = std::fs::remove_file(&ir);
    let list = stem.with_extension("shadow-stack.csv");
    let rows = attribute_rows(&text).unwrap_or_else(|line| {
        die(&format!(
            "shadow-stack-rustc: no plain function name in `{line}`"
        ))
    });
    std::fs::write(&list, rows).unwrap_or_else(|e| {
        die(&format!(
            "shadow-stack-rustc: writing {}: {e}",
            list.display()
        ))
    });

    exit(run_listed(&rustc, &with_list(args, &list)))
}

/// Run `rustc` on `args`, pass its stderr on as it comes (cargo reads the
/// artifact notices there), and return the exit code: rustc's own, or 2 when
/// LLVM could not use the list as written, since a function would then be
/// built without the attribute.
fn run_listed(rustc: &OsString, args: &[OsString]) -> i32
{
    let mut child = Command::new(rustc)
        .args(args)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| die(&format!("shadow-stack-rustc: running rustc failed: {e}")));
    let mut complained = false;
    if let Some(stderr) = child.stderr.take()
    {
        for line in BufReader::new(stderr).split(b'\n')
        {
            let Ok(mut line) = line
            else
            {
                break;
            };
            complained |= line
                .windows(LLVM_LIST_COMPLAINT.len())
                .any(|window| window == LLVM_LIST_COMPLAINT);
            line.push(b'\n');
            let _ = std::io::stderr().write_all(&line);
        }
    }
    let status = child
        .wait()
        .unwrap_or_else(|e| die(&format!("shadow-stack-rustc: waiting for rustc: {e}")));
    match status.code()
    {
        Some(0) if complained =>
        {
            eprintln!("shadow-stack-rustc: LLVM did not apply the whole list (above)");
            2
        }
        Some(code) => code,
        None => 2,
    }
}

/// The value of the option `name` in `args`, given as `name value` or as
/// `name=value`.
fn option<'a>(args: &'a [OsString], name: &str) -> Option<&'a str>
{
    args.iter().enumerate().find_map(|(index, arg)| {
        let rest = arg.to_str()?.strip_prefix(name)?;
        if rest.is_empty()
        {
            args.get(index.checked_add(1)?)?.to_str()
        }
        else
        {
            rest.strip_prefix('=')
        }
    })
}

/// The path, less its extension, of the files `shadow-stack-rustc` writes for
/// the unit `args` compile, beside the unit's own artifacts; `None` when
/// `args` do not carry the placeholder or build no code.
fn listed_unit(args: &[OsString]) -> Option<PathBuf>
{
    if !args.iter().any(|arg| arg == SHADOW_STACK_PLACEHOLDER)
        || !option(args, "--emit")?
            .split(',')
            .any(|kind| kind == "link")
    {
        return None;
    }
    let suffix = args
        .iter()
        .find_map(|arg| arg.to_str()?.strip_prefix("extra-filename="))
        .unwrap_or_default();
    let name = option(args, "--crate-name")?;
    Some(Path::new(option(args, "--out-dir")?).join(format!("{name}{suffix}")))
}

/// The arguments that write the unit's LLVM IR, before any LLVM pass, to
/// `ir`: `args` without what names the unit's artifacts, what splits or
/// caches its code, and what only its second compile should report.
fn listing_args(args: &[OsString], ir: &Path) -> Vec<OsString>
{
    const CODEGEN: [&str; 6] = [
        "lto",
        "linker-plugin-lto",
        "embed-bitcode",
        "codegen-units",
        "incremental",
        "save-temps",
    ];
    let dropped = |value: &str| {
        CODEGEN.iter().any(|name| {
            value
                .strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
        })
    };
    let mut out = Vec::with_capacity(args.len());
    let mut rest = args.iter().peekable();
    while let Some(arg) = rest.next()
    {
        let text = arg.to_str().unwrap_or_default();
        match text
        {
            "--emit" | "--out-dir" =>
            {
                rest.next();
            }
            "-C" if rest.peek().and_then(|v| v.to_str()).is_some_and(dropped) =>
            {
                rest.next();
            }
            SHADOW_STACK_PLACEHOLDER =>
            {}
            _ if text.starts_with("--emit=")
                || text.starts_with("--out-dir=")
                || text.strip_prefix("-C").is_some_and(dropped) =>
            {}
            _ => out.push(arg.clone()),
        }
    }
    let mut emit = OsString::from("--emit=llvm-ir=");
    emit.push(ir);
    out.push(emit);
    out.extend(
        [
            "-Cno-prepopulate-passes",
            "-Ccodegen-units=1",
            "--cap-lints",
            "allow",
        ]
        .map(OsString::from),
    );
    out
}

/// `args` with the placeholder replaced by the argument that names `list`.
fn with_list(args: Vec<OsString>, list: &Path) -> Vec<OsString>
{
    args.into_iter()
        .map(|arg| {
            if arg == SHADOW_STACK_PLACEHOLDER
            {
                let mut named = OsString::from("-Cllvm-args=-forceattrs-csv-path=");
                named.push(list);
                named
            }
            else
            {
                arg
            }
        })
        .collect()
}

/// LLVM's list for the functions the IR text `ir` defines: one
/// `<function>,hw-shadow-stack=true` row each.
///
/// # Errors
///
/// Returns the line of a definition whose name the list cannot carry: one
/// that holds an escape or the list's own separator.
fn attribute_rows(ir: &str) -> Result<String, &str>
{
    let mut rows = String::new();
    for line in ir.lines().filter(|line| line.starts_with("define "))
    {
        let name = line
            .split_once('@')
            .and_then(|(_, rest)| match rest.strip_prefix('"')
            {
                Some(quoted) => quoted.split_once('"'),
                None => rest.split_once('('),
            })
            .map(|(name, _)| name)
            .filter(|name| !name.is_empty() && !name.contains(['\\', ',']))
            .ok_or(line)?;
        rows.push_str(name);
        rows.push_str(",hw-shadow-stack=true\n");
    }
    Ok(rows)
}

/// Read a required env var and return it as a `PathBuf`. Dies with
/// a clear message naming the missing var if unset.
fn required_env_path(name: &str) -> PathBuf
{
    match env::var_os(name)
    {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => die(&format!(
            "seraph-wrapper-shim: required env var {name} is not set \
             (xtask should set this before invoking cargo)"
        )),
    }
}

/// Replace the current process with `cmd` on Unix (`exec(3)`) or
/// spawn-and-mirror-exit-code on Windows.
#[cfg(unix)]
fn run_or_exec(mut cmd: Command, label: &str) -> !
{
    use std::os::unix::process::CommandExt;
    let err = cmd.exec();
    die(&format!("seraph-wrapper-shim: exec {label} failed: {err}"));
}

#[cfg(not(unix))]
fn run_or_exec(mut cmd: Command, label: &str) -> !
{
    match cmd.status()
    {
        Ok(s) => exit(s.code().unwrap_or(2)),
        Err(e) => die(&format!("seraph-wrapper-shim: spawn {label} failed: {e}")),
    }
}

fn die(msg: &str) -> !
{
    eprintln!("{msg}");
    exit(2);
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn words(args: &[&str]) -> Vec<OsString>
    {
        args.iter().map(OsString::from).collect()
    }

    // Defect caught: the engine compiled with SanitizerCoverage, whose
    // callbacks would then call themselves, or a crate under test compiled
    // without it.
    #[test]
    fn only_a_listed_crate_loses_the_coverage_flags()
    {
        let unit = |name| {
            words(&[
                "--crate-name",
                name,
                "-Cpasses=sancov-module",
                "-Cllvm-args=-sanitizer-coverage-level=3",
                "-Cllvm-args=-other",
                "src/lib.rs",
            ])
        };
        let list = "fuzz_engine,___";
        assert_eq!(
            unit_args(unit("fuzz_engine"), list),
            words(&[
                "--crate-name",
                "fuzz_engine",
                "-Cllvm-args=-other",
                "src/lib.rs"
            ])
        );
        assert_eq!(unit_args(unit("blockd_gpt"), list), unit("blockd_gpt"));
        assert_eq!(unit_args(unit("fuzz"), list), unit("fuzz"));
        assert_eq!(unit_args(words(&["-vV"]), list), words(&["-vV"]));
    }

    /// Cargo's arguments for a library unit of the riscv64 kernel build.
    fn kernel_unit() -> Vec<OsString>
    {
        words(&[
            "--crate-name",
            "kernel",
            "--edition=2024",
            "core/kernel/src/main.rs",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "lto=fat",
            "-C",
            "codegen-units=16",
            "-C",
            "metadata=8a5",
            "-C",
            "extra-filename=-8a5",
            "--out-dir",
            "/t/deps",
            SHADOW_STACK_PLACEHOLDER,
        ])
    }

    // Defect caught: a unit of the kernel image compiled without its list, or
    // a probe or a metadata-only unit compiled twice.
    #[test]
    fn a_unit_is_listed_when_it_carries_the_placeholder_and_links()
    {
        assert_eq!(
            listed_unit(&kernel_unit()),
            Some(PathBuf::from("/t/deps/kernel-8a5"))
        );
        let without = |gone: &str| {
            let mut args = kernel_unit();
            args.retain(|arg| arg != gone);
            args
        };
        assert_eq!(listed_unit(&without(SHADOW_STACK_PLACEHOLDER)), None);
        assert_eq!(listed_unit(&without("--emit=dep-info,metadata,link")), None);
        let mut check = without("--emit=dep-info,metadata,link");
        check.extend(words(&["--emit", "dep-info,metadata"]));
        assert_eq!(listed_unit(&check), None);
    }

    // Defect caught: a listing compile that overwrites the unit's artifacts,
    // splits its functions over files, or changes the metadata that every
    // symbol name is made from.
    #[test]
    fn the_listing_compile_keeps_the_unit_and_writes_only_its_ir()
    {
        assert_eq!(
            listing_args(&kernel_unit(), Path::new("/t/deps/kernel-8a5.functions.ll")),
            words(&[
                "--crate-name",
                "kernel",
                "--edition=2024",
                "core/kernel/src/main.rs",
                "-C",
                "opt-level=2",
                "-C",
                "metadata=8a5",
                "-C",
                "extra-filename=-8a5",
                "--emit=llvm-ir=/t/deps/kernel-8a5.functions.ll",
                "-Cno-prepopulate-passes",
                "-Ccodegen-units=1",
                "--cap-lints",
                "allow",
            ])
        );
        let real = with_list(
            kernel_unit(),
            Path::new("/t/deps/kernel-8a5.shadow-stack.csv"),
        );
        assert_eq!(
            real.last().and_then(|arg| arg.to_str()),
            Some("-Cllvm-args=-forceattrs-csv-path=/t/deps/kernel-8a5.shadow-stack.csv")
        );
        assert_eq!(real.len(), kernel_unit().len());
    }

    // Defect caught: a function left out of the list, a declaration or a
    // global put in it, or a name LLVM would read as another one.
    #[test]
    fn every_definition_is_listed_by_its_symbol()
    {
        let ir = "\
@_RNvC1a1G = internal global ptr @_RNvC1a1g, align 8
define hidden noundef range(i8 0, 3) i8 @_RNvC1a1f(ptr %x) unnamed_addr #0 {
  %y = call i64 @_RNvC1a1h(ptr @_RNvC1a1G)
}
declare i64 @_RNvC1a1h(ptr) #1
define internal void @\"_ZN4core3ptr13drop$LT$T$GT$E\"(ptr %x) {
";
        assert_eq!(
            attribute_rows(ir).unwrap(),
            "_RNvC1a1f,hw-shadow-stack=true\n\
             _ZN4core3ptr13drop$LT$T$GT$E,hw-shadow-stack=true\n"
        );
        assert_eq!(attribute_rows("declare void @f()\n").unwrap(), "");
        attribute_rows("define void @\"a\\22b\"() {").unwrap_err();
        attribute_rows("define void @\"a,b\"() {").unwrap_err();
        attribute_rows("define void {").unwrap_err();
    }
}
