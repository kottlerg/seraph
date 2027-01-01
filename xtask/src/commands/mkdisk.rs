// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/mkdisk.rs

//! Mkdisk command: re-mirror `rootfs/` into `sysroot/`, re-synthesise test
//! fixtures, choose what the image boots (the harness whose bundle it
//! composes, the staging of a services-layer boot, svctest's or ubench's, the
//! bootloader's knobs, the log-level configuration), and
//! regenerate `disk.img` (and `disk-data.img` under `--split-data`) at the
//! requested block size without invoking cargo. The pack checks the images it
//! writes ([`crate::image_check`]). Hand-staging a test recipe (copying it
//! from `sysroot/system/config/svcmgr/tests/` into `sysroot/system/config/svcmgr/services/`)
//! requires `--repack-only`, since a normal re-mirror is authoritative and
//! would prune the hand-added file.
//!
//! `--repack-only` skips the `rootfs/` re-mirror and packs the sysroot as it
//! stands, except that the repository's data files (the log-level
//! configuration, or the file `--log-levels` names, and the platform tables)
//! are installed over their copies in either case. A normal re-mirror is
//! authoritative over the rootfs-managed subtrees (`system/config/`,
//! `system/tests/data/`, `data/`): it restores recipes that exist in `rootfs/` and removes sysroot ones that do
//! not. `--repack-only` lets a test boot compose a service
//! set that diverges from `rootfs/` — e.g. a default recipe removed, or a test
//! recipe hand-staged — by packing the staged sysroot without that pass.

use std::path::Path;

use crate::argparse::ValueEnum as _;
use crate::error::{Context as _, Result, bail};

use crate::built_from::{self, Rootfs};
use crate::bundle::Harness;
use crate::cli::MkdiskArgs;
use crate::context::Context as BuildContext;
use crate::disk;
use crate::esp::{self, Knob};
use crate::svctest_stage;
use crate::sysroot::{self, LOG_LEVELS};
use crate::util::step;

/// Entry point for `cargo xtask mkdisk`. Re-mirrors `rootfs/` into the
/// sysroot (including the test-fixture synthesis) unless `--repack-only`,
/// installs the repository's data files in either case, then the log-level
/// configuration `--log-levels` names over the repository's, records the
/// harness `--harness` names, stages the svctest boot with the fixture set
/// `--svctest` names, the ubench boot under `--ubench` or the usertest boot
/// under `--usertest`, stages exactly the
/// knobs `--knob` names, and
/// regenerates `disk.img` (and `disk-data.img` under `--split-data`) at the
/// requested block size. Cargo is not invoked; the existing per-arch sysroot
/// from a prior `cargo xtask build` is reused.
///
/// # Errors
///
/// When the sysroot was built for another architecture, a harness of the init
/// image is staged under the ktest bundle ([`check_staging`]), the
/// `--log-levels` file cannot be read or holds a line init's parser refuses,
/// and as [`sysroot::recorded_harness`], [`sysroot::install_rootfs`], [`svctest_stage::stage`],
/// [`svctest_stage::stage_ubench`], [`svctest_stage::stage_usertest`], [`esp::set_knobs`]
/// and [`disk::create_disk_image`] fail.
pub fn run(ctx: &BuildContext, args: &MkdiskArgs) -> Result<()>
{
    sysroot::check_arch(ctx, args.arch)?;
    // Checked before anything changes, so a refusal leaves the sysroot as it
    // was.
    if let Some(option) = staging_option(args)
    {
        let bundle = match args.harness
        {
            Some(harness) => harness,
            None => sysroot::recorded_harness(ctx)?,
        };
        check_staging(option, bundle)?;
    }
    let levels = args
        .log_levels
        .as_deref()
        .map(read_log_levels)
        .transpose()?;
    if args.repack_only
    {
        sysroot::install_data_files(ctx, args.arch)?;
    }
    else
    {
        sysroot::install_rootfs(ctx, args.arch)?;
        built_from::join_pack(
            ctx,
            Rootfs::Mirrored,
            crate::run_record::command_line(&ctx.root),
        )?;
    }
    if let Some(levels) = &levels
    {
        let installed = ctx.sysroot.join(LOG_LEVELS.relative());
        std::fs::write(&installed, levels)
            .with_context(|| format!("writing {}", installed.display()))?;
    }
    if let Some(harness) = args.harness
    {
        sysroot::record_harness(ctx, harness)?;
    }
    if let Some(set) = args.svctest
    {
        svctest_stage::stage(&ctx.sysroot, set.set())?;
        svctest_stage::stage_machine_local_request(ctx, args.arch)?;
    }
    if args.ubench
    {
        svctest_stage::stage_ubench(&ctx.sysroot)?;
    }
    if args.usertest
    {
        svctest_stage::stage_usertest(&ctx.sysroot)?;
    }
    esp::set_knobs(ctx, &args.knob)?;
    let layout = disk::DiskLayout {
        block_size: args.block_size,
        data: if args.split_data
        {
            disk::DataPlacement::SecondImage(disk::DataDisk::Slot)
        }
        else
        {
            disk::DataPlacement::MainImage
        },
    };
    disk::create_disk_image(ctx, args.arch, layout)?;
    step(&format!(
        "mkdisk complete ({}, harness={}, knobs={})",
        args.arch,
        sysroot::recorded_harness(ctx)?.name(),
        knob_names(&args.knob)
    ));
    Ok(())
}

/// The option of `args` that stages a harness init's services launch, if one
/// is given.
fn staging_option(args: &MkdiskArgs) -> Option<&'static str>
{
    if args.svctest.is_some()
    {
        Some("--svctest")
    }
    else if args.ubench
    {
        Some("--ubench")
    }
    else if args.usertest
    {
        Some("--usertest")
    }
    else
    {
        None
    }
}

/// Refuse `option`, which stages a harness init's services launch, for an
/// image whose bundle is `bundle`'s, when that is ktest's: its boot launches
/// no service, so what the option stages would never run.
///
/// # Errors
/// When `bundle` is ktest.
fn check_staging(option: &str, bundle: Harness) -> Result<()>
{
    if bundle == Harness::Ktest
    {
        bail!(
            "{option} stages a harness of the init image, and the image would boot ktest, which \
             launches no service: give `--harness init` with it"
        );
    }
    Ok(())
}

/// The log-level configuration at `path`, refused unless init's parser
/// accepts every line of it: init would report and ignore a refused line, so
/// the boot would run at levels the file does not state.
///
/// # Errors
///
/// When the file cannot be read, or init's parser refuses a line, naming the
/// line and why.
fn read_log_levels(path: &Path) -> Result<Vec<u8>>
{
    let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    check_log_levels(&text).with_context(|| format!("checking {}", path.display()))?;
    Ok(text)
}

/// Refuse `text` unless init's log-level parser accepts each of its lines.
///
/// # Errors
///
/// On the first line the parser refuses, naming it and why.
fn check_log_levels(text: &[u8]) -> Result<()>
{
    let mut refused = None;
    let _levels = init_log_levels::parse(text, |line, error| {
        refused.get_or_insert_with(|| {
            format!("{:?}: {}", String::from_utf8_lossy(line), error.describe())
        });
    });
    match refused
    {
        Some(line) => bail!("init's log-level parser refuses the line {line}"),
        None => Ok(()),
    }
}

/// `knobs` by name, comma-separated, or `none`.
fn knob_names(knobs: &[Knob]) -> String
{
    if knobs.is_empty()
    {
        return "none".to_owned();
    }
    knobs
        .iter()
        .map(|knob| knob.name())
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a harness of the init image staged into a sysroot whose
    // bundle is ktest's, recorded or named, so the pack boots ktest and the
    // staged harness never runs.
    #[test]
    fn a_staging_for_a_ktest_bundle_is_refused()
    {
        for option in ["--svctest", "--ubench", "--usertest"]
        {
            check_staging(option, Harness::Init).unwrap();
            let error = check_staging(option, Harness::Ktest)
                .unwrap_err()
                .to_string();
            assert!(error.starts_with(option), "{error}");
            assert!(error.contains("--harness init"), "{error}");
        }
    }

    // Defect caught: a configuration with a mistyped service or level packed,
    // so init ignores that line and the boot runs at levels the file does not
    // state.
    #[test]
    fn a_configuration_with_a_line_init_refuses_is_refused()
    {
        check_log_levels(b"# vfsd at debug\nvfsd = debug\n\nprocmgr = info\n").unwrap();
        for bad in [
            b"vfs = debug\n".as_slice(),
            b"vfsd = loud\n",
            b"vfsd debug\n",
        ]
        {
            let error = format!("{:#}", check_log_levels(bad).unwrap_err());
            assert!(error.contains("refuses the line"), "{error}");
        }
    }
}
