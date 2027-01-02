// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/fs_persist.rs

//! Filesystem changes across a reboot. Both arches.
//!
//! Boots one disk image twice and checks that what the first boot wrote is on
//! the disk and is what the second reads
//! (docs/testing.md § Filesystem changes across a reboot). The image is
//! svctest's with the `fs-persist` set ([`Set::FsPersist`]), which runs the
//! phases `fs_persist_verify` and `fs_persist_write` alone after svctest's
//! startup:
//!
//! 1. **Boot 1.** svctest finds no marker, writes the files of
//!    [`svctest_fixtures::persist`] on the root and the data partition, and
//!    powers the machine off.
//! 2. **On the host.** A copy of the image is kept as [`KEPT_IMAGE`] and checked:
//!    every FAT volume as the check of a pack's images checks it
//!    ([`image_check::check_volumes`]), then the files themselves, byte for
//!    byte, with no other file beside them ([`judge_files`]). The checks read
//!    the copy, so the second boot starts from the image as the first left it.
//! 3. **Boot 2.** svctest finds the marker and reads every file back.
//!
//! The two boots share one variable store, as one machine's do. The case stages
//! svctest in a copy of the sysroot and packs an image of its own, both under
//! `target/xtask/fs-persist/`, so it writes neither the checkout's sysroot nor
//! its images. That directory is removed when the case passes and kept when it
//! fails; the serial logs are under `target/xtask/test/fs-persist/<arch>/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use svctest_fixtures::Set;
use svctest_fixtures::persist::{DIRS, Dir, Partition, VERIFIED, WRITTEN, held};

use crate::arch::Arch;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::{DataPlacement, DiskLayout};
use crate::error::{Context as _, Result, bail, ensure};
use crate::guest::Guest;
use crate::image_check;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, build_qemu_argv,
    validate_sysroot_for_launch,
};
use crate::svctest_stage;
use crate::util::{require_tool, step};

use super::lanes::copy_tree;
use super::pstore::open_log;

/// svctest's terminal markers (docs/testing.md § Reporting marker).
const PASS_MARKER: &str = "[svctest] ALL TESTS PASSED";
const FAIL_MARKER: &str = "[svctest] SOME TESTS FAILED";

/// Budget for a boot to reach svctest's terminal marker.
const BOOT_TIMEOUT: Duration = Duration::from_mins(4);

/// Budget from the marker to QEMU's exit at the guest's power-off.
const EXIT_TIMEOUT: Duration = Duration::from_mins(1);

/// The copy of the image the first boot left, in the case's directory.
const KEPT_IMAGE: &str = "after-boot-1.img";

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let layout = DiskLayout {
        data: DataPlacement::MainImage,
        ..crate::disk::current_layout(ctx)?
    };
    let logs = ctx
        .target_dir
        .join("xtask")
        .join("test")
        .join("fs-persist")
        .join(args.arch.to_string());
    remove_dir(&logs)?;
    fs::create_dir_all(&logs).with_context(|| format!("creating {}", logs.display()))?;
    let work = ctx.target_dir.join("xtask").join("fs-persist");
    // What an earlier failed run kept.
    remove_dir(&work)?;

    boots(ctx, args, layout, &work, &logs).with_context(|| {
        format!(
            "fs-persist test: FAIL (logs under {}, images under {})",
            logs.display(),
            work.display()
        )
    })?;
    remove_dir(&work)?;
    step("fs-persist test: PASS (the first boot's files on the disk and read by the second)");
    Ok(())
}

/// Remove the directory `dir` and what it holds, if it is there.
fn remove_dir(dir: &Path) -> Result<()>
{
    match fs::remove_dir_all(dir)
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", dir.display())),
    }
}

/// Pack the case's image in `work`, and make its two boots with the host's
/// checks between them (module documentation).
fn boots(ctx: &Context, args: &CaseArgs, layout: DiskLayout, work: &Path, logs: &Path)
-> Result<()>
{
    // The build's own directory holds the signing keys.
    let own = Context {
        target_dir: ctx.target_dir.clone(),
        ..Context::at(work.to_path_buf())
    };
    copy_tree(&ctx.sysroot, &own.sysroot).context("copying the sysroot")?;
    svctest_stage::stage(&own.sysroot, Set::FsPersist)?;
    svctest_stage::stage_machine_local_request(&own, args.arch)?;
    crate::disk::create_disk_image(&own, args.arch, layout)?;

    let firmware = Firmware::prepare(ctx, args.arch)?;
    // One store for the two boots, removed after the second.
    let vars = firmware.launch_vars()?;

    step("fs-persist test: boot 1, which writes the files");
    let lines = boot(&own, args, &firmware, vars.path(), logs, "boot-1")?;
    judge_boot(&lines, WRITTEN, VERIFIED).context("boot 1")?;

    let image = own.disk_image();
    let kept = work.join(KEPT_IMAGE);
    fs::copy(&image, &kept)
        .with_context(|| format!("copying {} to {}", image.display(), kept.display()))?;
    let (volumes, checked) = image_check::check_volumes(&kept, None, &work.join("volumes"))
        .context("the image the first boot left")?;
    for dir in DIRS
    {
        let files = match dir.partition
        {
            Partition::Root => &volumes.root,
            Partition::Data => &volumes.data,
        };
        judge_files(files, dir).context("the image the first boot left")?;
    }
    step(&format!(
        "fs-persist test: fsck.fat passed the {checked} FAT volumes the first boot left, which \
         hold its files"
    ));

    step("fs-persist test: boot 2, which reads the files back");
    let lines = boot(&own, args, &firmware, vars.path(), logs, "boot-2")?;
    judge_boot(&lines, VERIFIED, WRITTEN).context("boot 2")
}

/// Boot the image of `own` to svctest's terminal marker and on to QEMU's exit at
/// the guest's power-off, its serial log saved as `<logs>/<name>.log`; the
/// boot's lines.
///
/// # Errors
/// When no terminal marker arrives in time, or QEMU does not exit after it, or
/// exits with a failure.
fn boot(
    own: &Context,
    args: &CaseArgs,
    firmware: &Firmware,
    vars: &Path,
    logs: &Path,
    name: &str,
) -> Result<Vec<String>>
{
    let mut log = open_log(logs, name)?;
    let mut guest = launch(own, args, &firmware.code, vars)?;
    let start = Instant::now();
    let mut lines = Vec::new();
    loop
    {
        let left = BOOT_TIMEOUT.saturating_sub(start.elapsed());
        let Some(line) = guest.line_within(left).with_context(|| name.to_owned())?
        else
        {
            bail!("{name}: no terminal marker of svctest within {BOOT_TIMEOUT:?}");
        };
        writeln!(log, "{line}").context("writing the serial log")?;
        let ended = line.contains(PASS_MARKER) || line.contains(FAIL_MARKER);
        lines.push(line);
        if ended
        {
            break;
        }
    }
    // The image is whole only once the guest has powered off.
    let end = Instant::now();
    while let Ok(Some(line)) = guest.line_within(EXIT_TIMEOUT.saturating_sub(end.elapsed()))
    {
        writeln!(log, "{line}").context("writing the serial log")?;
    }
    let status = guest
        .exit_within(EXIT_TIMEOUT.saturating_sub(end.elapsed()))?
        .with_context(|| format!("{name}: no power-off within {EXIT_TIMEOUT:?} of the marker"))?;
    ensure!(status.success(), "{name}: QEMU ended with {status}");
    Ok(lines)
}

/// Launch QEMU on the image of `own`, with the variable store `vars`.
fn launch(own: &Context, args: &CaseArgs, firmware_code: &Path, vars: &Path) -> Result<Guest>
{
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    let disk_path = own.disk_image();
    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: None,
        firmware_code_path: firmware_code,
        firmware_vars_path: vars,
        smm: false,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Off,
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: (args.arch == Arch::X86_64).then_some("auto"),
        incoming: None,
        riscv_mmu: args.riscv_mmu,
        riscv_zkr: crate::qemu::RiscvZkr::On,
        riscv_zicfiss: crate::qemu::RiscvZicfiss::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: args.x86_paging,
        x86_shadow_stack: crate::qemu::X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(own),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let child = Command::new(&qemu_binary)
        .args(build_qemu_argv(&spec)?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", qemu_binary.display()))?;
    Guest::from_child(child)
}

/// Fail unless svctest passed the boot of `lines` and logged `owed`, and not
/// `other`, the line of the other boot's work.
fn judge_boot(lines: &[String], owed: &str, other: &str) -> Result<()>
{
    let has = |text: &str| lines.iter().any(|line| line.contains(text));
    ensure!(
        has(PASS_MARKER) && !has(FAIL_MARKER),
        "svctest did not pass"
    );
    ensure!(has(owed), "svctest did not log {owed:?}");
    ensure!(!has(other), "svctest logged {other:?}, the other boot's");
    Ok(())
}

/// Fail unless `files`, the files of the volume that holds `dir`, by path from
/// its root, hold under `dir` each file the write phase leaves there with its
/// bytes, and no other.
fn judge_files(files: &BTreeMap<String, Vec<u8>>, dir: Dir) -> Result<()>
{
    let prefix = format!("{}/", dir.volume_path);
    for file in held(dir)
    {
        let bytes = files
            .get(&format!("{prefix}{}", file.name))
            .with_context(|| format!("{}/{} is not on the disk", dir.path, file.name))?;
        if let Some(at) = file.first_difference(bytes)
        {
            bail!(
                "{}/{}, {} bytes on the disk and {} written, differs at byte {at}",
                dir.path,
                file.name,
                bytes.len(),
                file.len
            );
        }
    }
    let want: BTreeSet<&str> = held(dir).map(|file| file.name).collect();
    let others: Vec<&str> = files
        .keys()
        .filter_map(|path| path.strip_prefix(&prefix))
        .filter(|name| !want.contains(name))
        .collect();
    ensure!(
        others.is_empty(),
        "{} holds files no write left there: {}",
        dir.path,
        others.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests
{
    use svctest_fixtures::persist::{DATA_DIR, INLINE, REMOVED, RENAMED_FROM, ROOT_DIR};

    use super::*;

    fn lines(text: &[&str]) -> Vec<String>
    {
        text.iter()
            .map(|line| format!("[ 1.0] INFO   {line}"))
            .collect()
    }

    fn written(dir: Dir) -> BTreeMap<String, Vec<u8>>
    {
        held(dir)
            .map(|file| {
                let mut bytes = vec![0; file.len];
                file.fill(0, &mut bytes);
                (format!("{}/{}", dir.volume_path, file.name), bytes)
            })
            .chain([("/elsewhere.bin".to_owned(), vec![1])])
            .collect()
    }

    // Defect caught: a second boot that found no marker and wrote the files
    // again, or a first that wrote none, read as a pass.
    #[test]
    fn a_boot_passes_only_with_its_own_work_done()
    {
        let first = lines(&[WRITTEN, PASS_MARKER]);
        let second = lines(&[VERIFIED, PASS_MARKER]);
        judge_boot(&first, WRITTEN, VERIFIED).unwrap();
        judge_boot(&second, VERIFIED, WRITTEN).unwrap();
        judge_boot(&first, VERIFIED, WRITTEN).unwrap_err();
        judge_boot(&lines(&[PASS_MARKER]), WRITTEN, VERIFIED).unwrap_err();
        judge_boot(&lines(&[VERIFIED, WRITTEN, PASS_MARKER]), VERIFIED, WRITTEN).unwrap_err();
    }

    #[test]
    fn a_boot_svctest_failed_or_did_not_end_fails()
    {
        judge_boot(&lines(&[WRITTEN, FAIL_MARKER]), WRITTEN, VERIFIED).unwrap_err();
        judge_boot(&lines(&[WRITTEN]), WRITTEN, VERIFIED).unwrap_err();
    }

    #[test]
    fn the_files_as_written_pass()
    {
        for dir in DIRS
        {
            judge_files(&written(dir), dir).unwrap();
        }
    }

    #[test]
    fn a_missing_or_changed_file_fails()
    {
        for dir in DIRS
        {
            let path = format!("{}/{}", dir.volume_path, INLINE.name);
            let mut files = written(dir);
            files.get_mut(&path).unwrap()[7] ^= 1;
            let error = judge_files(&files, dir).unwrap_err().to_string();
            assert!(error.contains("differs at byte 7"), "{error}");
            files.remove(&path);
            let error = judge_files(&files, dir).unwrap_err().to_string();
            assert!(error.contains("is not on the disk"), "{error}");
        }
    }

    // Defect caught: a removed file, or the old name of a renamed one, still on
    // the disk.
    #[test]
    fn a_file_that_should_be_gone_fails()
    {
        for (dir, name) in [(ROOT_DIR, REMOVED.name), (DATA_DIR, RENAMED_FROM)]
        {
            let mut files = written(dir);
            files.insert(format!("{}/{name}", dir.volume_path), Vec::new());
            let error = judge_files(&files, dir).unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
        }
    }
}
