// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/pstore_logd.rs

//! logd's persistent store across a kernel fault. Both arches.
//!
//! Proves that lines logd retained before the kernel took its fatal path are
//! shown after the next boot, and that an orderly end clears them
//! (services/logd/docs/sinks.md § Persistent store). Stages the
//! `pstore-writer` fixture's recipe (svctest's `pstore-writer` role, seeded
//! with `pwrmgr.shutdown` and `logd.query`) into the boot set, repacks the
//! disk images in the layout they have, and boots one QEMU with a QMP socket
//! and the gdbstub, without `-no-reboot`, so a reset restarts the guest on
//! the same serial stream:
//!
//! 1. **Boot 1.** The fixture finds no slot of a previous boot, logs
//!    [`MARKS`] lines, each with a nonce it draws, and the line that counts
//!    them. The host then stops the VM over the gdbstub, moves the boot CPU
//!    from the idle loop's halt to address 0, which no kernel mapping holds
//!    (the wedge case's move, [`super::wedge::move_idle_cpu`]), and waits
//!    for the end of the kernel's report of the instruction fault, after
//!    which the fatal path halts the CPU, before a QMP `system_reset`: a
//!    reset is sent to a guest that writes nothing more.
//! 2. **Boot 2.** The kernel keeps the region at boot count 1, and serial
//!    must show logd's `previous boot: <n> lines follow` notice, every mark
//!    with the nonce, and `previous boot: end`, before the fixture, finding
//!    the previous boot's slots, sends pwrmgr `REBOOT`: an orderly end,
//!    which clears the ring before the reset.
//! 3. **Boot 3.** The kernel keeps the region at boot count 2, and serial
//!    shows no `previous boot` line before the fixture's marks again.
//!
//! The serial log is saved under `target/xtask/test/pstore-logd/<arch>/`.
//! The fixture's recipe is always removed and the images repacked in that
//! layout afterwards. A pure runner: requires a populated sysroot with the
//! default boot set packed.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::error::{Context as _, Result, bail};

use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::DiskLayout;
use crate::qemu::{Firmware, GdbMode, validate_sysroot_for_launch};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

use super::pstore::{KernelLine, OnReset, Serial, launch, open_log, parse_kernel_line};
use super::wedge::{Image, image_spans, move_idle_cpu, parse_boot};

/// The fixture's recipe, as `cargo xtask build` installs it under
/// `system/config/svcmgr/tests/`, staged into `system/config/svcmgr/services/` for the boot.
const RECIPE: &str = "pstore-writer.svc";

/// How many marks the fixture logs. Kept in sync with
/// `services/svctest/src/phases/pstore_writer.rs`, as are the fixture's
/// lines below.
const MARKS: u32 = 16;

/// The fixture's line after its marks, which carries the nonce.
const WRITTEN_MARKER: &str = "marks written count=";

/// The fixture's line before it sends `REBOOT`.
const REBOOT_MARKER: &str = "reboot requested previous_slots=";

/// The last line of the kernel's report of an unhandled kernel exception
/// (`core/kernel/src/arch/*/` `KERNEL EXCEPTION`, then `fatal`), after
/// which the CPU halts.
const FAULT_MARKER: &str = "FATAL: unhandled kernel exception";

/// logd's notices around the previous boot's entries. Kept in sync with
/// `logd_codec::pstore` (`follow_text`, `END_TEXT`).
const PREVIOUS_TOPIC: &str = "previous boot: ";
const FOLLOW_TEXT: &str = " lines follow";
const END_TEXT: &str = "previous boot: end";

/// Where the boot CPU is moved: no kernel mapping holds address 0, so its
/// next fetch is a kernel instruction fault.
const FAULT_PC: u64 = 0;

/// Budget for a boot to reach the fixture's line.
const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// Budget from the move to the kernel's report.
const FAULT_TIMEOUT: Duration = Duration::from_mins(1);

/// Budget for QEMU to exit after `quit`.
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Time after the fixture's line for the boot's last services to go idle.
const SETTLE: Duration = Duration::from_secs(2);

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    let kernel_path = ctx.sysroot_efi_seraph().join("kernel");
    let kernel =
        fs::read(&kernel_path).with_context(|| format!("reading {}", kernel_path.display()))?;
    let image = image_spans(&kernel)
        .with_context(|| format!("finding the kernel functions in {}", kernel_path.display()))?;
    let dir = ctx
        .target_dir
        .join("xtask")
        .join("test")
        .join("pstore-logd")
        .join(args.arch.to_string());
    match fs::remove_dir_all(&dir)
    {
        Ok(()) =>
        {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
        {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
    }
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    // Held until the case returns, after its QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let services = ctx.sysroot.join("system/config/svcmgr");
    let staged = services.join("services").join(RECIPE);
    let source = services.join("tests").join(RECIPE);
    // Read before staging, so a failed staging repack cannot change the
    // layout the restore writes.
    let layout = crate::disk::current_layout(ctx)?;
    fs::copy(&source, &staged)
        .with_context(|| format!("staging {} as {}", source.display(), staged.display()))?;
    let booted = crate::disk::create_disk_image(ctx, args.arch, layout)
        .and_then(|()| boots(ctx, args, &image, layout, &dir));
    // Restore first, and surface its failure ahead of the boots': a recipe
    // left staged would log marks, or reboot, in every later boot.
    fs::remove_file(&staged)
        .with_context(|| format!("removing {}", staged.display()))
        .and_then(|()| crate::disk::create_disk_image(ctx, args.arch, layout))
        .context("restoring the disk images without the fixture")?;
    booted.with_context(|| format!("pstore-logd test: FAIL (log under {})", dir.display()))?;
    step(
        "pstore-logd test: PASS (lines retained before a kernel fault shown after the reset, none \
         after an orderly end)",
    );
    Ok(())
}

/// The three boots of one QEMU (module documentation).
fn boots(
    ctx: &Context,
    args: &CaseArgs,
    image: &Image,
    layout: DiskLayout,
    dir: &Path,
) -> Result<()>
{
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    let firmware = Firmware::prepare(ctx, args.arch)?;
    // Declared before the guest, so they are removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let qmp_sock = sockets.socket("pstore-logd.qmp")?;
    let gdb_sock = sockets.socket("pstore-logd.gdb")?;
    let vars = firmware.launch_vars()?;
    let data_image = layout.second_image(ctx);
    let guest = launch(
        &qemu_binary,
        ctx,
        args,
        &firmware,
        vars.path(),
        data_image.as_deref(),
        &qmp_sock,
        GdbMode::Unix(&gdb_sock),
        OnReset::Restart,
    )?;
    let mut serial = Serial {
        guest,
        log: open_log(dir, "boots")?,
    };

    step("pstore-logd test: boot 1 (the fixture's marks)");
    let one = serial
        .until(WRITTEN_MARKER, BOOT_TIMEOUT)
        .context("boot 1")?;
    let nonce = nonce_of(&one).context("boot 1: the fixture's line names no nonce")?;
    let boot = parse_boot(&one).context("boot 1")?;
    let &(_, hw_id) = boot.cpus.first().context("boot 1 named no CPU")?;
    thread::sleep(SETTLE);
    let pc = move_idle_cpu(&gdb_sock, args.arch, hw_id, image, boot.slide, FAULT_PC)?;
    step(&format!(
        "pstore-logd test: moved CPU 0 from the idle halt at {pc:#x} to {FAULT_PC:#x}; waiting \
         for the kernel's report"
    ));
    serial
        .until(FAULT_MARKER, FAULT_TIMEOUT)
        .context("the kernel's fault report")?;

    step("pstore-logd test: warm reset");
    qmp::system_reset(&qmp_sock)?;
    let two = serial
        .until(REBOOT_MARKER, BOOT_TIMEOUT)
        .context("boot 2")?;
    judge_shown(&two, &nonce).context("boot 2")?;

    step("pstore-logd test: boot 3 (after the fixture's REBOOT)");
    let three = serial
        .until(WRITTEN_MARKER, BOOT_TIMEOUT)
        .context("boot 3")?;
    judge_cleared(&three).context("boot 3")?;

    qmp::quit(&qmp_sock)?;
    serial.guest.wait_exit(EXIT_TIMEOUT)
}

/// The nonce of the fixture's last line among `lines` holding
/// [`WRITTEN_MARKER`], as it prints it.
fn nonce_of(lines: &[String]) -> Option<String>
{
    let line = lines.iter().rev().find(|l| l.contains(WRITTEN_MARKER))?;
    let (_, rest) = line.split_once(" nonce=")?;
    let nonce = rest.split_whitespace().next()?;
    (!nonce.is_empty()).then(|| nonce.to_owned())
}

/// The kernel's pstore line among `lines`.
fn kernel_line(lines: &[String]) -> Option<KernelLine>
{
    lines.iter().find_map(|l| parse_kernel_line(l))
}

/// Fail unless the boot of `lines`, the first after the fault, kept the
/// region at boot count 1 and shows logd's previous-boot section holding
/// every mark with `nonce`.
fn judge_shown(lines: &[String], nonce: &str) -> Result<()>
{
    let kernel = kernel_line(lines);
    if kernel != Some(KernelLine::Kept { boot_count: 1 })
    {
        bail!("the kernel's pstore line is {kernel:?}, not the region kept at boot count 1");
    }
    let Some(start) = lines
        .iter()
        .position(|l| l.contains(PREVIOUS_TOPIC) && l.trim_end().ends_with(FOLLOW_TEXT))
    else
    {
        bail!("no {PREVIOUS_TOPIC:?}...{FOLLOW_TEXT:?} line");
    };
    let Some(len) = lines
        .iter()
        .skip(start)
        .position(|l| l.trim_end().ends_with(END_TEXT))
    else
    {
        bail!("no {END_TEXT:?} line after the previous boot's lines");
    };
    let section = lines
        .get(start..start.saturating_add(len))
        .unwrap_or_default();
    let missing: Vec<u32> = (1..=MARKS)
        .filter(|index| {
            let mark = format!("mark index={index} nonce={nonce}");
            !section.iter().any(|l| l.trim_end().ends_with(&mark))
        })
        .collect();
    if !missing.is_empty()
    {
        bail!("the previous boot's lines lack the marks {missing:?} with nonce {nonce}");
    }
    Ok(())
}

/// Fail unless the boot of `lines`, the one after the orderly end, kept the
/// region at boot count 2 and shows no previous-boot line.
fn judge_cleared(lines: &[String]) -> Result<()>
{
    let kernel = kernel_line(lines);
    if kernel != Some(KernelLine::Kept { boot_count: 2 })
    {
        bail!("the kernel's pstore line is {kernel:?}, not the region kept at boot count 2");
    }
    if let Some(line) = lines.iter().find(|l| l.contains(PREVIOUS_TOPIC))
    {
        bail!("a previous-boot line after the orderly end: {line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    const NONCE: &str = "0x00c0ffee00c0ffee";

    fn boot(kernel_count: u32, section: &[String]) -> Vec<String>
    {
        let mut lines = vec![
            format!("[ 0.2] kernel: pstore: 64 KiB region kept, boot count {kernel_count}"),
            "[ 1.0] INFO   [logd]   unrelated".to_owned(),
        ];
        lines.extend_from_slice(section);
        lines.push(format!("[ 2.0] INFO   [pstore-writer] {REBOOT_MARKER}3"));
        lines
    }

    fn section(marks: impl Iterator<Item = u32>) -> Vec<String>
    {
        let mut lines = vec!["[ 1.1] NOTICE [logd]   previous boot: 40 lines follow".to_owned()];
        lines.extend(
            marks.map(|i| format!("[ 0.9] INFO   [pstore-writer] mark index={i} nonce={NONCE}")),
        );
        lines.push(format!("[ 1.1] NOTICE [logd]   {END_TEXT}"));
        lines
    }

    #[test]
    fn the_nonce_is_read_from_the_fixtures_line()
    {
        let lines = vec![format!(
            "[ 3.0] INFO   [pstore-writer] marks written count=16 nonce={NONCE}"
        )];
        assert_eq!(nonce_of(&lines).as_deref(), Some(NONCE));
        assert_eq!(nonce_of(&["marks written count=16".to_owned()]), None);
    }

    #[test]
    fn every_mark_inside_the_section_passes()
    {
        judge_shown(&boot(1, &section(1..=MARKS)), NONCE).unwrap();
    }

    // Defect caught: a mark lost from the previous boot's lines, or one shown
    // outside logd's section, read as shown.
    #[test]
    fn a_missing_mark_or_one_outside_the_section_fails()
    {
        let err = judge_shown(&boot(1, &section(2..=MARKS)), NONCE).unwrap_err();
        assert!(format!("{err:#}").contains("[1]"), "{err:#}");
        let mut lines = section(2..=MARKS);
        lines.push(format!("mark index=1 nonce={NONCE}"));
        judge_shown(&boot(1, &lines), NONCE).unwrap_err();
        judge_shown(&boot(1, &section(1..=MARKS)), "0x1").unwrap_err();
    }

    #[test]
    fn a_section_without_its_notices_or_a_fresh_region_fails()
    {
        let mut no_end = section(1..=MARKS);
        no_end.pop();
        judge_shown(&boot(1, &no_end), NONCE).unwrap_err();
        judge_shown(&boot(1, &section(1..=MARKS)[1..]), NONCE).unwrap_err();
        judge_shown(&boot(2, &section(1..=MARKS)), NONCE).unwrap_err();
    }

    #[test]
    fn the_boot_after_an_orderly_end_shows_no_previous_line()
    {
        judge_cleared(&boot(2, &[])).unwrap();
        judge_cleared(&boot(2, &section(1..=MARKS))).unwrap_err();
        judge_cleared(&boot(1, &[])).unwrap_err();
    }
}
