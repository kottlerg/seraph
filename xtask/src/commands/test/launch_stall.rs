// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/launch_stall.rs

//! Launch-stall test: svcmgr retries a restart whose binary was not read
//! because the root filesystem stalled, and the restart completes once the
//! stall ends (services/svcmgr/docs/restart-protocol.md § Launch retry).
//!
//! Stages the GDB stub service naming [`TARGET`] (`crate::debug_stub`) and
//! boots the default boot set headless, with a QMP socket, the debug port and
//! QEMU's stdin on the guest UART. Once the stub has attached, the host
//! connects over the debug port and detaches, releasing the target until the
//! system is up: the terminal's READY marker, svcmgr's reconciliation line and
//! the shell's prompt. Then, in the one boot:
//!
//! 1. QMP `block_set_io_throttle` limits the boot disk to one byte a second,
//!    and the shell runs a program no boot runs ([`STALL_COMMAND`]), so
//!    procmgr's read of its binary stalls in QEMU. The virtio-blk driver must
//!    log the request as in flight. fatfs answers its requests on one dispatch
//!    thread, so every later request of the root filesystem waits behind it.
//! 2. The host kills the target through the stub, as the `shutdown` case's
//!    core-death boots do: its main thread is moved to program counter 0 and
//!    faults. svcmgr restarts it; the walk to its binary waits on fatfs until
//!    vfsd's bound on a call that falls through to the root filesystem ends
//!    it, and svcmgr must log that the binary was not read and that the
//!    launch is retried ([`NOT_READ`]).
//! 3. The host lifts the limit, which restarts the held read. svcmgr's retry
//!    must restart the target ([`RESTARTED`]), and the shell must show its
//!    prompt again.
//!
//! svcmgr giving the launch up ([`GIVEN_UP`]), a `request lost` line of the
//! driver (`shell_serial::REQUEST_LOST`), or QEMU's exit fails the case at any
//! point. The stub's recipe is always removed again and the disk images
//! repacked in the layout they had.
//!
//! A pure runner: requires a populated sysroot from `cargo xtask build` with
//! the default boot set and a packed `disk.img` in the single-disk layout.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use super::shell_serial::{self, PROMPT, Serial};
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::debug_stub;
use crate::error::{Context as _, Result, bail};
use crate::guest::{QemuStderr, explain_exit};
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, X86Paging, X86ShadowStack, build_qemu_argv,
    validate_sysroot_for_launch,
};
use crate::qemu_gdb::Stub;
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// The service killed while the root filesystem stalls: restarted on failure
/// and not critical, so its restart is the launch under test and its absence
/// costs the boot nothing, and its main thread leaves every call within its
/// 10 s pace (`services/entropyd`), so the stub's kill, which waits for a
/// thread held in a call to return, reaches it.
const TARGET: &str = "entropyd";

/// Marker the guest `terminal` prints once it holds every driver cap. Kept in
/// sync with `services/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// svcmgr's line once its scan of the recipes is done. Kept in sync with
/// `services/svcmgr`.
const RECONCILED_MARKER: &str = "service(s) after reconciliation";

/// The drive the throttle is set on: the boot disk's name in QEMU's command
/// line (`xtask/src/qemu.rs`).
const DRIVE: &str = "hd0";

/// A throttle of one byte a second: every request after the first stalls
/// until the limit is lifted.
const STALL_BPS: u64 = 1;

/// The throttle's rate that lifts the limit.
const NO_LIMIT: u64 = 0;

/// The command that stalls the root filesystem: launches `fb-charset`, a
/// command of the base app `seraph.commands` that every image holds and no
/// boot runs, so procmgr's reads of its executable reach the disk.
const STALL_COMMAND: &str = "fb-charset";

/// The virtio-blk driver's line for a request still in flight 5 s after its
/// submission. Kept in sync with `services/drivers/virtio/blk`
/// (`STALLED_REQUEST`).
const IN_FLIGHT: &str = "request in flight: ";

/// svcmgr's line for a launch whose binary was not read and that it retries,
/// after the service's name. Kept in sync with `services/svcmgr/src/restart.rs`
/// (`not_read_retry`).
const NOT_READ: &str = ": binary not read, retry=";

/// svcmgr's line for a launch it gave up after its retries, after the
/// service's name. Kept in sync with `services/svcmgr/src/restart.rs`
/// (`not_read_retry`).
const GIVEN_UP: &str = ": binary not read after ";

/// svcmgr's line for a completed restart, before the service's name. Kept in
/// sync with `services/svcmgr/src/restart.rs`.
const RESTARTED: &str = "service restarted: ";

/// Budget for boot, up to the stub's attach, and again up to the READY
/// marker, the reconciliation line and the shell's prompt.
const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// Budget for the stub's first answer: the bytes wait in the port until the
/// stub reads them, after its look for the target at its start.
const FIRST_ANSWER_TIMEOUT: Duration = Duration::from_mins(2);

/// Budget for the stub's answer to each later request.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// Budget for the driver's in-flight line after the stalling command is
/// typed.
const IN_FLIGHT_TIMEOUT: Duration = Duration::from_mins(1);

/// Budget for svcmgr's retry line after the kill: vfsd's 10 s bound on the
/// walk, and the death's report before it. The driver gives a request up 50 s
/// after its submission, so the limit is lifted well before that.
const NOT_READ_TIMEOUT: Duration = Duration::from_secs(40);

/// Budget for the restart after the limit is lifted: the held read and the
/// walk waiting behind it complete, and a retry falls due within 2 s.
const RESTART_TIMEOUT: Duration = Duration::from_mins(1);

/// Budget for the shell's prompt once the restart is done.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    let layout = crate::disk::current_layout(ctx)?;
    // The throttle stalls the boot disk, which holds the root filesystem
    // only in the single-disk layout.
    if layout.second_image(ctx).is_some()
    {
        bail!(
            "the images are in the split-data layout; the launch-stall case boots the \
             single-disk layout (cargo xtask mkdisk --arch {})",
            args.arch
        );
    }
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let layout = debug_stub::stage(ctx, args.arch, TARGET)?;
    let result = boot(ctx, args);
    let unstaged = debug_stub::unstage(ctx, args.arch, layout)
        .context("restoring the disk images without the stub");
    result.and(unstaged)
}

/// Boot the images with the stub staged and run the steps (see the module
/// documentation).
fn boot(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let vars = firmware.launch_vars()?;

    let disk_path = ctx.disk_image();
    // Removed on every return, after QEMU is reaped below.
    let sockets = SocketDir::create()?;
    let qmp_path = sockets.socket("launch-stall.qmp")?;
    let debug_port = crate::util::debug_port_or_free(None)?;

    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: None,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars.path(),
        smm: firmware.smm,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Off,
        qmp_socket: Some(&qmp_path),
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: RiscvMmu::Sv48,
        riscv_zkr: RiscvZkr::On,
        riscv_zicfiss: RiscvZicfiss::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: X86Paging::Four,
        x86_shadow_stack: X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: Some(debug_port),
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;

    step("Launching QEMU for the launch-stall test (throttled disk, killed service)");
    let mut child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))?;
    let mut stderr = QemuStderr::take(&mut child);
    let stdout = child.stdout.take().context("QEMU stdout unavailable")?;
    // QEMU stdin feeds the guest UART receive path; the stalling command is
    // typed here.
    let qemu_stdin = child.stdin.take().context("QEMU stdin unavailable")?;
    let (mut serial, reader) = shell_serial::start(stdout, qemu_stdin, "launch-stall", &[GIVEN_UP]);

    let driven = drive(&mut serial, args, &qmp_path, debug_port)
        .map_err(|e| explain_exit(e, &mut child, stderr.as_mut()));

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();

    driven?;
    step(&format!(
        "launch-stall test: PASS ({TARGET}'s restart was retried while the root filesystem \
         stalled, and completed once it ended)"
    ));
    Ok(())
}

/// A line of the boot that the first steps wait for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mark
{
    /// The stub's attach to the target.
    Attached,
    /// The terminal's READY marker.
    Ready,
    /// svcmgr's reconciliation line.
    Reconciled,
    /// The shell's prompt.
    Prompt,
}

/// The marks the finished line `line` carries.
fn marks(line: &str) -> impl Iterator<Item = Mark>
{
    [
        (attach_line(line), Mark::Attached),
        (line.contains(READY_MARKER), Mark::Ready),
        (line.contains(RECONCILED_MARKER), Mark::Reconciled),
        (line.contains(PROMPT), Mark::Prompt),
    ]
    .into_iter()
    .filter_map(|(on, mark)| on.then_some(mark))
}

/// Whether `line` is the stub's line that it holds the target.
fn attach_line(line: &str) -> bool
{
    line.trim_end()
        .ends_with(&format!("{}{TARGET}", debug_stub::ATTACHED_MARKER))
}

/// Run the boot's steps on the guest whose serial stream is `serial`, with
/// the stub on the debug port `port` and QMP at `qmp_path`.
fn drive(serial: &mut Serial, args: &CaseArgs, qmp_path: &Path, port: u16) -> Result<()>
{
    let mut seen: Vec<Mark> = Vec::new();
    let note = |seen: &mut Vec<Mark>, text: &str, complete: bool| {
        if complete
        {
            seen.extend(marks(text));
        }
        else if text.contains(PROMPT)
        {
            seen.push(Mark::Prompt);
        }
    };
    serial
        .wait(BOOT_TIMEOUT, |text, complete| {
            note(&mut seen, text, complete);
            seen.contains(&Mark::Attached)
        })
        .with_context(|| {
            format!(
                "waiting for the stub's \"{}{TARGET}\" line",
                debug_stub::ATTACHED_MARKER
            )
        })?;

    // The attach holds every thread of the target: release it until the
    // system is up, and hold it again for the kill.
    let mut stub = Stub::connect_tcp(&format!("127.0.0.1:{port}"), FIRST_ANSWER_TIMEOUT)?;
    stub.request(b"qSupported")?;
    stub.set_answer_timeout(ANSWER_TIMEOUT)?;
    stub.detach()?;
    let awaited = [Mark::Ready, Mark::Reconciled, Mark::Prompt];
    serial
        .wait(BOOT_TIMEOUT, |text, complete| {
            note(&mut seen, text, complete);
            awaited.iter().all(|mark| seen.contains(mark))
        })
        .with_context(|| {
            format!(
                "waiting for the terminal's \"{READY_MARKER}\" line, svcmgr's \
                 \"{RECONCILED_MARKER}\" line and the shell's prompt (seen: {seen:?})"
            )
        })?;

    // 1. Stall the root filesystem.
    qmp::block_set_io_throttle(qmp_path, DRIVE, STALL_BPS).context("throttling the boot disk")?;
    serial.type_line(STALL_COMMAND)?;
    serial
        .wait(IN_FLIGHT_TIMEOUT, |text, complete| {
            complete && text.contains(IN_FLIGHT)
        })
        .with_context(|| {
            format!(
                "waiting for a \"{IN_FLIGHT}\" line of the driver while the disk is throttled \
                 to {STALL_BPS} byte/s"
            )
        })?;

    // 2. Kill the target; its restart cannot read its binary.
    let retried = kill_and_retry(serial, &mut stub, args);
    // Lift the limit whatever the outcome, so the held read completes.
    let lifted = qmp::block_set_io_throttle(qmp_path, DRIVE, NO_LIMIT)
        .context("lifting the disk's throttle");
    retried?;
    lifted?;
    step(&format!(
        "launch-stall test: svcmgr retries {TARGET}'s launch; the limit is lifted"
    ));

    // 3. The retry restarts the target.
    serial
        .wait(RESTART_TIMEOUT, |text, complete| {
            complete && restarted_line(text)
        })
        .with_context(|| {
            format!("waiting for svcmgr's \"{RESTARTED}{TARGET}\" line after the limit was lifted")
        })?;
    step(&format!("launch-stall test: {TARGET} restarted"));
    serial
        .wait_prompt(PROMPT_TIMEOUT)
        .with_context(|| format!("waiting for the shell's prompt after \"{STALL_COMMAND}\""))
}

/// Hold the target again through `stub`, kill it, and wait for svcmgr's
/// line that its restart's binary was not read and is retried.
fn kill_and_retry(serial: &mut Serial, stub: &mut Stub, args: &CaseArgs) -> Result<()>
{
    stub.request(b"qSupported")?;
    let (pc, _) = debug_stub::kill_held(stub, args.arch, TARGET)
        .with_context(|| format!("killing {TARGET}"))?;
    step(&format!(
        "launch-stall test: moved {TARGET}'s main thread from {pc:#x} to 0"
    ));
    serial
        .wait(NOT_READ_TIMEOUT, |text, complete| {
            complete && not_read_line(text)
        })
        .with_context(|| {
            format!("waiting for svcmgr's \"{TARGET}{NOT_READ}\" line while the disk is throttled")
        })
}

/// Whether `line` is svcmgr's line that the target's binary was not read and
/// its launch is retried.
fn not_read_line(line: &str) -> bool
{
    line.contains("[svcmgr] ") && line.contains(&format!(" {TARGET}{NOT_READ}"))
}

/// Whether `line` is svcmgr's line that the target restarted.
fn restarted_line(line: &str) -> bool
{
    line.contains("[svcmgr] ") && line.trim_end().ends_with(&format!("{RESTARTED}{TARGET}"))
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn the_retry_line_of_the_target_is_matched()
    {
        assert!(not_read_line(
            "[svcmgr] entropyd: binary not read, retry=1 limit=6 delay=1000 ms"
        ));
        assert!(!not_read_line(
            "[svcmgr] xentropyd: binary not read, retry=1 limit=6 delay=1000 ms"
        ));
        assert!(!not_read_line(
            "[svcmgr] timed: binary not read, retry=1 limit=6 delay=1000 ms"
        ));
        assert!(!not_read_line(
            "[svcmgr] entropyd: binary not read after 6 retries"
        ));
        assert!(!not_read_line(
            "[procmgr] entropyd: binary not read, retry=1"
        ));
    }

    #[test]
    fn the_restart_line_of_the_target_is_matched()
    {
        assert!(restarted_line("[svcmgr] service restarted: entropyd"));
        assert!(restarted_line("[svcmgr] service restarted: entropyd\r"));
        assert!(!restarted_line("[svcmgr] service restarted: entropyd2"));
        assert!(!restarted_line("[svcmgr] service restarted: timed"));
    }

    #[test]
    fn the_attach_of_another_process_is_not_the_targets()
    {
        assert!(attach_line("[gdbstub] attached to entropyd"));
        assert!(attach_line("[gdbstub] attached to entropyd\r"));
        assert!(!attach_line("[gdbstub] attached to entropydx"));
        assert!(!attach_line("[gdbstub] attached to timed"));
        assert_eq!(
            marks("[gdbstub] attached to entropyd").collect::<Vec<_>>(),
            [Mark::Attached]
        );
    }
}
