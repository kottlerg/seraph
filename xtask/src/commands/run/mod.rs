// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/run/mod.rs

//! Run command: boot Seraph under QEMU against an already-built sysroot.
//!
//! Without `--runs`, one interactive boot whose serial output is the
//! terminal's (this module); with `--runs N`, N unattended boots, each
//! classified by its log ([`classified`]). Both launch the machine one
//! [`crate::cli::LaunchArgs`] describes.
//!
//! `run` is a pure runner. It does not invoke the build pipeline; the
//! sysroot and disk image must already exist (produced by
//! `cargo xtask build`). Missing artifacts produce a fast diagnostic
//! rather than a silent rebuild, which keeps tight re-run loops from
//! accidentally recompiling and changing what is being tested.

use std::io::{Read, Write, copy};
use std::process::{Command, ExitStatus, Stdio};

use crate::error::{Context as _, Result};

use crate::arch::Arch;
use crate::cli::RunArgs;
use crate::context::Context as BuildContext;
use crate::disk::{logical_block_size, second_disk_block_size};
use crate::qemu::{Execution, QemuDisplay, X86Irqchip};
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, QemuLaunchSpec, SecondDisk, SecondSlot,
    build_qemu_argv_for, validate_sysroot_for_launch,
};
use crate::sleep_launch::{SleepLaunch, takes_wake_request};
use crate::socket_dir::SocketDir;
use crate::term::filter::FilterWriter;
use crate::term::guard::TerminalGuard;
use crate::term::line_gate::LineGate;
use crate::util::{require_tool, step};

pub mod classified;

/// Marker that opens the default-mode line gate. Emitted by the
/// bootloader as the first line after firmware exits; everything
/// before it is firmware chatter that the user almost never wants.
const BOOT_MARKER: &[u8] = b"[--------] boot:";

/// Entry point for `cargo xtask run`: the classified boot with `--runs`, the
/// interactive one without.
pub fn run(ctx: &BuildContext, args: &RunArgs) -> Result<()>
{
    match args.runs
    {
        Some(runs) => classified::run(ctx, args, runs),
        None => interactive(ctx, args),
    }
}

/// One interactive boot.
fn interactive(ctx: &BuildContext, args: &RunArgs) -> Result<()>
{
    let launch = &args.launch;
    validate_sysroot_for_launch(ctx, launch.arch)?;
    // Held until the command returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, launch.cpus, 1)?;

    if args.gdb
    {
        step(
            "GDB server will listen on localhost:1234 \
             (QEMU paused at startup)",
        );
    }

    // Save terminal state. OVMF sends ESC[8;rows;colst resize sequences over
    // serial during boot; TerminalGuard restores dimensions on drop.
    let _guard = TerminalGuard::capture();

    let firmware = Firmware::prepare(ctx, launch.arch)?;
    // Removed when the command returns, after QEMU has exited.
    let vars = firmware.launch_vars()?;

    // The stub is staged, and the images repacked, before the launch reads
    // their block sizes.
    let staged = match (&launch.debug_target, launch.debug_port)
    {
        (Some(target), Some(port)) =>
        {
            let layout = crate::debug_stub::stage(ctx, launch.arch, target)?;
            let binary = crate::debug_stub::binary_for(ctx, target);
            step(&format!(
                "GDB stub staged for {target}; connect with:\n    {}",
                crate::debug_stub::gdb_command(launch.arch, port, binary.as_deref())
            ));
            Some(layout)
        }
        _ => None,
    };
    let launched = boot_qemu(ctx, args, &firmware.code, vars.path());
    if let Some(layout) = staged
    {
        crate::debug_stub::unstage(ctx, launch.arch, layout)?;
    }
    launched
}

/// Build the QEMU command line for the sysroot's images and run it.
fn boot_qemu(
    ctx: &BuildContext,
    args: &RunArgs,
    firmware_code: &std::path::Path,
    firmware_vars: &std::path::Path,
) -> Result<()>
{
    let launch = &args.launch;
    let disk_path = ctx.disk_image();
    let second_disk = match &launch.second_disk
    {
        Some(path) => Some(SecondDisk {
            path,
            block_size: second_disk_block_size(path, launch.second_disk_block_size)?,
            line: launch.second_disk_line(),
            slot: SecondSlot::Named,
        }),
        None => None,
    };
    let interrupt_remapping = InterruptRemapping::for_sysroot(ctx);
    let spec = QemuLaunchSpec {
        arch: launch.arch,
        disk_path: &disk_path,
        disk_block_size: logical_block_size(&disk_path)?,
        second_disk,
        firmware_code_path: firmware_code,
        firmware_vars_path: firmware_vars,
        smm: false,
        cpus: launch.cpus,
        threads_per_core: launch.threads_per_core,
        numa_nodes: launch.numa_nodes,
        mem_mib: launch.mem,
        display: args.display.unwrap_or(QemuDisplay::Window),
        gdb: if args.gdb
        {
            GdbMode::Freeze
        }
        else if args.debug_listen
        {
            GdbMode::Listen
        }
        else
        {
            GdbMode::Off
        },
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: launch.riscv_mmu,
        riscv_zkr: launch.riscv_zkr,
        riscv_zicfiss: launch.riscv_zicfiss,
        idle_wait: launch.idle_wait,
        x86_paging: launch.x86_paging,
        x86_shadow_stack: launch.x86_shadow_stack,
        iommu: launch.iommu,
        interrupt_remapping,
        debug_port: launch.debug_port,
        test_devices: launch.test_devices,
        hotplug_port: None,
    };
    let mut qemu_args = build_qemu_argv_for(&spec, launch.execution())?;
    // Held until QEMU has exited: the launch's device tree and the directory
    // of its wake socket.
    let _sleep = launch
        .suspend
        .then(|| add_sleep(&spec, launch.execution(), &mut qemu_args))
        .transpose()?;

    let desc = match launch.arch
    {
        Arch::X86_64 => format!(
            "x86_64, UEFI,{}",
            X86Irqchip::launch_field(
                launch.arch,
                launch.iommu,
                interrupt_remapping,
                launch.execution()
            )
        ),
        Arch::Riscv64 => "riscv64, TCG, UEFI".to_owned(),
    };
    let output = if args.verbose
    {
        QemuOutput::Verbatim
    }
    else
    {
        QemuOutput::Filtered
    };
    launch_qemu(launch.arch.qemu_binary(), &qemu_args, &desc, output)
}

/// Add to `qemu_args` what lets `spec`'s guest sleep, and print how it is
/// woken. What is returned is held until QEMU has exited.
fn add_sleep(
    spec: &QemuLaunchSpec,
    execution: Execution,
    qemu_args: &mut Vec<String>,
) -> Result<(SleepLaunch, SocketDir)>
{
    let sockets = SocketDir::create()?;
    let socket = sockets.socket("wake.qmp")?;
    let sleep = SleepLaunch::prepare(spec, execution, Some(&socket))?;
    qemu_args.extend_from_slice(sleep.args());
    if takes_wake_request(spec.arch)
    {
        step(&format!(
            "The guest can sleep; wake it with:\n    cargo xtask wake {}",
            socket.display()
        ));
    }
    else
    {
        step("The guest can sleep; an interrupt it armed, such as the RTC's alarm, wakes it");
    }
    Ok((sleep, sockets))
}

/// How QEMU's serial output reaches the host terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QemuOutput
{
    /// Filtered until the boot line (`[--------] boot:`).
    Filtered,
    /// Forwarded verbatim from the first byte (`--verbose`).
    Verbatim,
}

fn launch_qemu(binary: &str, args: &[String], desc: &str, output: QemuOutput) -> Result<()>
{
    let banner = if output == QemuOutput::Verbatim
    {
        format!("Starting QEMU ({desc})")
    }
    else
    {
        format!(
            "Starting QEMU ({desc}) [output filtered until '[--------] boot:'; --verbose to disable]",
        )
    };
    step(&banner);

    // Pipe stdout unconditionally so the filter (and optional gate)
    // can screen every byte. stdin and stderr inherit. QEMU's stderr
    // is not part of the firmware-spam problem; passing it through
    // unfiltered preserves any meaningful QEMU diagnostics.
    //
    // SIGINT handling: the global handler installed in main(), which
    // only records the signal (term::signal::install), means Ctrl+C
    // terminates QEMU directly via the tty without killing xtask. The
    // TerminalGuard captured in run() runs its drop on the way out,
    // restoring termios.
    let resolved = require_tool(binary)?;
    let mut child = Command::new(&resolved)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to launch {binary}"))?;
    let stdout = child
        .stdout
        .take()
        .context("QEMU stdout was piped but unavailable")?;
    forward_qemu_stdout(stdout, output)?;
    let status: ExitStatus = child.wait().context("waiting for QEMU to exit")?;

    if !status.success()
    {
        eprintln!("QEMU exited with {status} (normal for OS development)");
    }
    Ok(())
}

/// Read QEMU's stdout to EOF, forwarding it to the host stdout through
/// the control-sequence filter and (in default mode) the marker gate.
fn forward_qemu_stdout<R: Read>(mut from: R, output: QemuOutput) -> Result<()>
{
    let out = std::io::stdout();
    let locked = out.lock();
    let sink = FilterWriter::new(locked);

    if output == QemuOutput::Verbatim
    {
        let mut s = sink;
        copy(&mut from, &mut s).context("forwarding QEMU stdout")?;
        s.finish().context("flushing host stdout")?;
    }
    else
    {
        let mut gated = LineGate::new(sink, BOOT_MARKER);
        copy(&mut from, &mut gated).context("forwarding QEMU stdout")?;
        gated.flush().context("flushing host stdout")?;
        gated.get_mut().finish().context("flushing host stdout")?;
    }
    Ok(())
}
