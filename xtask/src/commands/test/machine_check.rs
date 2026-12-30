// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/machine_check.rs

//! Machine-check test: a machine check raised on a CPU of a running system
//! must reach the kernel's `#MC` handler, which prints what the CPU's banks
//! hold and halts it (`core/kernel/src/arch/x86_64/machine_check.rs`). `x86_64`
//! only: riscv64 has no machine check (docs/fault-handling.md).
//!
//! QEMU raises one with the monitor command `mce`, over QMP. It does what a CPU
//! does: it raises `#MC` only when the bank's control register and
//! `IA32_MCG_CTL` turn the error's reporting on, which it otherwise says in its
//! answer, and resets the machine when `CR4.MCE` is clear. The test raises one
//! on the last application processor, whose `CR4` the kernel's startup page
//! loads, then one on the boot CPU, whose `CR4` the firmware left.
//!
//! Before the kernel starts, the test leaves a corrected error, which raises
//! nothing, in a bank of the same CPUs, as a machine check before a warm reset
//! leaves its own. Each CPU must log it as it turns its machine checks on, and
//! empty the bank, or the later report would carry QEMU's overflow bit.
//!
//! A pure runner like the `terminal` case: it neither builds nor stages, and boots
//! the default boot set (`terminal.svc` autostarted), idle once the terminal
//! prints its READY marker.

use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::error::{Context as _, Result, bail};

use crate::arch::Arch;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::guest::Guest;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, X86Paging, X86ShadowStack, build_qemu_argv,
    validate_sysroot_for_launch,
};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// Guest terminal READY marker; kept in sync with `services/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// The last line of the kernel's exception report (`fatal`).
const END_MARKER: &str = "FATAL: ";

/// Budget for the boot to reach [`READY_MARKER`].
const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// Time after [`READY_MARKER`] for the boot's last services to go idle, so no
/// other line falls into a report.
const SETTLE: Duration = Duration::from_secs(2);

/// Budget from a machine check to the end of its report.
const REPORT_TIMEOUT: Duration = Duration::from_secs(30);

/// The bank the error is put in. QEMU gives each CPU ten.
const BANK: u32 = 1;

/// `MCi_STATUS`: valid, uncorrected, reporting enabled, `MCi_MISC` and
/// `MCi_ADDR` valid, processor context corrupt, and a cache error's code.
const STATUS: u64 = 0xBE00_0000_0000_0135;

/// `MCi_STATUS` of the error left before the kernel starts: as [`STATUS`], but
/// corrected and with the context whole.
const OLD_STATUS: u64 = 0x9C00_0000_0000_0135;

/// `IA32_MCG_STATUS`: a machine check in progress (MCIP).
const MCG_STATUS: u64 = 4;

const ADDRESS: u64 = 0x1234_5000;
const MISC: u64 = 0x8C;

/// The monitor command that raises the test's machine check on `cpu`.
fn command(cpu: u32) -> String
{
    format!("mce {cpu} {BANK} {STATUS:#x} {MCG_STATUS:#x} {ADDRESS:#x} {MISC:#x}")
}

/// The monitor command that leaves the old error in `cpu`'s bank.
fn old_command(cpu: u32) -> String
{
    format!("mce {cpu} {BANK} {OLD_STATUS:#x} 0 {ADDRESS:#x} {MISC:#x}")
}

/// Check that `lines`, the boot's, hold the kernel's log of the old error of
/// `cpu`.
fn check_old(cpu: u32, lines: &[String]) -> Result<()>
{
    let first = format!("machine check: from before, cpu={cpu} bank={BANK} status={OLD_STATUS:#x}");
    let second = format!("bank {BANK}: addr={ADDRESS:#018x}  misc={MISC:#018x}");
    let Some(at) = lines.iter().position(|line| line.contains(&first))
    else
    {
        bail!("the boot holds no line `{first}`");
    };
    if !lines.iter().skip(at).any(|line| line.contains(&second))
    {
        bail!("no line `{second}` follows `{first}`");
    }
    Ok(())
}

/// Check that `lines`, read up to [`END_MARKER`], hold the kernel's report of
/// the test's machine check on `cpu`.
fn check_report(cpu: u32, lines: &[String]) -> Result<()>
{
    for want in [
        format!("MACHINE CHECK: cpu={cpu} mcg_status={MCG_STATUS:#x}"),
        format!("bank {BANK}: status={STATUS:#018x}  addr={ADDRESS:#018x}  misc={MISC:#018x}"),
        format!("KERNEL EXCEPTION: cpu={cpu} cause=#MC machine check"),
    ]
    {
        if !lines.iter().any(|line| line.contains(&want))
        {
            bail!("the report of CPU {cpu} holds no line `{want}`");
        }
    }
    Ok(())
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, Arch::X86_64)?;
    // Held until the case returns, after its QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let qemu_binary = require_tool(Arch::X86_64.qemu_binary())?;
    let disk_path = ctx.disk_image();
    let firmware = Firmware::prepare(ctx, Arch::X86_64)?;
    let vars = firmware.launch_vars()?;
    // Declared before the guest, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let socket = sockets.socket("machine-check.qmp")?;
    let spec = QemuLaunchSpec {
        arch: Arch::X86_64,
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
        qmp_socket: Some(&socket),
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
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;

    step("machine-check test: booting");
    let child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning qemu-system-x86_64")?;
    let mut guest = Guest::from_child(child)?.holding(vars);

    // QEMU numbers its CPUs as the kernel does. The boot CPU comes second: it
    // halts for good when it needs an answer of a CPU halted before it.
    let last = args.cpus.saturating_sub(1);
    let cpus = if last == 0 { vec![0] } else { vec![last, 0] };
    // The firmware runs for seconds yet.
    for &cpu in &cpus
    {
        let answer = qmp::monitor(&socket, &old_command(cpu))?;
        if !answer.is_empty()
        {
            bail!("QEMU left no error in a bank of CPU {cpu}: {answer}");
        }
    }
    let boot = guest.collect_until(READY_MARKER, BOOT_TIMEOUT)?;
    for &cpu in &cpus
    {
        check_old(cpu, &boot)?;
    }
    thread::sleep(SETTLE);

    for &cpu in &cpus
    {
        step(&format!("machine-check test: raising one on CPU {cpu}"));
        let answer = qmp::monitor(&socket, &command(cpu))?;
        if !answer.is_empty()
        {
            bail!("QEMU raised no machine check on CPU {cpu}: {answer}");
        }
        let report = guest
            .collect_until(END_MARKER, REPORT_TIMEOUT)
            .with_context(|| format!("no report of the machine check on CPU {cpu}"))?;
        check_report(cpu, &report)?;
    }
    guest.shutdown();
    step(&format!(
        "machine-check test: PASS (CPUs {cpus:?} reported)"
    ));
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn report(cpu: u32) -> Vec<String>
    {
        [
            format!("[    9.1] MACHINE CHECK: cpu={cpu} mcg_status=0x4"),
            "[    9.1]   bank 1: status=0xbe00000000000135  addr=0x0000000012345000  \
             misc=0x000000000000008c"
                .to_owned(),
            format!(
                "[    9.1] KERNEL EXCEPTION: cpu={cpu} cause=#MC machine check (vec=18 err=0x0)"
            ),
            "[    9.1] FATAL: hardware NMI or abort taken from ring 3".to_owned(),
        ]
        .into()
    }

    // Defect caught: a report of another CPU, or one without the bank, taken for
    // the CPU's own.
    #[test]
    fn a_report_names_the_cpu_and_holds_its_bank()
    {
        check_report(3, &report(3)).expect("the whole report");
        assert!(check_report(0, &report(3)).is_err());
        for missing in 0..3
        {
            let mut lines = report(3);
            lines.remove(missing);
            assert!(check_report(3, &lines).is_err(), "without line {missing}");
        }
    }

    // Defect caught: a boot whose CPU left the old error in its bank, or logged it
    // without what the bank held, taken for a good one.
    #[test]
    fn the_old_error_is_logged_with_its_registers()
    {
        let boot = [
            "[    1.0] machine check: from before, cpu=3 bank=1 status=0x9c00000000000135"
                .to_owned(),
            "[    1.0]   bank 1: addr=0x0000000012345000  misc=0x000000000000008c".to_owned(),
        ];
        check_old(3, &boot).expect("both lines");
        assert!(check_old(0, &boot).is_err());
        let first = boot.first().expect("two lines").clone();
        assert!(check_old(3, &[first]).is_err());
    }

    // Defect caught: an argument in the wrong place, which QEMU refuses or
    // raises as another error.
    #[test]
    fn the_command_gives_the_arguments_in_the_monitors_order()
    {
        assert_eq!(command(3), "mce 3 1 0xbe00000000000135 0x4 0x12345000 0x8c");
        assert_eq!(
            old_command(0),
            "mce 0 1 0x9c00000000000135 0 0x12345000 0x8c"
        );
    }
}
