// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/shutdown/sleeper.rs

//! What the causes that put the machine to sleep share: the launch of a
//! machine that can sleep, the lines of the `suspend` fixture, and the
//! breakpoint on a function of devmgr's.
//!
//! The fixture is svctest's `suspend` role, which asks pwrmgr for a `SUSPEND`
//! with each delay its recipe names, one after another, through its one seed,
//! `pwrmgr.suspend`. It logs [`FIXTURE_READY`] some seconds before the first
//! request, the time the host has to set its breakpoint, and [`ANSWERED`] with
//! the status of each.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::breakpoint_kill::{self, Function};
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::DiskLayout;
use crate::error::{Context as _, Result, bail};
use crate::guest::Guest;
use crate::qemu::{
    Execution, Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, SecondDisk, X86Paging, X86ShadowStack, build_qemu_argv_for,
};
use crate::sleep_launch::SleepLaunch;
use crate::util::require_tool;

/// The fixture's line before its first request. Kept in sync with
/// `services/svctest/src/phases/pwrmgr.rs`.
pub(super) const FIXTURE_READY: &str = "suspend fixture: the first request follows";

/// The start of the fixture's line for an answer, which ends with its status.
/// Kept in sync with `services/svctest/src/phases/pwrmgr.rs`.
pub(super) const ANSWERED: &str = "suspend fixture: SUSPEND answered, status=";

/// Budget for the boot to reach the fixture.
pub(super) const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// devmgr's binary, relative to the sysroot.
const DEVMGR: &str = "system/services/devmgr";

/// A launched machine that can sleep: the guest is dropped, and its QEMU
/// reaped, before what its launch holds.
pub(super) struct Sleeper
{
    pub guest: Guest,
    pub sleep: SleepLaunch,
}

/// Launch QEMU on the images of `layout` as a machine that can sleep, with its
/// QMP socket at `qmp` and its gdbstub at `gdb`.
pub(super) fn launch(
    ctx: &Context,
    args: &CaseArgs,
    layout: DiskLayout,
    qmp: &Path,
    gdb: &Path,
) -> Result<Sleeper>
{
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let vars = firmware.launch_vars()?;
    let disk_path = ctx.disk_image();
    let data_image = layout.second_image(ctx);
    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: data_image
            .as_deref()
            .map(SecondDisk::of_image)
            .transpose()?,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars.path(),
        smm: firmware.smm,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Unix(gdb),
        qmp_socket: Some(qmp),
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
    let mut qemu_args = build_qemu_argv_for(&spec, Execution::Standard)?;
    let sleep = SleepLaunch::prepare(&spec, Execution::Standard, None)?;
    qemu_args.extend_from_slice(sleep.args());
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    let child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))?;
    let guest = Guest::from_child(child)?.holding(vars);
    Ok(Sleeper { guest, sleep })
}

/// devmgr's function of the demangled path `path`.
pub(super) fn devmgr_function(ctx: &Context, path: &str) -> Result<Function>
{
    breakpoint_kill::resolve_installed(ctx, DEVMGR, path)
}

/// Wait for the fixture's first line and return devmgr's image bias.
pub(super) fn await_fixture(guest: &mut Guest) -> Result<u64>
{
    let lines = guest
        .collect_until(FIXTURE_READY, BOOT_TIMEOUT)
        .context("the boot")?;
    breakpoint_kill::spawn_bias(&lines, "devmgr")
        .context("no line of procmgr's names devmgr's image bias")
}

/// The status of the fixture's answer among `lines`, the one the wait for
/// [`ANSWERED`] ended with.
pub(super) fn answer(lines: &[String]) -> Result<u64>
{
    let status = lines
        .iter()
        .rev()
        .find_map(|l| l.split_once(ANSWERED))
        .and_then(|(_, status)| status.trim().parse().ok());
    match status
    {
        Some(status) => Ok(status),
        None => bail!("the fixture's answer names no status"),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: the status of an earlier request taken for the last one's.
    #[test]
    fn the_last_answer_is_read()
    {
        let lines = [
            "[    9.1] INFO   [suspend] suspend fixture: SUSPEND answered, status=5",
            "[   12.1] INFO   [pwrmgr] woke from the sleep: devices back",
            "[   13.1] INFO   [suspend] suspend fixture: SUSPEND answered, status=0",
        ]
        .map(str::to_owned);
        assert_eq!(answer(&lines).unwrap(), 0);
        assert_eq!(answer(&lines[..2]).unwrap(), 5);
        answer(&lines[1..2]).unwrap_err();
        answer(&["suspend fixture: SUSPEND answered, status=".to_owned()]).unwrap_err();
    }
}
