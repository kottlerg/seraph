// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/vmgenid.rs

//! VMGENID snapshot-resume test (#395). `x86_64` only — the `riscv64` `virt`
//! machine has no VMGENID ACPI support in QEMU.
//!
//! Proves the whole-VM-snapshot reseed chain end-to-end: bootloader VGIA
//! discovery, the kernel's generation-change detection, and post-resume
//! liveness. The generation ID cannot be changed at runtime (QMP/HMP exclude
//! it by design), so the test uses QEMU's save/restore recipe:
//!
//! 1. **Boot A** with a fixed GUID `G1`; wait for the kernel's
//!    `entropy: vmgenid armed` line (bootloader discovery + kernel consumer
//!    wired) and the terminal's READY marker (system fully up).
//! 2. **Save**: QMP `migrate` to a state file, wait `completed`, `quit`
//!    (releases the raw disk image's write lock), wait for the exit.
//! 3. **Boot B** with GUID `G2` and `-incoming exec:cat <state>`: QEMU
//!    rewrites the GUID in guest RAM at migration load, before any vCPU
//!    resumes. Assert the kernel's `entropy: VM generation change detected`
//!    line — the same GUID compare the per-draw reseed path performs.
//! 4. **Liveness round**: inject the terminal test's `help` key sequence over
//!    QMP and assert the shell's output, proving the resumed system draws
//!    randomness and schedules normally after the forced reseed.
//!
//! A pure runner like the `terminal` case: requires a populated `x86_64` sysroot
//! with the default boot set (terminal + shell) and a repacked `disk.img`.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::error::{Context as _, Result};

use crate::arch::Arch;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::guest::Guest;
use crate::qemu::QemuDisplay;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuLaunchSpec, RiscvMmu, RiscvZicfiss, RiscvZkr,
    X86Paging, X86ShadowStack, build_qemu_argv, validate_sysroot_for_launch,
};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// Kernel line proving VGIA discovery reached the entropy subsystem.
const ARMED_MARKER: &str = "entropy: vmgenid armed";

/// Kernel line the first tick of any CPU after a generation change prints.
const CHANGE_MARKER: &str = "entropy: VM generation change detected";

/// Guest terminal READY marker; kept in sync with `services/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// Liveness key sequence and its expected shell output — the terminal test's
/// `help` round without the backspace variant.
const EVENTS: &[(&str, bool)] = &[
    ("h", true),
    ("h", false),
    ("e", true),
    ("e", false),
    ("l", true),
    ("l", false),
    ("p", true),
    ("p", false),
    ("ret", true),
    ("ret", false),
];
const CHILD_LINE: &str = "shell built-ins:";

/// Fixed, distinct generation GUIDs for the two boots.
const GUID_A: &str = "8f2b7c11-3a5d-4e69-9d0a-1c2f4b5e6a70";
const GUID_B: &str = "3d94f0a2-6b1e-47c8-8c55-0e9a2d7b4f13";

/// Wall-clock budget per boot phase.
const TIMEOUT: Duration = Duration::from_mins(3);

/// Budget for the migrate-to-file completion poll.
const MIGRATE_TIMEOUT: Duration = Duration::from_mins(2);

/// Budget for the source QEMU's exit after `quit`.
const QUIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Launch QEMU for one boot of the test with the generation GUID `guid`,
/// restoring the state at `incoming` when one is given.
fn launch(
    qemu_binary: &Path,
    ctx: &Context,
    args: &CaseArgs,
    sock_path: &Path,
    guid: &str,
    incoming: Option<&str>,
) -> Result<Guest>
{
    let disk_path = ctx.disk_image();
    let firmware = Firmware::prepare(ctx, Arch::X86_64)?;
    let vars = firmware.launch_vars()?;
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
        qmp_socket: Some(sock_path),
        qmp_wait: false,
        vmgenid_guid: Some(guid),
        incoming,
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

    let child = Command::new(qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning qemu-system-x86_64")?;
    Ok(Guest::from_child(child)?.holding(vars))
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    // Every failing exit names its step, as the step lines below print it,
    // and the callee's cause: a QMP error, a timeout with its bound, or the
    // markers awaited.
    validate_sysroot_for_launch(ctx, Arch::X86_64).context("setup")?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1).context("setup")?;
    let qemu_binary = require_tool(Arch::X86_64.qemu_binary()).context("setup")?;

    let work_dir = ctx.target_dir.join("xtask");
    std::fs::create_dir_all(&work_dir)
        .with_context(|| format!("setup: creating {}", work_dir.display()))?;
    // Declared before the guests, so it is removed after their QEMUs are
    // reaped.
    let sockets = SocketDir::create().context("setup")?;
    let sock_a = sockets.socket("vmgenid-a.qmp").context("setup")?;
    let sock_b = sockets.socket("vmgenid-b.qmp").context("setup")?;
    let state_path = work_dir.join("vmgenid-state.bin");
    let _ = std::fs::remove_file(&state_path);

    // Built before boot A so a path the URI cannot carry fails up front.
    let incoming = qmp::exec_restore_uri(&state_path).context("setup")?;

    // ── Boot A: fixed GUID, wait until fully up ─────────────────────────────
    step("vmgenid test: boot A (source) — waiting for armed + READY markers");
    // Every `?` below drops the live `Guest`, which kills and reaps its QEMU
    // (see `Guest`).
    let mut guest_a =
        launch(&qemu_binary, ctx, args, &sock_a, GUID_A, None).context("boot A: launching QEMU")?;
    guest_a
        .wait_for_markers(&[ARMED_MARKER, READY_MARKER], TIMEOUT)
        .with_context(|| format!("boot A: armed and READY markers, bound {}", secs(TIMEOUT)))?;

    // ── Save: migrate to file, then quit to release the disk lock ──────────
    step("vmgenid test: migrating state to file");
    qmp::migrate_to_file(&sock_a, &state_path, MIGRATE_TIMEOUT).context("migrate to file")?;
    step("vmgenid test: quitting the source");
    qmp::quit(&sock_a).context("quit source: QMP quit")?;
    guest_a
        .wait_exit(QUIT_TIMEOUT)
        .context("quit source: QEMU exit")?;

    // ── Boot B: new GUID, restore the state, assert detection ──────────────
    step("vmgenid test: boot B (restore with new GUID) — waiting for detection");
    let mut guest_b = launch(&qemu_binary, ctx, args, &sock_b, GUID_B, Some(&incoming))
        .context("boot B: launching QEMU")?;
    guest_b
        .wait_for_markers(&[CHANGE_MARKER], TIMEOUT)
        .with_context(|| {
            format!(
                "boot B: generation-change detection after restore, bound {}",
                secs(TIMEOUT)
            )
        })?;

    // ── Liveness: the resumed guest still draws and schedules ───────────────
    step("vmgenid test: post-resume liveness round (help via QMP)");
    qmp::inject_events(&sock_b, EVENTS).context("liveness: QMP key injection after resume")?;
    let live = guest_b.wait_for_markers(&[CHILD_LINE], TIMEOUT);
    guest_b.shutdown();
    let _ = std::fs::remove_file(&state_path);
    live.with_context(|| {
        format!(
            "liveness: shell output after resume, bound {}",
            secs(TIMEOUT)
        )
    })?;

    step("vmgenid snapshot-resume test: PASS (detection + post-resume liveness)");
    Ok(())
}

/// `d` as whole seconds with its unit, for a failure that names its bound.
fn secs(d: Duration) -> String
{
    format!("{} s", d.as_secs())
}
