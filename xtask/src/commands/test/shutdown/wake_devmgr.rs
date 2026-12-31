// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/shutdown/wake_devmgr.rs

//! Failed-wake test: a machine whose devices do not come back after a sleep
//! powers off (docs/power-management.md § Failure after the wake).
//!
//! Boots the current sysroot once, with the `suspend` fixture staged, on a
//! machine that can sleep (`super::sleeper`). The fixture asks pwrmgr for a
//! sleep that the clock's alarm ends, on both architectures. QEMU's gdbstub
//! stops the machine in the first step devmgr takes after the wake
//! ([`FIRST_STEP`]), and the host kills devmgr there
//! (`crate::breakpoint_kill`): its answer never comes, no driver is resumed, and
//! the disk and the console stay down. The breakpoint is set before the sleep,
//! and QEMU keeps it across one.
//!
//! The test passes when QMP's `SHUTDOWN` event gives reason `guest-shutdown`
//! within [`POWER_OFF_TIMEOUT`] of the kill and QEMU exits on its own. The
//! serial driver is among the devices that stay down, so no line of the guest's
//! is asked for.
//!
//! A pure runner: requires a populated sysroot from `cargo xtask build` with
//! the default boot set (terminal and shell) and a packed `disk.img`.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::breakpoint_kill::{self, Act, Take};
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::DiskLayout;
use crate::error::{Context as _, Result};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::step;

use super::core_death;
use super::sleeper::{self, BOOT_TIMEOUT, Sleeper};

/// The test recipe of the `suspend` fixture that asks for one sleep with a
/// delay.
const RECIPE: &str = "suspend-alarm.svc";

/// devmgr's function that begins the first step after a wake.
const FIRST_STEP: &str = "<devmgr::sleep::Moves as devmgr_firmware::phase::Machine>::restore";

/// Budget from the kill to QEMU's exit: half of pwrmgr's bound on a step that
/// is not answered, which a devmgr that died must not leave it to run into.
const POWER_OFF_TIMEOUT: Duration = Duration::from_secs(90);

/// Budget for QMP's `SHUTDOWN` event and QEMU's exit once its serial stream has
/// ended.
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);

/// The failed-wake cause's boot. The caller has checked the sysroot and admitted
/// the boot.
pub(super) fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    super::with_fixture(ctx, args, RECIPE, |layout| boot(ctx, args, layout))
}

fn boot(ctx: &Context, args: &CaseArgs, layout: DiskLayout) -> Result<()>
{
    let first_step = sleeper::devmgr_function(ctx, FIRST_STEP)?;
    // Declared before the guest, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let sock = sockets.socket("wake-devmgr.qmp")?;
    let gdb = sockets.socket("wake-devmgr.gdb")?;

    step("wake-devmgr test: booting, waiting for the suspend fixture");
    let Sleeper {
        sleep: _sleep,
        mut guest,
    } = sleeper::launch(ctx, args, layout, &sock, &gdb)?;
    // Connected before the guest can shut down: an event QEMU emits with no
    // client connected is lost.
    let (tx, rx) = mpsc::channel();
    let watch = thread::spawn(move || {
        let reason = qmp::wait_shutdown(&sock, BOOT_TIMEOUT.saturating_add(POWER_OFF_TIMEOUT));
        let _ = tx.send((reason, Instant::now()));
    });
    let bias = sleeper::await_fixture(&mut guest)?;
    let killed = breakpoint_kill::act_at_breakpoint(
        args.arch,
        &gdb,
        bias,
        &first_step,
        Take::Any,
        Act::Kill,
        || (),
    )
    .context("devmgr's first step after the wake")?;
    step("wake-devmgr test: killed devmgr in its first step after the wake");
    let ended_at = guest.wait_until_end(POWER_OFF_TIMEOUT).then(Instant::now);
    let (reason, shutdown_at) = rx
        .recv_timeout(EXIT_TIMEOUT)
        .context("QMP gave no SHUTDOWN event")?;
    step(&format!(
        "wake-devmgr test: QEMU shut down {} ms after the kill",
        shutdown_at
            .saturating_duration_since(killed.resumed)
            .as_millis()
    ));
    core_death::judge(
        &reason?,
        shutdown_at,
        killed.resumed,
        Duration::ZERO,
        ended_at,
    )?;
    let exited = guest.wait_exit(EXIT_TIMEOUT);
    let _ = watch.join();
    exited
}
