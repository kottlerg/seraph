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
//! ([`FIRST_STEP`]), and the host wedges devmgr there in a loop with no exit
//! (`crate::breakpoint_kill`): it lives on, its answer never comes, no driver is
//! resumed, and the disk and the console stay down. The breakpoint is set before
//! the sleep, and QEMU keeps it across one.
//!
//! devmgr is wedged and not killed because its death is the death of a critical
//! service, which powers the machine off by itself (`super::core_death`),
//! whatever pwrmgr makes of the unanswered step.
//!
//! The test passes when QMP's `SHUTDOWN` event gives reason `guest-shutdown`
//! once pwrmgr's bound on a step has run out ([`FLOOR`]), and no later than
//! [`POWER_OFF_TIMEOUT`] after the wedge, and QEMU exits on its own. A power-off
//! before then is another's. The serial driver is among the devices that stay
//! down, so no line of the guest's is asked for.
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
use crate::error::{Context as _, Result, bail};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::step;

use super::sleeper::{self, BOOT_TIMEOUT, Sleeper};

/// The test recipe of the `suspend` fixture that asks for one sleep with a
/// delay.
const RECIPE: &str = "suspend-alarm.svc";

/// QMP's `SHUTDOWN` reason of a power-off the guest made.
const POWER_OFF_REASON: &str = "guest-shutdown";

/// devmgr's function that begins the first step after a wake.
const FIRST_STEP: &str = "<devmgr::sleep::Moves as devmgr_firmware::phase::Machine>::restore";

/// pwrmgr's bound on one step of the device phase. Kept in sync with
/// `STEP_BOUND_MS` of `services/pwrmgr/src/system_sleep.rs`.
const STEP_BOUND: Duration = Duration::from_mins(3);

/// The least time from the wedge to the power-off that shows the bound ended
/// the wait: the bound, less five seconds for what had passed of it at the stop
/// and for the guest's clock running apart from the host's.
const FLOOR: Duration = STEP_BOUND.saturating_sub(Duration::from_secs(5));

/// Budget from the wedge to QEMU's exit: the bound and a minute.
const POWER_OFF_TIMEOUT: Duration = STEP_BOUND.saturating_add(Duration::from_mins(1));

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
    let wedged = breakpoint_kill::act_at_breakpoint(
        args.arch,
        &gdb,
        bias,
        &first_step,
        Take::Any,
        Act::Spin,
        || (),
    )
    .context("devmgr's first step after the wake")?;
    step("wake-devmgr test: wedged devmgr in its first step after the wake");
    let ended_at = guest.wait_until_end(POWER_OFF_TIMEOUT).then(Instant::now);
    let (reason, shutdown_at) = rx
        .recv_timeout(EXIT_TIMEOUT)
        .context("QMP gave no SHUTDOWN event")?;
    let after = shutdown_at.saturating_duration_since(wedged.resumed);
    step(&format!(
        "wake-devmgr test: QEMU shut down {} ms after the wedge",
        after.as_millis()
    ));
    judge(&reason?, after, ended_at)?;
    let exited = guest.wait_exit(EXIT_TIMEOUT);
    let _ = watch.join();
    exited
}

/// The verdict on a boot whose `SHUTDOWN` event gave `reason` `after` the
/// wedge, and whose serial stream ended at `ended_at` (`None`: not within the
/// budget).
fn judge(reason: &str, after: Duration, ended_at: Option<Instant>) -> Result<()>
{
    if after < FLOOR
    {
        bail!(
            "QEMU shut down {} ms after the wedge, before pwrmgr's bound on devmgr's step could end the wait ({} ms at the least)",
            after.as_millis(),
            FLOOR.as_millis()
        );
    }
    if reason != POWER_OFF_REASON
    {
        bail!("QEMU's SHUTDOWN event gave reason {reason:?}, not {POWER_OFF_REASON:?}");
    }
    if ended_at.is_none()
    {
        bail!(
            "QEMU did not exit within {} s of the wedge",
            POWER_OFF_TIMEOUT.as_secs()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a power-off by devmgr's death, or by anything else that
    // ends the machine before pwrmgr's bound has run out, judged a pass.
    #[test]
    fn only_the_bound_on_a_step_may_end_the_machine()
    {
        let ended = Some(Instant::now());
        judge(POWER_OFF_REASON, Duration::from_secs(1), ended).unwrap_err();
        judge(POWER_OFF_REASON, STEP_BOUND, ended).unwrap();
        judge("guest-reset", STEP_BOUND, ended).unwrap_err();
        judge(POWER_OFF_REASON, STEP_BOUND, None).unwrap_err();
    }
}
