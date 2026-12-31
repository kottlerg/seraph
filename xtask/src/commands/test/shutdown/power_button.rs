// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/shutdown/power_button.rs

//! Power-button test (`x86_64` only): what a press of the ACPI fixed power
//! button does before, at and after a sleep.
//!
//! Boots the current sysroot once, with the `suspend` fixture staged, on a
//! machine that can sleep. The fixture asks pwrmgr for two sleeps that nothing
//! but a press or a device event ends (`super::sleeper`), and the host presses
//! three times:
//!
//! 1. **In the device phase.** QEMU's gdbstub stops the machine in the last
//!    step devmgr takes before the first sleep ([`LAST_STEP`]), and the host
//!    sends QMP `system_powerdown` while it is stopped, which on q35 sets
//!    `PWRBTN_STS` in the PM1 event block and raises the SCI. The sleep must be
//!    answered [`pwrmgr_errors::INTERRUPTED`]: pwrmgr has the press before it
//!    asks acpid to prepare, or acpid finds it as it does.
//! 2. **At the wake.** The second request puts the machine to sleep, and QMP
//!    `system_wakeup` wakes it with the button's status set, as a press does.
//!    The request must be answered [`pwrmgr_errors::SUCCESS`], which pwrmgr
//!    sends once a press shuts the machine down again.
//! 3. **While it runs.** `system_powerdown` again: acpid's event thread finds
//!    the press and hands it to acpid's evaluation thread, which logs it
//!    ([`PRESS_MARKER`]), and to pwrmgr's `WAIT_EVENT`. pwrmgr logs that it
//!    shuts down ([`PWRMGR_MARKER`]) and has sessiond end every session, the
//!    shutdown step: sessiond's [`SESSIOND_END_MARKER`], then pwrmgr's
//!    [`PWRMGR_END_MARKER`], which it logs only when sessiond answered within
//!    `SHUTDOWN_GRACE_CEILING_MS`, and before it waits on logd's flush. It then
//!    powers off through acpid's `SLEEP(5)`, which the evaluation thread serves
//!    ([`SLEEP_MARKER`]).
//!
//! The test passes when neither of the first two presses shuts the machine down
//! ([`judge_sleep`]) and the third gives pwrmgr's, sessiond's and acpid's sleep
//! lines in that order, acpid's press line anywhere before its sleep line
//! ([`judge_lines`]), QMP's `SHUTDOWN` event with reason `guest-shutdown`, and
//! QEMU exiting on its own. QEMU's `riscv64` `virt` machine has a
//! hardware-reduced ACPI with no fixed power button and takes no wake request
//! from the host, so the test has no `riscv64` form: there the rules for a press
//! are covered by the host tests of pwrmgr's and acpid's libraries, which run
//! for both architectures.
//!
//! A pure runner like the `terminal` case: requires a populated `x86_64` sysroot
//! with the default boot set (terminal + shell) and a repacked `disk.img`.

use std::path::Path;
use std::time::Duration;

use ipc::pwrmgr_errors;

use crate::error::{Context as _, Result, bail};

use crate::arch::Arch;
use crate::breakpoint_kill;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::DiskLayout;
use crate::guest::Guest;
use crate::qmp;
use crate::socket_dir::SocketDir;

use super::reboot::{PWRMGR_END_MARKER, SESSIOND_END_MARKER};
use super::sleeper::{self, ANSWERED, Sleeper};
use crate::util::step;

/// The test recipe of the `suspend` fixture that asks for two sleeps without a
/// delay.
const RECIPE: &str = "suspend-press.svc";

/// devmgr's function that ends the last step before a sleep.
const LAST_STEP: &str = "<devmgr::sleep::Moves as devmgr_firmware::phase::Machine>::quiet";

/// acpid's line for a press its event thread found, which its evaluation
/// thread logs. Kept in sync with `services/acpid/src/server/mod.rs`.
const PRESS_MARKER: &str = "power button pressed";

/// pwrmgr's line before it powers off on the press. Kept in sync with
/// `services/pwrmgr/src/power_button.rs`.
const PWRMGR_MARKER: &str = "power button: shutting down";

/// acpid's line before its `PM1a_CNT` writes. Kept in sync with
/// `services/acpid/src/arch/x86_64/mod.rs`.
const SLEEP_MARKER: &str = "sleep: entering S5, PM1a_CNT=";

/// The `SHUTDOWN` event's reason for a guest power-off.
const POWER_OFF_REASON: &str = "guest-shutdown";

/// Budget for the fixture's answer to one request, after the press or the wake
/// that ends it.
const ANSWER_TIMEOUT: Duration = Duration::from_mins(2);

/// Budget for the machine to be asleep once the second request was made.
const ASLEEP_TIMEOUT: Duration = Duration::from_mins(2);

/// Budget from the press to QEMU's `SHUTDOWN` event, and for the lines of
/// the press.
const PRESS_TIMEOUT: Duration = Duration::from_mins(1);

/// Budget for QEMU to exit after its `SHUTDOWN` event.
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);

/// The power-button cause's boot (`x86_64` only). The caller has checked the
/// sysroot and admitted the boot.
pub(super) fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    super::with_fixture(ctx, args, RECIPE, |layout| boot(ctx, args, layout))?;
    step(
        "power-button test: PASS (one press aborted a sleep, one woke the machine, and one \
         powered it off)",
    );
    Ok(())
}

fn boot(ctx: &Context, args: &CaseArgs, layout: DiskLayout) -> Result<()>
{
    let last_step = sleeper::devmgr_function(ctx, LAST_STEP)?;
    // Declared before the guest, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let sock = sockets.socket("power-button.qmp")?;
    let gdb = sockets.socket("power-button.gdb")?;

    step("power-button test: booting, waiting for the suspend fixture");
    // Every `?` below drops the live `Guest`, which kills and reaps its QEMU
    // (see `Guest`), before what the launch holds.
    let Sleeper {
        sleep: _sleep,
        mut guest,
    } = sleeper::launch(ctx, args, layout, &sock, &gdb)?;
    let bias = sleeper::await_fixture(&mut guest)?;

    step("power-button test: pressing the power button in devmgr's last step before the sleep");
    breakpoint_kill::run_at_breakpoint(Arch::X86_64, &gdb, bias, &last_step, || {
        qmp::press_power_button(&sock)
    })
    .context("the press in the device phase")?;
    await_answer(&mut guest, pwrmgr_errors::INTERRUPTED)
        .context("the press in the device phase")?;

    step("power-button test: waking the machine as the power button does (QMP system_wakeup)");
    qmp::wake(&sock, ASLEEP_TIMEOUT).context("the wake")?;
    await_answer(&mut guest, pwrmgr_errors::SUCCESS).context("the wake")?;

    step("power-button test: pressing the power button (QMP system_powerdown)");
    press(&mut guest, &sock)?;
    guest.wait_exit(EXIT_TIMEOUT)
}

/// Wait for the fixture's next answer, which must be `status`.
fn await_answer(guest: &mut Guest, status: u64) -> Result<()>
{
    let lines = guest.collect_until(ANSWERED, ANSWER_TIMEOUT)?;
    judge_sleep(&lines, status)
}

/// Press the power button of a machine that runs, and judge the shutdown.
fn press(guest: &mut Guest, sock: &Path) -> Result<()>
{
    let reason = {
        let sock = sock.to_owned();
        std::thread::spawn(move || qmp::powerdown(&sock, PRESS_TIMEOUT))
    };
    // acpid's sleep line is the last of the press's.
    let lines = guest
        .collect_until(SLEEP_MARKER, PRESS_TIMEOUT)
        .and_then(|lines| judge_lines(&lines));
    let reason = reason
        .join()
        .map_err(|_| crate::error::Error::msg("the QMP thread panicked"))?;
    lines.context("the press").and_then(|()| judge(&reason?))
}

/// The verdict on a request for a sleep that a press ended, from the serial
/// `lines` up to its answer: answered with `status`, and no shutdown begun.
fn judge_sleep(lines: &[String], status: u64) -> Result<()>
{
    if lines.iter().any(|l| l.contains(PWRMGR_MARKER))
    {
        bail!("the press shut the machine down");
    }
    let answered = sleeper::answer(lines)?;
    if answered != status
    {
        bail!("SUSPEND was answered with status {answered}, not {status}");
    }
    Ok(())
}

/// The verdict on the serial `lines` from the press on.
///
/// The shutdown's lines come in one order: pwrmgr logs that it shuts down,
/// then calls sessiond, which logs the end of the sessions before it answers;
/// pwrmgr logs the answer, then calls acpid for the sleep. acpid's evaluation
/// thread logs the press while pwrmgr runs, so nothing orders the press line
/// against those; it precedes the sleep line alone, since the same thread
/// logs both and takes the press first.
fn judge_lines(lines: &[String]) -> Result<()>
{
    let mut rest = lines.iter();
    for marker in [
        PWRMGR_MARKER,
        SESSIOND_END_MARKER,
        PWRMGR_END_MARKER,
        SLEEP_MARKER,
    ]
    {
        if !rest.any(|l| l.contains(marker))
        {
            bail!("the {marker:?} line did not appear in the shutdown's order");
        }
    }
    let pressed = lines
        .iter()
        .take_while(|l| !l.contains(SLEEP_MARKER))
        .any(|l| l.contains(PRESS_MARKER));
    if !pressed
    {
        bail!("acpid's {PRESS_MARKER:?} line did not appear before its sleep line");
    }
    Ok(())
}

/// The verdict on the `SHUTDOWN` event's `reason`: a power-off passes, a
/// reset or any other cause fails.
fn judge(reason: &str) -> Result<()>
{
    if reason != POWER_OFF_REASON
    {
        bail!("QEMU's SHUTDOWN event gave reason {reason:?}, not {POWER_OFF_REASON:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    const PRESSED: &str = "[    2.948983] INFO   [acpid] power button pressed";
    /// The shutdown's lines, in the one order it gives them.
    const SHUTDOWN: [&str; 4] = [
        "[    2.947484] INFO   [pwrmgr] power button: shutting down",
        "[    2.948581] NOTICE [sessiond] every session ended for shutdown (0 ended)",
        "[    2.949541] INFO   [pwrmgr] sessions ended: 0",
        "[    2.956973] INFO   [acpid] sleep: entering S5, PM1a_CNT=0x604 typed=0x1 enter=0x2001",
    ];

    /// [`SHUTDOWN`] with the press line at index `at`.
    fn pressed_at(at: usize) -> Vec<String>
    {
        let mut lines = SHUTDOWN.map(str::to_owned).to_vec();
        lines.insert(at, PRESSED.to_owned());
        lines
    }

    // Defect caught: a press that shut the machine down in a sleep's place, or
    // a sleep that another outcome ended, judged a pass.
    #[test]
    fn a_sleep_ended_by_a_press_leaves_the_machine_running()
    {
        let answered = |status: u64| format!("[    9.1] INFO   [suspend] {ANSWERED}{status}");
        let dropped = "[    8.1] INFO   [pwrmgr] power button: press of a wake dropped";
        judge_sleep(&[dropped.to_owned(), answered(0)], 0).unwrap();
        judge_sleep(&[answered(0)], pwrmgr_errors::INTERRUPTED).unwrap_err();
        judge_sleep(&[SHUTDOWN[0].to_owned(), answered(0)], 0).unwrap_err();
    }

    // Defect caught: a machine the press powered off judged a failure since
    // acpid logged the press after sessiond's line (index 2), or anywhere
    // else before the sleep.
    #[test]
    fn the_press_line_passes_anywhere_before_the_sleep()
    {
        for at in 0..=3
        {
            judge_lines(&pressed_at(at)).unwrap();
        }
    }

    // Defect caught: a press acpid did not log, or logged after the sleep it
    // brought, judged a pass.
    #[test]
    fn no_press_line_before_the_sleep_fails()
    {
        judge_lines(&SHUTDOWN.map(str::to_owned)).unwrap_err();
        judge_lines(&pressed_at(4)).unwrap_err();
    }

    // Defect caught: a power-off that skipped a step of the shutdown, or took
    // two out of order, judged a pass.
    #[test]
    fn a_shutdown_line_missing_or_out_of_order_fails()
    {
        for gone in 0..SHUTDOWN.len()
        {
            let mut lines = SHUTDOWN.map(str::to_owned).to_vec();
            lines.remove(gone);
            lines.insert(0, PRESSED.to_owned());
            judge_lines(&lines).unwrap_err();
        }
        for first in 0..3
        {
            let mut lines = SHUTDOWN.map(str::to_owned).to_vec();
            lines.swap(first, first + 1);
            lines.insert(0, PRESSED.to_owned());
            judge_lines(&lines).unwrap_err();
        }
    }

    // Defect caught: a press that reset the machine, or a shutdown QEMU
    // made for another cause, judged a pass.
    #[test]
    fn only_a_guest_power_off_passes()
    {
        judge(POWER_OFF_REASON).unwrap();
        judge("guest-reset").unwrap_err();
        judge("host-qmp-quit").unwrap_err();
        judge("unknown").unwrap_err();
    }
}
