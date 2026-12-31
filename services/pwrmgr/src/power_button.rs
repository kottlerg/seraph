// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/power_button.rs

//! The power button, which reaches pwrmgr through acpid on every
//! architecture: a thread of its own ([`watch`]) waits in
//! [`acpid_labels::WAIT_EVENT`] through the `acpid.power` seed and powers off
//! on a press, as `SHUTDOWN` does, by the architecture's
//! [`shutdown`](crate::arch::current::shutdown), unless a system sleep is under
//! way (`pwrmgr::suspend::Presses`). How each answer is read is
//! `pwrmgr::events`'s.

use std::sync::Arc;

use crate::Power;
use crate::arch::current::shutdown;
use ipc::log_flush::Flush;
use ipc::{IpcMessage, acpid_labels, reply};
use pwrmgr::events::{self, Event, WAIT_EVENT_RETRY};
use pwrmgr::suspend::Press;

/// Watch the power button through `acpid`, the `acpid.power` seed: spawn the
/// event thread, which waits in acpid's `WAIT_EVENT` for pwrmgr's lifetime and
/// powers off through `power` on a press. Without the seed, or when the thread
/// cannot be spawned, that is logged and pwrmgr serves without it, and without
/// a sleep.
pub fn watch(acpid: u64, power: &Arc<Power>)
{
    if acpid == 0
    {
        std::os::seraph::log!(warn: "power button not watched: no acpid.power seed");
        return;
    }
    let power = Arc::clone(power);
    let spawned = std::thread::Builder::new()
        .name("pwrmgr-events".into())
        .spawn(move || wait(acpid, &power));
    if let Err(e) = spawned
    {
        std::os::seraph::log!(warn: "power-button thread not spawned: {e}");
    }
}

/// The event thread: have acpid let go of what it holds for a sleep an earlier
/// pwrmgr did not end, after which one may begin. Then call `WAIT_EVENT` with
/// no bound, and on the power button power off as `SHUTDOWN` does, the log
/// flushed first. The next call is made after a pause, which a press of a sleep
/// cuts short ([`Press::again`]); the thread ends, logged, when acpid has no
/// event to wait for ([`events::watch`]).
fn wait(acpid: u64, power: &Power)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let done = IpcMessage::new(acpid_labels::SLEEP_DONE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let answer = unsafe { ipc::ipc_call(acpid, &done, ipc_buf) };
    // An acpid that died in the call holds nothing in its next instance.
    if let Ok(answer) = answer
        && let Err(fault) = reply::take::<0, 0>(&answer, &[])
    {
        std::os::seraph::log!(warn: "SLEEP_DONE not answered: {fault}");
    }
    power.presses().set_ready();
    std::os::seraph::log!("watching the power button");
    let msg = IpcMessage::builder(acpid_labels::WAIT_EVENT).build();
    events::watch(
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        || unsafe { ipc::ipc_call(acpid, &msg, ipc_buf) },
        std::thread::sleep,
        reply::delete,
        |event| {
            match event
            {
                Event::PowerButton => return pressed(power, ipc_buf).again(),
                Event::Failed(e) => std::os::seraph::log!(warn: "WAIT_EVENT failed, err={e}"),
                Event::Malformed => std::os::seraph::log!(warn: "WAIT_EVENT: malformed reply"),
                Event::NoEvents =>
                {
                    std::os::seraph::log!(
                        "power button watch ended: acpid has no event to wait for"
                    );
                }
            }
            WAIT_EVENT_RETRY
        },
    );
}

/// The button was pressed: shut the system down, or, during a sleep, cancel it
/// or drop the press.
fn pressed(power: &Power, ipc_buf: *mut u64) -> Press
{
    // The lock is not held past this statement.
    let press = power.presses().press();
    match press
    {
        Press::ShutDown =>
        {
            std::os::seraph::log!("power button: shutting down");
            power.end(Flush::OrderlyEnd, |act| {
                shutdown(act, Flush::OrderlyEnd, ipc_buf);
            });
        }
        Press::Cancelled => std::os::seraph::log!("power button: sleep cancelled"),
        Press::Dropped => std::os::seraph::log!("power button: press of a wake dropped"),
    }
    press
}
