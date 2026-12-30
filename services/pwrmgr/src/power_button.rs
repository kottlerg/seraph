// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/power_button.rs

//! The power button, which reaches pwrmgr through acpid on every
//! architecture: a thread of its own ([`watch`]) waits in
//! [`acpid_labels::WAIT_EVENT`] through the `acpid.power` seed and powers off
//! on a press, as `SHUTDOWN` does, by the architecture's
//! [`shutdown`](crate::arch::current::shutdown). How each answer is read is
//! `pwrmgr::events`'s.

use std::time::Duration;

use crate::arch::current::{Actuator, shutdown};
use ipc::log_flush::Flush;
use ipc::{IpcMessage, acpid_labels, reply};
use pwrmgr::events::{self, Event};

/// How long the event thread waits before it calls `WAIT_EVENT` again,
/// whatever ended the call before: an acpid that died holding it, which svcmgr
/// restarts on the same endpoint, or one whose answers come at once.
const WAIT_EVENT_RETRY: Duration = Duration::from_secs(1);

/// Watch the power button through `acpid`, the `acpid.power` seed: spawn the
/// event thread, which waits in acpid's `WAIT_EVENT` for pwrmgr's lifetime and
/// powers off through `act` on a press. Without the seed, or when the thread
/// cannot be spawned, that is logged and pwrmgr serves without it.
pub fn watch(acpid: u64, act: Actuator)
{
    if acpid == 0
    {
        std::os::seraph::log!(warn: "power button not watched: no acpid.power seed");
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("pwrmgr-events".into())
        .spawn(move || wait(acpid, &act));
    if let Err(e) = spawned
    {
        std::os::seraph::log!(warn: "power-button thread not spawned: {e}");
    }
}

/// The event thread: call `WAIT_EVENT` with no bound, and on the power
/// button power off as `SHUTDOWN` does, the log flushed first. Whatever ends a
/// call, the next is made after [`WAIT_EVENT_RETRY`]; the thread ends, logged,
/// when acpid has no event to wait for ([`events::watch`]).
fn wait(acpid: u64, act: &Actuator)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    std::os::seraph::log!("watching the power button");
    let msg = IpcMessage::builder(acpid_labels::WAIT_EVENT).build();
    events::watch(
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        || unsafe { ipc::ipc_call(acpid, &msg, ipc_buf) },
        || std::thread::sleep(WAIT_EVENT_RETRY),
        reply::delete,
        |event| match event
        {
            Event::PowerButton =>
            {
                std::os::seraph::log!("power button: shutting down");
                crate::end_sessions();
                crate::drain_log(crate::FLUSH_BOUND_MS, Flush::OrderlyEnd);
                shutdown(act, Flush::OrderlyEnd, ipc_buf);
                crate::resume_sessions();
                crate::orderly_end_failed();
            }
            Event::Failed(e) => std::os::seraph::log!(warn: "WAIT_EVENT failed, err={e}"),
            Event::Malformed => std::os::seraph::log!(warn: "WAIT_EVENT: malformed reply"),
            Event::NoEvents =>
            {
                std::os::seraph::log!("power button watch ended: acpid has no event to wait for");
            }
        },
    );
}
