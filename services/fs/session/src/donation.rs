// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/donation.rs

//! The end of a donation, which is when a driver sweeps its sessions for
//! those whose client is gone, and the wake of a service loop that its helper
//! threads share.
//!
//! memmgr signals a Notification the driver registered
//! (`memmgr_labels::REGISTER_DONATION_END`) when a donation the driver holds
//! grants on ends, as it does when a client's process exits. The
//! donation-end thread waits on it, marks a sweep pending on every service loop
//! of the driver, and wakes each with a [`LOOP_WAKE`] call ([`wake_loop`]),
//! which the loop's request gate refuses; the loop's next dispatching thread
//! takes the mark after its turn's reply and sweeps
//! ([`crate::request::sweep_sessions`]). memmgr keeps one registration a
//! process, so a driver of several service endpoints, as the view service is,
//! registers once for all its loops ([`spawn_for_loops`]); one of a single
//! endpoint uses the mark this module keeps ([`spawn_donation_end_thread`],
//! [`take_sweep`]).

use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;

use ipc::IpcMessage;
use namespace_protocol::driver::LABELS;

use crate::sweep::{SweepLoop, SweepMark, mark_and_wake};

/// Label of a helper thread's wake call, sent unbadged on the service
/// endpoint. No request uses it, so the service loop's request gate refuses
/// it; the turn the call costs the loop is the wake.
pub const LOOP_WAKE: u64 = 0;
const _: () = {
    let mut labels = LABELS.as_slice();
    while let Some((label, rest)) = labels.split_first()
    {
        assert!(LOOP_WAKE != *label, "a request uses the wake's label");
        labels = rest;
    }
};

/// The mark of the one service loop [`spawn_donation_end_thread`] serves; a
/// dispatching thread takes it after its turn's reply ([`take_sweep`]).
static SESSION_SWEEP: SweepMark = SweepMark::new();

/// The bit memmgr signals on the donation-end Notification.
const DONATION_END_BIT: u64 = 1;

/// Take the mark the donation-end thread left: `true` when a donation has
/// ended since the last take, and the sessions are to be swept.
#[must_use]
pub fn take_sweep() -> bool
{
    SESSION_SWEEP.take()
}

/// Wake the service loop with a [`LOOP_WAKE`] call on `wake`, an unbadged
/// SEND on the service endpoint. A call that a stop interrupts is made
/// again, since a second wake costs the loop one more refused request.
/// `false` when the call fails otherwise, as it does once vfsd has revoked
/// the service endpoint.
#[must_use]
pub fn wake_loop(wake: u64) -> bool
{
    let msg = IpcMessage::builder(LOOP_WAKE).build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer.
        match unsafe { ipc::ipc_call(wake, &msg, ipc_buf) }
        {
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 =>
            {}
            result => break result.is_ok(),
        }
    }
}

/// [`spawn_for_loops`] for a driver of the one service endpoint `service`,
/// whose loop takes its mark with [`take_sweep`].
pub fn spawn_donation_end_thread<const TOUCH: usize>(name: &str, service: u64)
{
    spawn_for_loops::<TOUCH>(name, &[(&SESSION_SWEEP, service)]);
}

/// Register a Notification with memmgr for the end of the donations the
/// driver holds grants on (`memmgr_labels::REGISTER_DONATION_END`), and start
/// the donation-end thread, named `name`, on it and on an unbadged SEND
/// derived from the service endpoint of each of `loops`, beside the mark its
/// loop takes, with `TOUCH` bytes of its stack touched at its
/// spawn (`std::os::seraph::thread::BuilderExt::spawn_backed`). Logged and
/// skipped when the Notification, the registration, a cap, or the thread
/// cannot be had: sessions whose client is gone are then ended only by the
/// sweeps `FS_SESSION` and `FS_UNMOUNT` make.
pub fn spawn_for_loops<const TOUCH: usize>(name: &str, loops: &[(&'static SweepMark, u64)])
{
    let Some(signal) =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
    else
    {
        std::os::seraph::log!(
            warn: "no donation-end Notification"
        );
        return;
    };
    if !register_donation_end(signal)
    {
        std::os::seraph::log!(
            warn: "donation-end registration refused"
        );
        let _ = syscall::cap_delete(signal);
        return;
    }
    let mut held = Vec::with_capacity(loops.len());
    for &(mark, service) in loops
    {
        match syscall::cap_derive(service, syscall::RIGHTS_EP_SEND)
        {
            Ok(wake) => held.push(SweepLoop { mark, wake }),
            Err(_) => std::os::seraph::log!(warn: "donation-end: no wake cap"),
        }
    }
    let wakes: Vec<u64> = held.iter().map(|held| held.wake).collect();
    if !wakes.is_empty()
        && std::thread::Builder::new()
            .name(name.into())
            .spawn_backed::<TOUCH, _, _>(move || donation_end_thread(signal, held))
            .is_ok()
    {
        return;
    }
    std::os::seraph::log!(
        warn: "donation-end thread spawn failed"
    );
    for wake in wakes
    {
        let _ = syscall::cap_delete(wake);
    }
    let _ = syscall::cap_delete(signal);
}

/// Hand memmgr a Notify copy of `signal` to signal [`DONATION_END_BIT`] on.
/// `false` when the copy cannot be had or memmgr refuses it. The call is
/// made on the calling thread's IPC buffer.
fn register_donation_end(signal: u64) -> bool
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let Ok(notify) = syscall::cap_derive(signal, syscall::RIGHTS_NTF_NOTIFY)
    else
    {
        return false;
    };
    let msg = IpcMessage::builder(ipc::memmgr_labels::REGISTER_DONATION_END)
        .word(0, DONATION_END_BIT)
        .cap(notify)
        .build();
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(startup_info().memmgr_endpoint, &msg, ipc_buf) };
    // The copy is gone whatever the outcome: one the call moved has a stale
    // handle, whose delete fails, and one a failed call or a refused
    // transfer left the driver's is freed (docs/ipc-design.md § Message
    // Format).
    let _ = syscall::cap_delete(notify);
    reply.is_ok_and(|r| r.label == ipc::memmgr_errors::SUCCESS)
}

/// Wait on `signal`; at each signal, mark a session sweep pending on each of
/// `loops` and wake it ([`wake_loop`]). Signals that arrive before a
/// dispatching thread takes the mark are one sweep. Ends when the wait fails,
/// or the wake of every loop has.
fn donation_end_thread(signal: u64, mut loops: Vec<SweepLoop>)
{
    let delete = |cap| {
        let _ = syscall::cap_delete(cap);
    };
    while !loops.is_empty()
    {
        match syscall::notification_wait(signal)
        {
            Ok(_) =>
            {}
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => continue,
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "donation-end wait failed, err={e}"
                );
                break;
            }
        }
        mark_and_wake(&mut loops, wake_loop, delete);
    }
    for held in loops
    {
        delete(held.wake);
    }
    delete(signal);
}
