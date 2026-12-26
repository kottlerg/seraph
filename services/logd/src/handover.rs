// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/src/handover.rs

//! Real-logd → init-logd handover client.
//!
//! Sends `log_labels::HANDOVER_PULL` repeatedly on a SEND cap to the
//! shared log endpoint until init-logd replies with the `DONE`
//! status, ingesting the (slot table, history ring) payload along the
//! way into logd's [`SlotTable`], then releases init-logd with
//! `log_labels::HANDOVER_RELEASE`. A release init-logd defers (a name
//! changed after its slot was sent, or its history holds an entry the drain
//! has not sent) sends logd back to pulling.
//!
//! The wire contract (reply, chunk-kind, and release-status codes, and
//! the chunk decoder) lives in [`logd_codec::handover`], shared with
//! init-logd's sender side in `services/init/src/logging.rs`. See
//! `services/logd/docs/handover-protocol.md`.

use ipc::IpcMessage;
use ipc::log_labels::{HANDOVER_PULL, HANDOVER_RELEASE};
use ipc::log_record::Record;
use logd_codec::handover::{self as wire, Chunk, Release};

use logd_slot_table::SlotTable;

/// Run the whole handover: drain init-logd's state into `table`, then
/// release it, pulling again each time init-logd defers the release.
///
/// Init-logd defers at most [`wire::MAX_RELEASE_DEFERRALS`] times and
/// acknowledges the release after that, so the
/// `MAX_RELEASE_DEFERRALS + 1` rounds of [`wire::run_rounds`] end with
/// init-logd released unless a release attempt fails to reach it. A release
/// that runs out of its bound may have been taken, so the rounds go on while
/// init-logd answers the next pull. Every call is bounded by
/// [`wire::HANDOVER_CALL_TIMEOUT_MS`], so an init-logd that has already
/// exited costs one bound on the pull and one on the release, and the
/// transfer returns with nothing pulled; one that exits on a release it
/// answers after the bound costs one bound more, on the next pull.
///
/// # Safety
/// `ipc_buf` must be the calling thread's registered IPC buffer.
pub unsafe fn transfer(handover_send_cap: u64, ipc_buf: *mut u64, table: &mut SlotTable)
{
    wire::run_rounds(
        // SAFETY: caller's invariant — ipc_buf is the registered IPC buffer.
        || unsafe { pull_all(handover_send_cap, ipc_buf, table) },
        // SAFETY: caller's invariant — ipc_buf is the registered IPC buffer.
        || unsafe { send_release(handover_send_cap, ipc_buf) },
    );
}

/// Drain init-logd's handover state into `table`, best-effort. Returns
/// on the `DONE` reply (no more data), on an `ipc_call` error (drain
/// aborted), or at the iteration cap, with whether init-logd answered any
/// call. `DONE` means only "no more data" —
/// init-logd's thread does NOT terminate here; the caller must follow
/// with [`send_release`], which is what actually releases init-logd. A
/// dropped data chunk therefore loses at most some boot history; it
/// cannot wedge init-logd.
///
/// # Safety
/// `ipc_buf` must be the calling thread's registered IPC buffer.
unsafe fn pull_all(handover_send_cap: u64, ipc_buf: *mut u64, table: &mut SlotTable) -> bool
{
    // Bound on chunks per drain. A first drain sends 1 header + up to
    // init-logd's MAX_SENDERS (32) slots + its history ring's entries + up
    // to NAME_COUNTERS (256) counts + 1 overflow counter + 1 DONE. The ring
    // packs entries by length, so it holds at most one entry per
    // `history::RECORD_HEADER_BYTES + 1` bytes of its 16 KiB, about 780 (a
    // text line is at least 1 byte, a record at least 2), so a drain sends
    // about 1070; slots resent after a rename and entries pushed during the
    // drain add to that only while senders keep renaming or logging. 2048
    // leaves headroom for both, and also ends a malformed reply stream that
    // never sends DONE.
    const MAX_ITERS: usize = 2048;

    for iter in 0..MAX_ITERS
    {
        let req = IpcMessage::new(HANDOVER_PULL);
        // SAFETY: caller's invariant — ipc_buf is the registered IPC
        // buffer page.
        let Ok(reply) = crate::capless(unsafe {
            ipc::ipc_call_timeout(
                handover_send_cap,
                &req,
                ipc_buf,
                wire::HANDOVER_CALL_TIMEOUT_MS,
            )
        })
        else
        {
            // Drain aborted (a kernel IPC rendezvous race on the shared log
            // endpoint dropped this call, or no init-logd answered it within
            // the bound). Non-fatal: the caller still issues HANDOVER_RELEASE,
            // so a living init-logd is released regardless — at most some boot
            // history is not transferred.
            return iter > 0;
        };
        match wire::decode(&reply)
        {
            Chunk::Slot {
                badge,
                name,
                instance,
            } => table.install_from_handover(badge, name, instance),
            Chunk::Count { name, count } => table.observe_count(name, count),
            Chunk::Overflow { last } => table.observe_overflow(last),
            Chunk::Line {
                badge,
                us,
                level,
                bytes,
            } => table.install_history_line(badge, us, level, bytes),
            // A record is stored only when it decodes: its payload is the
            // peer's.
            Chunk::Record {
                badge,
                us,
                level,
                bytes,
            } =>
            {
                if let Ok(record) = Record::decode(bytes)
                {
                    table.install_history_record(badge, us, level, &record);
                }
            }
            // The header is informational; an unknown kind is skipped.
            Chunk::Header | Chunk::Skip =>
            {}
        }
        // Any status other than DONE continues the drain; MAX_ITERS bounds
        // a peer that never sends DONE.
        if wire::is_done(reply.label)
        {
            return true;
        }
    }
    true
}

/// Ask init-logd to terminate, retrying until a call is delivered or
/// [`wire::RELEASE_RETRY_BUDGET_US`] of wall-clock time has passed.
///
/// Issued once [`pull_all`] settles (DONE, abort, or iteration cap).
/// Init-logd's thread terminates on an acknowledged release — not on the
/// data drain's `DONE` chunk — so a dropped data chunk (a kernel IPC
/// rendezvous race on the shared, multi-sender log endpoint) cannot leave
/// init-logd running and block procmgr's reap of init's memory caps.
///
/// Init-logd is alive until it acknowledges a release, so the first
/// *delivered* call returns `Ok`: [`Release::Acked`], or
/// [`Release::Pending`] when init-logd defers the release because a name
/// changed after its slot was sent or its history holds an entry the drain
/// has not sent. The retry recovers a release whose
/// request was dropped (init-logd never saw it, so it is still serving).
/// The time budget bounds the loop, whatever the system load does to the
/// pace of attempts; a genuinely unreachable init-logd is left serving
/// (procmgr reaps init only on init-logd's natural exit), never wedged by
/// an unbounded spin here. Each attempt is bounded by
/// [`wire::HANDOVER_CALL_TIMEOUT_MS`], so a release to an init-logd that has
/// already exited (a restarted logd minted the SEND before procmgr's reap of
/// init) ends within the budget and one bound. An attempt that runs out may
/// have been taken, and init-logd may have answered it either way after the
/// expiry: [`Release::Unanswered`], which [`wire::run_rounds`] settles by
/// whether init-logd answers the next pull.
///
/// # Safety
/// `ipc_buf` must be the calling thread's registered IPC buffer.
unsafe fn send_release(handover_send_cap: u64, ipc_buf: *mut u64) -> Release
{
    let req = IpcMessage::new(HANDOVER_RELEASE);
    let mut last_err = 0;
    let attempt = || {
        // SAFETY: caller's invariant — ipc_buf is the registered IPC buffer.
        crate::capless(unsafe {
            ipc::ipc_call_timeout(
                handover_send_cap,
                &req,
                ipc_buf,
                wire::HANDOVER_CALL_TIMEOUT_MS,
            )
        })
        .map_err(|e| last_err = e)
        .ok()
    };
    let delivered = wire::retry_within(
        wire::RELEASE_RETRY_BUDGET_US,
        || syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).ok(),
        attempt,
        || {
            let _ = syscall::thread_yield();
        },
    );
    wire::release_outcome(delivered.map(|reply| reply.label), last_err)
}
