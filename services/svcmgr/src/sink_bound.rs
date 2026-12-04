// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/sink_bound.rs

//! svcmgr's log calls while it watches the start of a log-sink instance that
//! no receiver certainly stands in for before its gate
//! (`SinkStart::receives_before_gate`):
//! each is made under the watch's next deadline
//! (`std::os::seraph::with_call_deadline`, `Watch::call_bound_ms`), so no line
//! svcmgr writes to an instance whose gate stays closed holds its only thread
//! past the report or the kill, and a line the deadline cuts is dropped
//! (`services/svcmgr/docs/restart-protocol.md` § Log sink start and emergency
//! print, § Hung log sink). Only the log calls are bounded: svcmgr's other
//! calls, the namespace walk and the create of a restart among them, keep
//! their own bounds.
//!
//! Every log call svcmgr's own code makes goes through the crate's `log!`; the
//! libraries that log on svcmgr's thread, the death set (`death_set::DeathSet`
//! widening its wait set or creating a queue) and the receive guard's hook
//! ([`log_recv_failure`]), are put under [`bounded`] where svcmgr calls them.
//!
//! The record of the running instance's start (`RestartCtx::sink_start`) is
//! copied here, on svcmgr's thread, whenever it changes, so the crate's `log!`
//! reads it at every call.

use core::cell::Cell;

use svcmgr_defs::sink_watch::SinkStart;

std::thread_local! {
    /// The copy of the running log-sink instance's start that svcmgr's log
    /// calls read ([`bounded`]), kept by [`WatchedStart::set`].
    static WATCHED: Cell<Option<SinkStart>> = const { Cell::new(None) };
}

/// svcmgr's record of the running log-sink instance's start
/// (`svcmgr_defs::sink_watch`), copied for every log call of svcmgr's thread
/// to read ([`bounded`]) each time it changes.
pub(crate) struct WatchedStart(Cell<Option<SinkStart>>);

impl WatchedStart
{
    /// No instance runs.
    pub(crate) const fn new() -> Self
    {
        Self(Cell::new(None))
    }

    /// The record, `None` while no instance runs.
    pub(crate) fn get(&self) -> Option<SinkStart>
    {
        self.0.get()
    }

    /// Replace the record, and the copy svcmgr's log calls read.
    pub(crate) fn set(&self, start: Option<SinkStart>)
    {
        self.0.set(start);
        WATCHED.with(|watched| watched.set(start));
    }
}

/// Run `log`, one log call of svcmgr's, under the watch's next deadline while
/// the running log-sink instance has no receiver beside it before its gate;
/// as it is otherwise. A watch already due gives no time, so the call is not
/// made: the main loop's next pass reads the open Notification and makes what
/// is due.
pub(crate) fn bounded<R>(log: impl FnOnce() -> R) -> R
{
    let bound = WATCHED
        .with(Cell::get)
        .filter(|start| !start.receives_before_gate())
        .and_then(|start| start.poll(crate::now_ns()).call_bound_ms());
    match bound
        .and_then(|ms| std::time::Instant::now().checked_add(std::time::Duration::from_millis(ms)))
    {
        Some(deadline) => std::os::seraph::with_call_deadline(deadline, log),
        None => log(),
    }
}

/// The main loop's receive guard hook (`ipc::recv_guard::RecvGuard`):
/// `recv_pool::log_recv_failure` under [`bounded`].
pub(crate) fn log_recv_failure(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    bounded(|| recv_pool::log_recv_failure(stage, err));
}
