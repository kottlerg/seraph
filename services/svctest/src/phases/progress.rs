// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/progress.rs

//! The bound of a wait on the rest of the system that holds on a host of any
//! speed: it ends when the system stops making progress, not after a time the
//! work must fit in.
//!
//! logd's history shows the progress. svctest logs nothing while it waits, and
//! a service that restarts, or opens its sessions, logs its steps, so a new
//! entry is a step made and silence for [`STALL_BOUND`] is a restart that has
//! stopped. A restart that fails again and again, or a component that logs
//! without end, keeps the history growing, so [`WAIT_BOUND`] ends the wait
//! whatever it shows.
//!
//! Both bounds are read only between a wait's calls ([`Progress::ended`]), so
//! each call the wait makes must end by itself: a query of logd has its own
//! bound, and a call to a service that may stay down takes
//! [`Progress::deadline`].

use std::fmt::Write;
use std::time::{Duration, Instant};

/// How long a wait goes on with no new entry in logd's history and no other
/// step seen: over three times the longest silence of sessiond's restart on
/// a host that ran the guest at a quarter of its speed (9 s). A test wait
/// bound.
const STALL_BOUND: Duration = Duration::from_secs(30);

/// How long a wait goes on whatever the history shows. The longest wait, for
/// sessiond's restart and its boot sessions, takes 10 s on a quiet host. A
/// test wait bound.
const WAIT_BOUND: Duration = Duration::from_secs(300);

/// A wait on the system, bounded by its progress (see the module
/// documentation).
pub(super) struct Progress
{
    /// The `logd.query` cap the history is read through.
    query: u64,
    began: Instant,
    /// When the wait last saw a step made.
    moved: Instant,
    /// The arrival sequence and the stamp of the newest entry seen.
    newest: Option<(u64, u64)>,
    /// The last failed read of the history.
    failed: Option<String>,
}

impl Progress
{
    /// A wait that begins now.
    pub(super) fn new(query: u64) -> Self
    {
        let now = Instant::now();
        Self {
            query,
            began: now,
            moved: now,
            newest: None,
            failed: None,
        }
    }

    /// When [`WAIT_BOUND`] ends the wait: the deadline of a call it makes to a
    /// service that may never answer (`std::os::seraph::with_call_deadline`).
    pub(super) fn deadline(&self) -> Instant
    {
        self.began.checked_add(WAIT_BOUND).unwrap_or(self.began)
    }

    /// Give each entry of logd's history to `each`, and take a newest entry
    /// other than the last read's as a step made. Returns whether the read was
    /// answered in full: one that failed is no step, and is kept for
    /// [`ended`](Self::ended).
    pub(super) fn read(
        &mut self,
        mut each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>),
    ) -> bool
    {
        let mut newest: Option<(u64, u64)> = None;
        let read = super::procmgr::try_logd_history_of(self.query, None, |entry| {
            newest = newest.max(Some((entry.seq, entry.us)));
            each(entry);
            true
        });
        if let Err(e) = read
        {
            self.failed = Some(e);
            return false;
        }
        if newest != self.newest
        {
            self.newest = newest;
            self.step();
        }
        true
    }

    /// Read the history for its progress alone.
    pub(super) fn look(&mut self)
    {
        self.read(|_| ());
    }

    /// Take a step the history does not show, such as a change of the listed
    /// processes, as progress.
    pub(super) fn step(&mut self)
    {
        self.moved = Instant::now();
    }

    /// Why the wait is over, once a bound has ended it, for the failure that
    /// names what it waited for.
    pub(super) fn ended(&self) -> Option<String>
    {
        let mut why = if self.moved.elapsed() >= STALL_BOUND
        {
            format!("nothing moved for {STALL_BOUND:?}")
        }
        else if self.began.elapsed() >= WAIT_BOUND
        {
            format!("{WAIT_BOUND:?} passed, though logd's history still grew")
        }
        else
        {
            return None;
        };
        if let Some((_, us)) = self.newest
        {
            let _ = write!(why, "; logd's newest entry is stamped {us} us");
        }
        if let Some(e) = &self.failed
        {
            let _ = write!(why, "; the last failed read: {e}");
        }
        Some(why)
    }
}
