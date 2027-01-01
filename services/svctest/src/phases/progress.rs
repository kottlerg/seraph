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
//! It bounds the waits whose work is many steps of other processes: a service,
//! a driver or a session that starts, restarts or ends, a level of memory that
//! oomd's stops change, memory that memmgr, swapd or a dead process's teardown
//! moves, and a line another component logs. A wait on one step (a message or
//! the exit of a child that was told to send it or to exit, a thread seen in a
//! syscall) keeps a fixed bound many times what the step takes, and a time a
//! phase judges is no wait of this kind.
//!
//! Memory given back, evicted or written to disk is not logged as it moves, so
//! a wait for a count of it takes each look nearer to the awaited value than
//! every look before as a step too ([`Progress::nearing`]). A count that moves
//! back and forth, as another process takes and gives back the same pages, is
//! no nearer and no step.
//!
//! Both bounds are read only between a wait's calls ([`Progress::ended`]), so
//! each call the wait makes must end by itself: a query of logd has its own
//! bound, and a call to a service that may stay down takes
//! [`Progress::deadline`], or [`Progress::left_ms`].

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::procmgr::QueryFailure;

/// How long a wait goes on with no new entry in logd's history and no other
/// step seen: over three times the longest silence of sessiond's restart on
/// a host that ran the guest at a quarter of its speed (9 s). A test wait
/// bound.
const STALL_BOUND: Duration = Duration::from_secs(30);

/// How long a wait goes on whatever the history shows. The longest wait, for
/// sessiond's restart and its boot sessions, takes 10 s on a quiet host. A
/// test wait bound.
pub(super) const WAIT_BOUND: Duration = Duration::from_secs(300);

/// How often [`Progress::look`] reads the history at most.
const LOOK_INTERVAL: Duration = Duration::from_millis(100);

/// This process's `logd.query` seed, 0 until [`arm`] or when it has none: a
/// role that waits on the history is seeded with it and arms it itself, and
/// one that waits on a count alone needs none ([`Progress::counting`]).
static QUERY: AtomicU64 = AtomicU64::new(0);

/// Keep `query`, svctest's `logd.query` seed, for [`Progress::start`].
pub(crate) fn arm(query: u64)
{
    QUERY.store(query, Ordering::Release);
}

/// A wait on the system, bounded by its progress (see the module
/// documentation).
pub(super) struct Progress
{
    /// The `logd.query` cap the history is read through, 0 for a wait whose
    /// steps are a count's alone ([`counting`](Self::counting)).
    query: u64,
    /// How long the wait goes on with no step seen.
    stall: Duration,
    began: Instant,
    /// When the wait last saw a step made.
    moved: Instant,
    /// When [`look`](Self::look) last read the history.
    looked: Option<Instant>,
    /// The arrival sequence and the stamp of the newest entry seen.
    newest: Option<(u64, u64)>,
    /// The least distance [`nearing`](Self::nearing) was given.
    nearest: Option<u64>,
    /// The last failed read of the history.
    failed: Option<QueryFailure>,
}

impl Progress
{
    /// A wait that begins now, its history read through `query`.
    pub(super) fn new(query: u64) -> Self
    {
        let now = Instant::now();
        Self {
            query,
            stall: STALL_BOUND,
            began: now,
            moved: now,
            looked: None,
            newest: None,
            nearest: None,
            failed: None,
        }
    }

    /// A wait that begins now, its history read through this process's seed
    /// ([`arm`]). It panics in a process that armed none, which would see no
    /// progress whatever the system did.
    pub(super) fn start() -> Self
    {
        let query = QUERY.load(Ordering::Acquire);
        assert_ne!(
            query, 0,
            "a wait on the system's progress in a process that armed no logd.query seed \
             (progress::arm)"
        );
        Self::new(query)
    }

    /// A wait that begins now and reads no history: only the steps its caller
    /// takes ([`nearing`](Self::nearing), [`step`](Self::step)) are progress.
    /// For a child of svctest, which has no `logd.query`, and for a wait that a
    /// log entry must not lengthen.
    pub(super) fn counting() -> Self
    {
        Self::new(0)
    }

    /// The wait with `stall` in place of [`STALL_BOUND`], for work that may
    /// log nothing for longer.
    pub(super) fn stalled_after(self, stall: Duration) -> Self
    {
        Self { stall, ..self }
    }

    /// Call `done` every `poll` until it gives a value, or the wait is over:
    /// the reason ([`ended`](Self::ended)). Between the calls it looks at the
    /// history's progress. It allocates nothing until it fails, so a phase may
    /// wait with it while the pool stands at the growth floor.
    pub(super) fn until<T>(
        mut self,
        poll: Duration,
        mut done: impl FnMut(&mut Self) -> Option<T>,
    ) -> Result<T, String>
    {
        loop
        {
            if let Some(value) = done(&mut self)
            {
                return Ok(value);
            }
            self.look();
            if let Some(why) = self.ended()
            {
                return Err(why);
            }
            std::thread::sleep(poll);
        }
    }

    /// Call `apart`, how far a count is from the value the wait is for, every
    /// `poll` until it gives 0, or the wait is over: how near the count came
    /// and the reason. Each look nearer than every one before is a step
    /// ([`nearing`](Self::nearing)).
    pub(super) fn until_none(
        self,
        poll: Duration,
        mut apart: impl FnMut() -> u64,
    ) -> Result<(), String>
    {
        let mut nearest = u64::MAX;
        self.until(poll, |progress| {
            let now = apart();
            nearest = nearest.min(now);
            progress.nearing(now).then_some(())
        })
        .map_err(|why| format!("{nearest} from the count awaited at the nearest: {why}"))
    }

    /// When [`WAIT_BOUND`] ends the wait: the deadline of a call it makes to a
    /// service that may never answer (`std::os::seraph::with_call_deadline`).
    pub(super) fn deadline(&self) -> Instant
    {
        self.began.checked_add(WAIT_BOUND).unwrap_or(self.began)
    }

    /// What is left to [`deadline`](Self::deadline) in milliseconds, the bound of
    /// such a call as `ipc::ipc_call_timeout` takes it: at least 1, also once it
    /// has passed, since that takes 0 as no bound.
    pub(super) fn left_ms(&self) -> u32
    {
        let left = WAIT_BOUND.saturating_sub(self.began.elapsed());
        u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1)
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
        let bound_ms = super::procmgr::logd_call_bound_ms();
        let read = super::procmgr::logd_history_quiet(self.query, bound_ms, |entry| {
            newest = newest.max(Some((entry.seq, entry.us)));
            each(entry);
            true
        });
        self.took(read, newest)
    }

    /// Read the history's newest entry for its progress alone, at most once
    /// in [`LOOK_INTERVAL`]; nothing for a wait that reads none.
    pub(super) fn look(&mut self)
    {
        if self.query == 0 || self.looked.is_some_and(|at| at.elapsed() < LOOK_INTERVAL)
        {
            return;
        }
        let mut newest: Option<(u64, u64)> = None;
        let bound_ms = super::procmgr::logd_call_bound_ms();
        let read = super::procmgr::logd_history_quiet(self.query, bound_ms, |entry| {
            newest = Some((entry.seq, entry.us));
            false
        });
        self.took(read, newest);
        self.looked = Some(Instant::now());
    }

    /// Take `read`, a read that found `newest` the newest entry: whether it
    /// was answered.
    fn took(&mut self, read: Result<(), QueryFailure>, newest: Option<(u64, u64)>) -> bool
    {
        if let Err(e) = read
        {
            self.failed(e);
            return false;
        }
        if newest != self.newest
        {
            self.newest = newest;
            self.step();
        }
        true
    }

    /// Take `e`, a failed read of the history the wait made itself, as the
    /// last one.
    pub(super) fn failed(&mut self, e: QueryFailure)
    {
        self.failed = Some(e);
    }

    /// Take a step the history does not show, such as a change of the listed
    /// processes, as progress.
    pub(super) fn step(&mut self)
    {
        self.moved = Instant::now();
    }

    /// Take `apart`, how far a count is from the value the wait is for, as a
    /// step when it is less than every one before. Returns whether it is 0.
    pub(super) fn nearing(&mut self, apart: u64) -> bool
    {
        if self.nearest.is_none_or(|nearest| apart < nearest)
        {
            self.nearest = Some(apart);
            self.step();
        }
        apart == 0
    }

    /// Whether a bound has ended the wait. Allocates nothing.
    pub(super) fn over(&self) -> bool
    {
        self.stalled() || self.began.elapsed() >= WAIT_BOUND
    }

    /// Whether the wait has gone on for its stall bound with no step seen.
    fn stalled(&self) -> bool
    {
        self.moved.elapsed() >= self.stall
    }

    /// Why the wait is over, once a bound has ended it, for the failure that
    /// names what it waited for.
    pub(super) fn ended(&self) -> Option<String>
    {
        if !self.over()
        {
            return None;
        }
        let mut why = if self.stalled()
        {
            format!("nothing moved for {:?}", self.stall)
        }
        else
        {
            format!("{WAIT_BOUND:?} passed since the wait began")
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
