// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/bound_source_model.rs

//! Exhaustive model of the bound-source lock protocol
//! ([`super::lock_bound_source`], [`super::wait_out_bound_tickets`]):
//! every interleaving of its parties, explored over the protocol's small
//! state space, checked for a use of a freed source, a deadlock, and a source
//! freed while a binding names it.
//!
//! The parties, each a sequence of steps that are atomic with respect to the
//! others (a lock acquisition, a ticket taken, a read under a held lock):
//! - two cancellers of the thread's snapshotted park, each a stop's
//!   `cancel_ipc_block`, a dying thread's drain step 11, or the sleep
//!   timer's waited retry of the expiry its CPU has carried longest
//!   (`cancel_for_timeout` with `ExpiryLock::Ticket`): take the
//!   thread's `sched_lock`, read the binding, take a ticket on the source
//!   lock; served at once, hold both and unlink; queued, release the
//!   `sched_lock`, wait for the ticket, take the `sched_lock` under the
//!   source lock and read the binding again;
//! - a waker that pins the source (a syscall's capability pin): claims the
//!   queued waiter under the source lock, releases it, then nulls the binding
//!   under the thread's `sched_lock` (`enqueue_and_wake`) and unpins;
//! - the thread, once woken, parking again on the same source (one park, a
//!   new `park_seq`) under the source lock and then its `sched_lock`, pinning
//!   the source as its syscall does;
//! - the source's teardown, once no pin is left: its drain claims a queued
//!   waiter and nulls its binding under the source lock and the thread's
//!   `sched_lock`, then the lock is taken once more
//!   ([`super::wait_out_bound_tickets`]) and the source is freed.
//!
//! The ticket lock is its two counters: a party holding an issued ticket not
//! yet released reads `now_serving`, so any such ticket at the free is a use
//! of freed memory. A spin is no step: a party waiting for its ticket is
//! enabled only once the ticket is served.

use std::collections::HashSet;

/// The snapshotted park's `park_seq`, which both cancellers gate on.
const SNAPSHOT_SEQ: u8 = 0;

/// A canceller's position in `lock_bound_source` and the unlink after it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Canceller
{
    /// Before taking the `sched_lock`.
    Start,
    /// Holding the `sched_lock`; reads the binding next.
    Read,
    /// Holding the `sched_lock` and `ticket`; tests whether it is served.
    Ticketed(u8),
    /// Holding `ticket` alone, waiting for it.
    Queued(u8),
    /// Holding the source lock; takes the `sched_lock` under it next.
    Relock,
    /// Holding both locks after a queued wait; reads the binding again.
    Reread,
    /// Holding both locks with the binding matching: unlinks and releases.
    Hold,
    /// Returned.
    Done,
}

/// The pinning waker's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Waker
{
    Idle,
    Waiting(u8),
    Holding,
    /// Claimed the waiter and released the source lock; takes the thread's
    /// `sched_lock` next.
    Waking,
    Clearing,
    Done,
}

/// The parked thread's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Thread
{
    /// Parked on the source (or stopped there by a cancel).
    Parked,
    /// Woken; may park again while the source lives.
    Ready,
    Waiting(u8),
    /// Holding the source lock; takes its `sched_lock` next and commits.
    Holding,
    Done,
}

/// The source teardown's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Teardown
{
    Idle,
    Waiting(u8),
    Holding,
    /// Holding the source lock with the waiter queued; takes its
    /// `sched_lock` next.
    Claiming,
    Clearing,
    /// Drained; takes the lock once more next (or frees, without it).
    WaitOut,
    WaitingOut(u8),
    Free,
    Done,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a model state: each flag is one fact of the protocol the exploration hashes"
)]
struct World
{
    next_ticket: u8,
    now_serving: u8,
    sched_held: bool,
    bound: bool,
    park_seq: u8,
    queued: bool,
    dying: bool,
    freed: bool,
    cancellers: [Canceller; 2],
    waker: Waker,
    thread: Thread,
    teardown: Teardown,
}

#[derive(Debug, PartialEq, Eq)]
enum Violation
{
    /// A ticket was taken on, or is still held on, a freed source.
    TicketOutlivesFree,
    /// The source was freed while a binding named it or a queue held the
    /// thread.
    FreedWhileBound,
    /// A ticket was outstanding at the free (the debug assertion of the
    /// dealloc arms).
    TicketAtFree,
    /// Two parties held the source lock at once.
    TwoHolders,
    /// A queued waiter whose binding is null.
    QueuedUnbound,
    /// No party can step, and one is mid-protocol.
    Deadlock,
    /// The exploration ended with the source not freed or still bound.
    Unfinished,
}

/// When the teardown frees the source.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Free
{
    /// After taking the lock once more ([`super::wait_out_bound_tickets`]),
    /// as the dealloc arms do.
    AfterWaitOut,
    /// Right after its drain, the negative control.
    AfterDrain,
}

/// Which protocol paths the exploration reached.
#[derive(Default, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per protocol path the exploration must reach"
)]
struct Coverage
{
    fast_hold: bool,
    queued_hold: bool,
    queued_unbound: bool,
    reparked: bool,
}

impl World
{
    fn initial() -> Self
    {
        Self {
            next_ticket: 0,
            now_serving: 0,
            sched_held: false,
            bound: true,
            park_seq: SNAPSHOT_SEQ,
            queued: true,
            dying: false,
            freed: false,
            cancellers: [Canceller::Start; 2],
            waker: Waker::Idle,
            thread: Thread::Parked,
            teardown: Teardown::Idle,
        }
    }

    /// Issue a ticket on the source; refused on a freed one.
    fn take_ticket(&mut self) -> Result<u8, Violation>
    {
        if self.freed
        {
            return Err(Violation::TicketOutlivesFree);
        }
        let t = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1);
        Ok(t)
    }

    fn release_source(&mut self)
    {
        self.now_serving = self.now_serving.wrapping_add(1);
    }

    /// Parties holding an issued ticket not yet released, and those of them
    /// holding the lock.
    fn tickets(&self) -> (usize, usize)
    {
        let mut issued = 0usize;
        let mut holding = 0usize;
        let mut count = |has: bool, holds: bool| {
            issued = issued.saturating_add(usize::from(has));
            holding = holding.saturating_add(usize::from(holds));
        };
        for c in &self.cancellers
        {
            let holds = matches!(c, Canceller::Relock | Canceller::Reread | Canceller::Hold);
            count(
                holds || matches!(c, Canceller::Ticketed(_) | Canceller::Queued(_)),
                holds,
            );
        }
        let holds = self.waker == Waker::Holding;
        count(holds || matches!(self.waker, Waker::Waiting(_)), holds);
        let holds = self.thread == Thread::Holding;
        count(holds || matches!(self.thread, Thread::Waiting(_)), holds);
        let holds = matches!(
            self.teardown,
            Teardown::Holding | Teardown::Claiming | Teardown::Clearing
        );
        count(
            holds
                || matches!(
                    self.teardown,
                    Teardown::Waiting(_) | Teardown::WaitingOut(_)
                ),
            holds,
        );
        (issued, holding)
    }

    fn check(&self) -> Result<(), Violation>
    {
        let (issued, holding) = self.tickets();
        if self.freed && issued > 0
        {
            return Err(Violation::TicketOutlivesFree);
        }
        if holding > 1
        {
            return Err(Violation::TwoHolders);
        }
        if self.queued && !self.bound
        {
            return Err(Violation::QueuedUnbound);
        }
        Ok(())
    }

    /// Whether the waker or the thread pins the source.
    fn pinned(&self) -> bool
    {
        matches!(
            self.waker,
            Waker::Waiting(_) | Waker::Holding | Waker::Waking | Waker::Clearing
        ) || matches!(self.thread, Thread::Waiting(_) | Thread::Holding)
    }

    fn step_canceller(&self, i: usize, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        let Some(&pc) = self.cancellers.get(i)
        else
        {
            return Ok(None);
        };
        let mut w = self.clone();
        let next = match pc
        {
            Canceller::Start if !w.sched_held =>
            {
                w.sched_held = true;
                Canceller::Read
            }
            Canceller::Read =>
            {
                if w.bound && w.park_seq == SNAPSHOT_SEQ
                {
                    Canceller::Ticketed(w.take_ticket()?)
                }
                else
                {
                    w.sched_held = false;
                    Canceller::Done
                }
            }
            Canceller::Ticketed(t) =>
            {
                if w.now_serving == t
                {
                    cov.fast_hold = true;
                    Canceller::Hold
                }
                else
                {
                    w.sched_held = false;
                    Canceller::Queued(t)
                }
            }
            Canceller::Queued(t) if w.now_serving == t => Canceller::Relock,
            Canceller::Relock if !w.sched_held =>
            {
                w.sched_held = true;
                Canceller::Reread
            }
            Canceller::Reread =>
            {
                if w.bound && w.park_seq == SNAPSHOT_SEQ
                {
                    cov.queued_hold = true;
                    Canceller::Hold
                }
                else
                {
                    cov.queued_unbound = true;
                    w.sched_held = false;
                    w.release_source();
                    Canceller::Done
                }
            }
            Canceller::Hold =>
            {
                // A won claim unlinks and clears the binding in the hold; a
                // lost one (a waker claimed first) leaves both to it.
                if w.queued
                {
                    w.queued = false;
                    w.bound = false;
                }
                w.release_source();
                w.sched_held = false;
                Canceller::Done
            }
            Canceller::Start | Canceller::Queued(_) | Canceller::Relock | Canceller::Done =>
            {
                return Ok(None);
            }
        };
        if let Some(c) = w.cancellers.get_mut(i)
        {
            *c = next;
        }
        Ok(Some(w))
    }

    fn step_waker(&self) -> Result<Option<Self>, Violation>
    {
        let mut w = self.clone();
        w.waker = match self.waker
        {
            Waker::Idle if !w.dying => Waker::Waiting(w.take_ticket()?),
            Waker::Waiting(t) if w.now_serving == t => Waker::Holding,
            Waker::Holding =>
            {
                w.release_source();
                if w.queued
                {
                    w.queued = false;
                    Waker::Waking
                }
                else
                {
                    Waker::Done
                }
            }
            Waker::Waking if !w.sched_held =>
            {
                w.sched_held = true;
                Waker::Clearing
            }
            Waker::Clearing =>
            {
                w.bound = false;
                if w.thread == Thread::Parked
                {
                    w.thread = Thread::Ready;
                }
                w.sched_held = false;
                Waker::Done
            }
            Waker::Idle | Waker::Waiting(_) | Waker::Waking | Waker::Done => return Ok(None),
        };
        Ok(Some(w))
    }

    fn step_thread(&self, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        let mut w = self.clone();
        w.thread = match self.thread
        {
            Thread::Ready if !w.dying => Thread::Waiting(w.take_ticket()?),
            Thread::Waiting(t) if w.now_serving == t => Thread::Holding,
            Thread::Holding if !w.sched_held =>
            {
                // The park commit under the source lock and the sched_lock,
                // both released in the same step.
                cov.reparked = true;
                w.bound = true;
                w.park_seq = w.park_seq.wrapping_add(1);
                w.queued = true;
                w.release_source();
                Thread::Done
            }
            Thread::Parked
            | Thread::Ready
            | Thread::Waiting(_)
            | Thread::Holding
            | Thread::Done => return Ok(None),
        };
        Ok(Some(w))
    }

    fn step_teardown(&self, free: Free) -> Result<Option<Self>, Violation>
    {
        let mut w = self.clone();
        w.teardown = match self.teardown
        {
            Teardown::Idle if !w.pinned() =>
            {
                w.dying = true;
                Teardown::Waiting(w.take_ticket()?)
            }
            Teardown::Waiting(t) if w.now_serving == t => Teardown::Holding,
            Teardown::Holding =>
            {
                if w.queued
                {
                    Teardown::Claiming
                }
                else
                {
                    w.release_source();
                    Teardown::WaitOut
                }
            }
            Teardown::Claiming if !w.sched_held =>
            {
                w.sched_held = true;
                Teardown::Clearing
            }
            Teardown::Clearing =>
            {
                w.queued = false;
                w.bound = false;
                if w.thread == Thread::Parked
                {
                    w.thread = Thread::Ready;
                }
                w.sched_held = false;
                w.release_source();
                Teardown::WaitOut
            }
            Teardown::WaitOut if free == Free::AfterWaitOut =>
            {
                Teardown::WaitingOut(w.take_ticket()?)
            }
            Teardown::WaitOut => Teardown::Free,
            Teardown::WaitingOut(t) if w.now_serving == t =>
            {
                w.release_source();
                Teardown::Free
            }
            Teardown::Free =>
            {
                if w.bound || w.queued
                {
                    return Err(Violation::FreedWhileBound);
                }
                if free == Free::AfterWaitOut && w.next_ticket != w.now_serving
                {
                    return Err(Violation::TicketAtFree);
                }
                w.freed = true;
                Teardown::Done
            }
            Teardown::Idle
            | Teardown::Waiting(_)
            | Teardown::Claiming
            | Teardown::WaitingOut(_)
            | Teardown::Done => return Ok(None),
        };
        Ok(Some(w))
    }

    fn successors(&self, free: Free, cov: &mut Coverage) -> Result<Vec<Self>, Violation>
    {
        let mut out = Vec::new();
        for i in 0..self.cancellers.len()
        {
            out.extend(self.step_canceller(i, cov)?);
        }
        out.extend(self.step_waker()?);
        out.extend(self.step_thread(cov)?);
        out.extend(self.step_teardown(free)?);
        Ok(out)
    }

    /// No party is mid-protocol: every one has returned or never started.
    fn at_rest(&self) -> bool
    {
        self.cancellers.iter().all(|c| *c == Canceller::Done)
            && matches!(self.waker, Waker::Idle | Waker::Done)
            && matches!(self.thread, Thread::Parked | Thread::Ready | Thread::Done)
            && self.teardown == Teardown::Done
    }
}

/// Explore every interleaving from the initial state; the states visited.
fn explore(free: Free, cov: &mut Coverage) -> Result<usize, Violation>
{
    let mut seen = HashSet::new();
    let mut stack = vec![World::initial()];
    while let Some(w) = stack.pop()
    {
        if !seen.insert(w.clone())
        {
            continue;
        }
        w.check()?;
        let next = w.successors(free, cov)?;
        if next.is_empty()
        {
            if !w.at_rest()
            {
                return Err(Violation::Deadlock);
            }
            if !w.freed || w.bound
            {
                return Err(Violation::Unfinished);
            }
        }
        stack.extend(next);
    }
    Ok(seen.len())
}

#[test]
fn every_interleaving_frees_the_source_after_its_tickets_and_ends()
{
    let mut cov = Coverage::default();
    let states = explore(Free::AfterWaitOut, &mut cov);
    assert!(states.is_ok(), "violation: {states:?}");
    assert!(
        cov.fast_hold && cov.queued_hold && cov.queued_unbound && cov.reparked,
        "the exploration missed a path: {cov:?}"
    );
}

#[test]
fn without_the_wait_out_a_queued_canceller_outlives_the_source()
{
    let mut cov = Coverage::default();
    assert_eq!(
        explore(Free::AfterDrain, &mut cov),
        Err(Violation::TicketOutlivesFree),
        "the model must catch the free that the wait-out prevents"
    );
}
