// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/pass.rs

//! How an event goes past the threads whose waits are over.
//!
//! A thread that timed out stays in its queue until it runs again, and a client
//! decides how many such threads stand before one that waits. So an event looks at
//! [`PAST_PER_HOLD`] of them in one hold of the object's lock, lets go of the lock,
//! takes the pending interrupts, and goes on in another hold. It looks only at the
//! threads that were in the queue when it came, so that no thread that joins keeps
//! it at work: an object counts rounds, a thread that joins its queue notes the
//! round it joined in, and an event that has to go on begins a new one
//! (core/kernel/docs/wait-protocol.md § Waits That Are Over).

use super::DRAIN_BATCH_WAITERS;
use crate::sched::thread::ThreadControlBlock;

/// Threads whose waits are over that an event meets in one hold of a lock. One in
/// the host tests, so that every way past two of them opens a window.
pub(crate) const PAST_PER_HOLD: u32 = if cfg!(test) { 1 } else { DRAIN_BATCH_WAITERS };

/// How far an event has come with one queue.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Pass
{
    /// The round the event began when it first had to go on: a thread that joined
    /// in that round or a later one came after the event. `None` in the first hold,
    /// in which every thread was there first.
    until: Option<u32>,
}

impl Pass
{
    /// The pass of an event that has looked at no thread yet.
    pub(crate) const fn new() -> Self
    {
        Self { until: None }
    }

    /// Whether the event leaves alone a thread that joined the queue in the round
    /// `joined`; the object is in `round` now. An object behind the round this
    /// began is another one, made where the event's own was, whose threads all came
    /// after the event.
    ///
    /// The count wraps, which does no harm. The event that begins a round while a
    /// thread waits has just met threads before it in the queue, which it took off
    /// or which somebody else is about to. So a thread that waits sees no more
    /// rounds begin than there were threads before it, and the two are never half
    /// the count apart. One whose wait is over, and which is taken for a later one,
    /// takes itself off when it runs.
    pub(crate) const fn leaves(self, joined: u32, round: u32) -> bool
    {
        match self.until
        {
            None => false,
            Some(until) => !round_before(joined, until) || round_before(round, until),
        }
    }

    /// Whether the event has gone on after its first hold.
    pub(crate) const fn went_on(self) -> bool
    {
        self.until.is_some()
    }

    /// The event has to go on in another hold: at the first time, begin a new round
    /// of the object.
    pub(crate) fn goes_on(&mut self, round: &mut u32)
    {
        if self.until.is_none()
        {
            *round = round.wrapping_add(1);
            self.until = Some(*round);
        }
    }
}

/// What one hold of an event found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Past
{
    /// It ended the wait of this thread, which it owes the wake.
    Ended(*mut ThreadControlBlock),
    /// No thread that was there when the event came waits.
    Nobody,
    /// It met as many waits that are over as one hold may, and there are more
    /// threads to look at.
    More,
}

/// Whether round `a` came before round `b`, the two less than half the count apart.
pub(crate) const fn round_before(a: u32, b: u32) -> bool
{
    let ahead = b.wrapping_sub(a);
    ahead != 0 && ahead < 1 << 31
}

/// Let go of `lock` between two holds of an event, take this CPU's pending
/// interrupts, and take the lock again. Returns the flags of the new hold.
///
/// # Safety
/// The caller holds `lock` with the flags `saved`, and no other lock, and runs
/// where interrupts may be taken. The object lives until it lets go of the lock for
/// good.
pub(crate) unsafe fn pause(lock: &crate::sync::Spinlock, saved: u64) -> u64
{
    // SAFETY: the lock is held with these flags (contract).
    unsafe { lock.unlock_raw(saved) };
    crate::cap::object::plain_window();
    // SAFETY: the object is live, and no lock is held (contract); the caller
    // releases this hold with the flags returned.
    unsafe { lock.lock_raw() }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: an event that goes on looks at a thread that joined after it
    // came, so a client that joins threads keeps it at work; or it leaves one that
    // was there first, which is then never woken.
    #[test]
    fn a_pass_takes_the_threads_that_were_there_first_across_the_wrap()
    {
        for start in [0, 7, u32::MAX - 1, u32::MAX]
        {
            let mut round = start;
            let mut pass = Pass::new();
            assert!(!pass.leaves(round, round));
            pass.goes_on(&mut round);
            assert_eq!(round, start.wrapping_add(1));
            assert!(!pass.leaves(start, round));
            assert!(!pass.leaves(start.wrapping_sub(3), round));
            assert!(pass.leaves(round, round));

            // Another event begins the next round; this one keeps its own.
            let mut other = Pass::new();
            other.goes_on(&mut round);
            pass.goes_on(&mut round);
            assert_eq!(round, start.wrapping_add(2));
            assert!(pass.leaves(start.wrapping_add(1), round));
            assert!(!other.leaves(start.wrapping_add(1), round));
        }
    }

    // Defect guarded: the event goes on at an object made where its own was, and
    // takes that object's threads for ones that were there before it.
    #[test]
    fn a_pass_leaves_every_thread_of_an_object_in_an_earlier_round()
    {
        let mut round = 41;
        let mut pass = Pass::new();
        pass.goes_on(&mut round);
        assert!(pass.leaves(0, 0));
        assert!(pass.leaves(41, 41));
        assert!(!pass.leaves(41, 42));
    }
}
