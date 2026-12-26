// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/teardowns.rs

//! The teardowns whose tails are still running, as a destroy waits on them.
//!
//! A teardown takes a process's entry under procmgr's table lock and runs its
//! tail after releasing it: the release of the process's kernel objects, the
//! `PROCESS_DIED` to memmgr, the image release, the end posts and the death
//! forward to logd. A `RELEASE_HOLD` waits as a destroy does, so its
//! `PROCESS_DIED` follows the release of the kernel objects. A
//! `DESTROY_PROCESS` or `DESTROY_CHILD` replies once every tail begun before its wait has run,
//! which, after its own drain of the subtree's marked entries, covers each
//! process of its subtree, whichever thread took the entry
//! (services/procmgr/docs/ipc-interface.md § Label 8). [`Teardowns`] is the
//! record that wait reads.
//!
//! The record holds two counts and no list, so a teardown's start allocates
//! nothing. Each tail is counted in the epoch it began in. Only the two latest
//! epochs can have tails running: the epoch advances only once no tail of the
//! one before the current runs, so the count of an epoch's parity is that
//! epoch's alone. A waiter takes a [`Mark`] (the current epoch), advances the
//! epoch as soon as it may, and is done once no tail of its marked epoch, or of
//! an earlier one, runs. A tail begun after the advance counts in a later epoch
//! and does not hold the waiter, so a wait ends once the tails running at its
//! mark, and those begun before its advance, have ended.

/// The tails of procmgr's teardowns that are still running, counted by the
/// parity of the epoch each began in. Kept behind procmgr's table lock.
#[derive(Debug, Default)]
pub struct Teardowns
{
    /// The epoch a teardown begun now counts in.
    epoch: u64,
    /// Running tails of the even epochs; at most one even epoch has any.
    even: u64,
    /// Running tails of the odd epochs; at most one odd epoch has any.
    odd: u64,
}

/// A running teardown's tail, counted in [`Teardowns`] from its take until
/// [`Teardowns::end`]. It is neither `Copy` nor `Clone`, so each tail
/// ends once.
#[derive(Debug)]
#[must_use = "a tail that never ends holds every destroy that waits on it"]
pub struct Ticket
{
    epoch: u64,
}

/// The point a destroy's wait starts from ([`Teardowns::mark`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark
{
    epoch: u64,
}

impl Teardowns
{
    /// No tail running.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            epoch: 0,
            even: 0,
            odd: 0,
        }
    }

    /// The running count of the epochs of `epoch`'s parity.
    fn count_mut(&mut self, epoch: u64) -> &mut u64
    {
        if epoch & 1 == 0
        {
            &mut self.even
        }
        else
        {
            &mut self.odd
        }
    }

    /// The running count of the epochs of `epoch`'s parity.
    fn count(&self, epoch: u64) -> u64
    {
        if epoch & 1 == 0 { self.even } else { self.odd }
    }

    /// Count a teardown's tail as running, from the take of its entry.
    pub fn begin(&mut self) -> Ticket
    {
        let epoch = self.epoch;
        let count = self.count_mut(epoch);
        // At most one tail per procmgr thread runs at a time.
        *count = count.saturating_add(1);
        Ticket { epoch }
    }

    /// Count the tail of `ticket` as ended, after its last step.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the end takes the ticket, so a tail cannot end twice"
    )]
    pub fn end(&mut self, ticket: Ticket)
    {
        let count = self.count_mut(ticket.epoch);
        *count = count.saturating_sub(1);
    }

    /// Mark the tails running now, and those begun until the waiter's
    /// advance, as the ones a wait from here waits for
    /// ([`Teardowns::ended_before`]).
    #[must_use]
    pub fn mark(&self) -> Mark
    {
        Mark { epoch: self.epoch }
    }

    /// Whether every tail `mark` covers has ended. First advances the epoch
    /// past the mark's when no tail of the epoch before it runs, so a tail
    /// begun from then on is not one the wait covers.
    pub fn ended_before(&mut self, mark: Mark) -> bool
    {
        let next = mark.epoch.wrapping_add(1);
        if self.epoch == mark.epoch && self.count(next) == 0
        {
            self.epoch = next;
        }
        match self.epoch.wrapping_sub(mark.epoch)
        {
            // The epoch before the mark's still has a tail running.
            0 => false,
            // No tail of an epoch before the mark's runs; the mark's own
            // takes no new one.
            1 => self.count(mark.epoch) == 0,
            // The epoch advanced past `next` only once the mark's epoch,
            // of the same parity as the one after `next`, had no tail left.
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_wait_with_no_tail_running_ends_at_once()
    {
        let mut t = Teardowns::new();
        let mark = t.mark();
        assert!(t.ended_before(mark));
    }

    #[test]
    fn a_wait_lasts_until_a_tail_begun_before_its_mark_ends()
    {
        // The reaper took the entry and runs the tail; a destroy that finds
        // no entry marks and waits.
        let mut t = Teardowns::new();
        let reaped = t.begin();
        let mark = t.mark();
        assert!(!t.ended_before(mark));
        assert!(!t.ended_before(mark));
        t.end(reaped);
        assert!(t.ended_before(mark));
    }

    #[test]
    fn a_wait_waits_for_every_tail_begun_before_its_mark_in_any_order()
    {
        let mut t = Teardowns::new();
        let a = t.begin();
        let b = t.begin();
        let mark = t.mark();
        t.end(b);
        assert!(!t.ended_before(mark));
        t.end(a);
        assert!(t.ended_before(mark));
    }

    #[test]
    fn a_tail_begun_after_the_waiters_advance_does_not_hold_it()
    {
        let mut t = Teardowns::new();
        let before = t.begin();
        let mark = t.mark();
        assert!(!t.ended_before(mark));
        let after = t.begin();
        t.end(before);
        assert!(t.ended_before(mark));
        t.end(after);
    }

    #[test]
    fn a_wait_whose_earlier_epoch_still_runs_covers_tails_begun_before_its_advance()
    {
        // A first waiter advances the epoch past a running tail; a second
        // waiter marks the new epoch, so it cannot advance until that tail
        // ends, and a tail begun meanwhile counts in its marked epoch.
        let mut t = Teardowns::new();
        let old = t.begin();
        let first = t.mark();
        assert!(!t.ended_before(first));
        let second = t.mark();
        assert_ne!(first, second);
        assert!(!t.ended_before(second));
        let meanwhile = t.begin();
        t.end(old);
        assert!(t.ended_before(first));
        assert!(!t.ended_before(second));
        t.end(meanwhile);
        assert!(t.ended_before(second));
    }

    #[test]
    fn a_wait_ends_once_later_waiters_have_advanced_the_epoch_twice()
    {
        let mut t = Teardowns::new();
        let mark = t.mark();
        let held = t.begin();
        assert!(!t.ended_before(mark));
        t.end(held);
        let later = t.mark();
        assert!(t.ended_before(later));
        let latest = t.mark();
        assert!(t.ended_before(latest));
        assert!(t.ended_before(mark));
    }
}
