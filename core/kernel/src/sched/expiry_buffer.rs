// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/expiry_buffer.rs

//! The sleep-list timer's buffer of popped expiries.
//!
//! The timer pop moves each due sleep-list entry into this buffer under the
//! sleep-list lock, as a snapshot, and the expiry then resolves the snapshots
//! in order after it releases that lock. A timed IPC park whose source lock
//! stays busy for its bounded tries (`crate::sched::TIMER_SOURCE_TRIES`)
//! does not resolve: its snapshot stays in the buffer, still popped, and the
//! next tick's expiry retries it before it takes new pops. The buffer is
//! fixed in size, so a pop takes no more entries than it has free slots
//! ([`ExpiryBuffer::pop_budget`]); the entries it leaves stay listed and due.
//!
//! Pure bookkeeping over a copyable snapshot, so it is host-tested; what a
//! snapshot holds and how one resolves is the timer's
//! (`crate::sched::sleep_check_wakeups`,
//! core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants).

/// A fixed buffer of at most `N` expiry snapshots, in the order they were
/// pushed: the carried ones first, oldest first, then the latest pop's.
pub struct ExpiryBuffer<T: Copy, const N: usize>
{
    entries: [T; N],
    len: usize,
}

impl<T: Copy, const N: usize> ExpiryBuffer<T, N>
{
    /// An empty buffer; `empty` fills the unused slots and is never read.
    pub const fn new(empty: T) -> Self
    {
        Self {
            entries: [empty; N],
            len: 0,
        }
    }

    /// The number of snapshots held.
    #[cfg(test)]
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Whether no snapshot is held.
    #[cfg(test)]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// How many entries the next pop may take: at most `batch`, and never
    /// more than the free slots, so every popped entry has a slot.
    pub const fn pop_budget(&self, batch: usize) -> usize
    {
        let free = N.saturating_sub(self.len);
        if free < batch { free } else { batch }
    }

    /// Append `entry`. Returns false, holding nothing new, when the buffer
    /// is full: a pop that took no more than [`Self::pop_budget`] entries
    /// never meets that.
    pub fn push(&mut self, entry: T) -> bool
    {
        let Some(slot) = self.entries.get_mut(self.len)
        else
        {
            return false;
        };
        *slot = entry;
        self.len = self.len.saturating_add(1);
        true
    }

    /// Resolve every snapshot in order: `resolve` returns true to keep one
    /// for the next tick. The kept snapshots stay in their order, ahead of
    /// any pushed later; the others leave the buffer.
    pub fn resolve(&mut self, mut resolve: impl FnMut(T) -> bool)
    {
        let mut kept = 0usize;
        for i in 0..self.len
        {
            let Some(&entry) = self.entries.get(i)
            else
            {
                break;
            };
            if resolve(entry)
            {
                // kept <= i < len <= N, so the slot exists.
                if let Some(slot) = self.entries.get_mut(kept)
                {
                    *slot = entry;
                }
                kept = kept.saturating_add(1);
            }
        }
        self.len = kept;
    }
}

#[cfg(test)]
mod tests
{
    use super::ExpiryBuffer;

    #[test]
    fn pop_budget_is_the_batch_or_the_free_slots()
    {
        let mut b: ExpiryBuffer<u32, 8> = ExpiryBuffer::new(0);
        assert_eq!(b.pop_budget(4), 4);
        for i in 0..6
        {
            assert!(b.push(i));
        }
        assert_eq!(b.pop_budget(4), 2);
        assert!(b.push(6));
        assert!(b.push(7));
        assert_eq!(b.pop_budget(4), 0);
    }

    #[test]
    fn a_full_buffer_refuses_a_push_and_keeps_what_it_holds()
    {
        let mut b: ExpiryBuffer<u32, 2> = ExpiryBuffer::new(0);
        assert!(b.push(1));
        assert!(b.push(2));
        assert!(!b.push(3));
        let mut seen = Vec::new();
        b.resolve(|e| {
            seen.push(e);
            false
        });
        assert_eq!(seen, [1, 2]);
        assert!(b.is_empty());
    }

    #[test]
    fn resolve_visits_in_order_and_keeps_the_carried_ahead_of_new_pops()
    {
        let mut b: ExpiryBuffer<u32, 8> = ExpiryBuffer::new(0);
        for i in 1..=5
        {
            assert!(b.push(i));
        }
        let mut seen = Vec::new();
        // Keep the even ones, as contended entries are kept.
        b.resolve(|e| {
            seen.push(e);
            e % 2 == 0
        });
        assert_eq!(seen, [1, 2, 3, 4, 5]);
        assert_eq!(b.len(), 2);
        assert!(b.push(9));
        let mut next = Vec::new();
        b.resolve(|e| {
            next.push(e);
            false
        });
        assert_eq!(next, [2, 4, 9]);
        assert!(b.is_empty());
    }

    #[test]
    fn no_snapshot_is_lost_across_ticks()
    {
        // Every entry pushed is resolved exactly once with a false return,
        // however many ticks keep it first.
        let mut b: ExpiryBuffer<u32, 4> = ExpiryBuffer::new(0);
        let mut tries = [0u32; 16];
        let mut done = Vec::new();
        let mut next = 0u32;
        for _tick in 0..64
        {
            let budget = b.pop_budget(3);
            for _ in 0..budget
            {
                if next < 16
                {
                    assert!(b.push(next));
                    next += 1;
                }
            }
            b.resolve(|e| {
                tries[e as usize] += 1;
                // Entry e stays contended for e % 3 ticks.
                if tries[e as usize] > e % 3
                {
                    done.push(e);
                    false
                }
                else
                {
                    true
                }
            });
        }
        done.sort_unstable();
        assert_eq!(done, (0..16).collect::<Vec<_>>());
        assert!(b.is_empty());
    }
}
