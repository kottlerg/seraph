// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/events.rs

//! The event queue of a process (`procmgr_labels::INTERRUPT`,
//! `procmgr_labels::TAKE_EVENTS`; docs/process-lifecycle.md § Jobs and Job
//! Control): the codes of the interrupts sent to the process that it has not
//! taken, oldest first, read and changed under the table lock.

use ipc::procmgr_labels::{EVENTS_MAX, TakenEvents};

/// The codes one process's queue holds at most: the queue lives in the
/// process's entry, so its size is fixed and no interrupt allocates, and past
/// it the oldest code is dropped and counted, so no handle holder grows
/// procmgr's memory for the others (docs/supervision.md § Fatal Services,
/// rule 3).
pub const QUEUE_MAX: usize = EVENTS_MAX;

/// A process's event queue: a ring of [`QUEUE_MAX`] codes and the count of
/// the codes dropped since the last take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Events
{
    codes: [u32; QUEUE_MAX],
    /// The index of the oldest code.
    head: usize,
    /// The codes held, at most [`QUEUE_MAX`].
    len: usize,
    /// The codes dropped since the last take, saturating.
    dropped: u64,
}

impl Events
{
    /// Queue `code` after the others; when the queue is full, the oldest code
    /// is dropped and counted.
    pub fn push(&mut self, code: u32)
    {
        // `head` and `len` stay below `QUEUE_MAX` and at most it, so no sum
        // wraps.
        if self.len >= QUEUE_MAX
        {
            self.head = self.head.wrapping_add(1) % QUEUE_MAX;
            self.len = QUEUE_MAX.saturating_sub(1);
            self.dropped = self.dropped.saturating_add(1);
        }
        let tail = self.head.wrapping_add(self.len) % QUEUE_MAX;
        if let Some(slot) = self.codes.get_mut(tail)
        {
            *slot = code;
            self.len = self.len.saturating_add(1);
        }
    }

    /// The queued codes and the drop count, oldest first, as the
    /// `TAKE_EVENTS` reply carries them; the queue and the count are empty
    /// after.
    pub fn take(&mut self) -> TakenEvents
    {
        let mut codes = [0u32; QUEUE_MAX];
        for (i, code) in codes.iter_mut().enumerate().take(self.len)
        {
            *code = self
                .codes
                .get(self.head.wrapping_add(i) % QUEUE_MAX)
                .copied()
                .unwrap_or(0);
        }
        // `len` never exceeds `QUEUE_MAX`, so the reply holds every code.
        let taken = TakenEvents::new(self.dropped, codes.get(..self.len).unwrap_or(&[]));
        *self = Self::default();
        taken.unwrap_or_default()
    }

    /// The codes queued.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Whether no code is queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }
}

#[cfg(test)]
mod tests
{
    use super::{Events, QUEUE_MAX};

    // Defect caught: a queue that grows past its bound, so one handle holder
    // exhausts procmgr's memory; a full queue that drops the newest code
    // instead of the oldest, or drops it uncounted; or a take that returns the
    // codes out of their order or leaves them, or the count, queued.
    #[test]
    fn the_queue_drops_the_oldest_past_its_bound_and_a_take_empties_it()
    {
        let mut events = Events::default();
        assert!(events.is_empty());
        let taken = events.take();
        assert_eq!((taken.dropped, taken.codes()), (0, &[][..]));

        events.push(7);
        events.push(9);
        let taken = events.take();
        assert_eq!((taken.dropped, taken.codes()), (0, &[7, 9][..]));
        assert!(events.is_empty());

        let extra = 3u32;
        let total = u32::try_from(QUEUE_MAX).unwrap() + extra;
        for code in 1..=total
        {
            events.push(code);
            assert!(events.len() <= QUEUE_MAX);
        }
        let taken = events.take();
        assert_eq!(taken.dropped, u64::from(extra));
        let want: Vec<u32> = (extra + 1..=total).collect();
        assert_eq!(taken.codes(), &want[..]);
        let taken = events.take();
        assert_eq!((taken.dropped, taken.codes()), (0, &[][..]));

        // The ring wraps: a take after the head has moved reads the codes in
        // their order.
        for code in 0..=u32::try_from(QUEUE_MAX).unwrap()
        {
            events.push(code);
        }
        let _ = events.take();
        events.push(40);
        events.push(41);
        assert_eq!(events.take().codes(), &[40, 41][..]);
    }

    // Defect caught: a drop count that wraps to zero after 2^64 drops, so a
    // reader is told no code was lost.
    #[test]
    fn the_drop_count_saturates()
    {
        let mut events = Events {
            dropped: u64::MAX,
            len: QUEUE_MAX,
            ..Events::default()
        };
        events.push(1);
        assert_eq!(events.take().dropped, u64::MAX);
    }
}
