// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/input/src/lib.rs

//! Host-testable logic of the `VirtIO` input driver.
//!
//! The driver binary (`main.rs`) owns the device, the event virtqueue, and
//! the IPC loop. This library holds the judgement of an eventq completion's
//! length ([`is_whole_event`]) and the batch of events a read was answered
//! with, kept until its reply is known to have reached the reader
//! ([`LastBatch`]).

/// Bytes of one virtio-input event (`VirtIO` 1.2 §5.8.6.2: `type` and `code`,
/// 16 bits each, and `value`, 32 bits), the length of each eventq buffer.
pub const EVENT_SIZE: u32 = 8;

/// Whether an eventq completion whose used element reports `len` bytes
/// written holds a whole event. The driver reads nothing past the first
/// `len` bytes of a buffer (`VirtIO` 1.2 §2.7.8.2), so a shorter completion
/// carries no event: the bytes it did not write are the slot's previous
/// event, or zeros. A `len` past the buffer is the device's error; the
/// event's 8 bytes lie inside the buffer, so it is read.
#[must_use]
pub fn is_whole_event(len: u32) -> bool
{
    len >= EVENT_SIZE
}

/// Where a [`LastBatch`]'s events are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Batch
{
    /// Delivered, or never read: nothing is kept.
    None,
    /// In the reply last set, whose delivery is not yet known.
    Sent,
    /// In a reply that reached no reader: the next read's.
    Lost,
}

/// The batch of at most `N` packed events the last read was answered with.
///
/// A read takes its events off the device's ring for good, and its caller may
/// be gone by the time a key arrives, so the batch is kept until the reply
/// that carries it is known to have been delivered. One that was not is the
/// next read's answer, ahead of any newer event.
pub struct LastBatch<const N: usize>
{
    events: [u64; N],
    count: usize,
    state: Batch,
}

impl<const N: usize> Default for LastBatch<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<const N: usize> LastBatch<N>
{
    /// No batch kept.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            events: [0; N],
            count: 0,
            state: Batch::None,
        }
    }

    /// Take the outcome of the last reply, to be called after each receive:
    /// `undelivered` says that it reached no caller
    /// (`ipc::serve::Reply::undelivered`). It decides on a batch only when
    /// that reply carried one, so a refusal answered between a lost batch and
    /// the next read leaves the batch kept.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`undelivered` is the reply slot's own report, data rather than a mode"
    )]
    pub const fn settle(&mut self, undelivered: bool)
    {
        if matches!(self.state, Batch::Sent)
        {
            self.state = if undelivered
            {
                Batch::Lost
            }
            else
            {
                Batch::None
            };
        }
    }

    /// The events to answer a read with: the batch of a reply that reached no
    /// reader, else the ones `read` puts at the front of the array it is
    /// given, whose count it returns. They stay kept until [`Self::settle`]
    /// learns that their reply was delivered.
    pub fn answer(&mut self, read: impl FnOnce(&mut [u64; N]) -> usize) -> &[u64]
    {
        if self.state != Batch::Lost
        {
            self.count = read(&mut self.events);
        }
        self.state = Batch::Sent;
        self.events.get(..self.count).unwrap_or(&self.events)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A read of the device that yields `events`.
    fn read(events: &[u64]) -> impl FnOnce(&mut [u64; 4]) -> usize
    {
        |out| {
            out[..events.len()].copy_from_slice(events);
            events.len()
        }
    }

    // Defect caught: key events taken off the ring for a caller that is gone,
    // which the next reader never sees, or sees after newer ones.
    #[test]
    fn a_batch_that_reached_no_reader_answers_the_next_read_first()
    {
        let mut last = LastBatch::<4>::new();
        assert_eq!(last.answer(read(&[1, 2])), [1, 2]);
        last.settle(true);
        assert_eq!(last.answer(read(&[3])), [1, 2]);
        // Its second reply is lost too.
        last.settle(true);
        assert_eq!(last.answer(read(&[3])), [1, 2]);
        last.settle(false);
        assert_eq!(last.answer(read(&[3])), [3]);
    }

    // Defect caught: a delivered batch given to a second read, which types its
    // keys twice.
    #[test]
    fn a_delivered_batch_is_given_once()
    {
        let mut last = LastBatch::<4>::new();
        assert_eq!(last.answer(read(&[1])), [1]);
        last.settle(false);
        // A receive that fails settles the same slot again.
        last.settle(false);
        assert_eq!(last.answer(read(&[2])), [2]);
    }

    // Defect caught: a kept batch dropped at the delivery of a refusal, whose
    // reply carried no events.
    #[test]
    fn a_refusal_between_leaves_a_lost_batch_kept()
    {
        let mut last = LastBatch::<4>::new();
        assert_eq!(last.answer(read(&[1])), [1]);
        last.settle(true);
        // The reply of another request, delivered.
        last.settle(false);
        assert_eq!(last.answer(read(&[2])), [1]);
    }

    #[test]
    fn a_completion_shorter_than_an_event_holds_none()
    {
        for len in 0..EVENT_SIZE
        {
            assert!(!is_whole_event(len), "a {len}-byte completion was read");
        }
    }

    #[test]
    fn a_completion_of_an_event_or_more_holds_one()
    {
        assert!(is_whole_event(EVENT_SIZE));
        assert!(is_whole_event(9));
        assert!(is_whole_event(u32::MAX));
    }
}
