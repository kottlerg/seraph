// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/console/src/lib.rs

//! Host-testable logic of the `VirtIO` console driver.
//!
//! The driver binary (`main.rs`) owns the device, its two virtqueues, and the
//! IPC loops. This library holds the byte queue received bytes wait in between
//! the device's receive buffers and a client's read ([`RxQueue`]), and the
//! answer to a write over a transmit queue of one entry ([`write`]).

#![no_std]

/// The device's transmit side, one transmission in flight at a time.
pub trait Transmit
{
    /// Wait until the device has completed the transmission in flight, for a
    /// bounded time: whether none is in flight now.
    fn settle(&mut self) -> bool;

    /// Hand `bytes`, not empty, to the device: whether it has them. Called
    /// only with no transmission in flight.
    fn send(&mut self, bytes: &[u8]) -> bool;
}

/// Write `bytes` through `port` and wait until the device has taken them.
/// Each of the two waits, for an earlier transmission and for this one, has
/// [`Transmit::settle`]'s bound. An empty write only waits for the one in
/// flight.
///
/// # Errors
///
/// The bytes taken, when the device did not complete a transmission in time:
/// none when it was an earlier one, whose buffer the device still reads, or
/// all of them when it was this one, which the device still holds and sends
/// when it goes on.
pub fn write(port: &mut impl Transmit, bytes: &[u8]) -> Result<(), usize>
{
    if !port.settle()
    {
        return Err(0);
    }
    if bytes.is_empty()
    {
        return Ok(());
    }
    if !port.send(bytes)
    {
        return Err(0);
    }
    if port.settle()
    {
        Ok(())
    }
    else
    {
        Err(bytes.len())
    }
}

/// A first-in, first-out queue of `N` received bytes.
///
/// The device fills whole receive buffers, and a read replies with at most
/// one message's worth of bytes, so a buffer's bytes can outlast the read
/// that drained it. The driver takes a filled buffer off the used ring only
/// when the queue has room for all of it ([`Self::free`]), so no received
/// byte is dropped: while the queue is full, buffers stay with the device
/// and it stops taking input.
pub struct RxQueue<const N: usize>
{
    bytes: [u8; N],
    /// Slot of the oldest byte; below `N` (0 when `N` is 0).
    head: usize,
    /// Bytes held; at most `N`.
    len: usize,
}

impl<const N: usize> Default for RxQueue<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<const N: usize> RxQueue<N>
{
    /// An empty queue.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            bytes: [0; N],
            head: 0,
            len: 0,
        }
    }

    /// The number of bytes the queue holds.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.len
    }

    /// Whether the queue holds no byte.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// The number of bytes the queue has room for.
    #[must_use]
    pub fn free(&self) -> usize
    {
        // `len` is at most `N`: no saturation.
        N.saturating_sub(self.len)
    }

    /// The slot `offset` bytes past the oldest one, wrapped around the
    /// storage; `offset` is at most `N`.
    fn slot(&self, offset: usize) -> usize
    {
        // `head` is below `N` and `offset` at most `N`, so the sum does not
        // saturate; `N` of 0 holds no slot, and every offset names slot 0.
        self.head.saturating_add(offset).checked_rem(N).unwrap_or(0)
    }

    /// Append as much of `src` as fits, in order; returns the count appended.
    pub fn push(&mut self, src: &[u8]) -> usize
    {
        let n = src.len().min(self.free());
        let tail = self.slot(self.len);
        let Some((front, back)) = self.bytes.split_at_mut_checked(tail)
        else
        {
            return 0;
        };
        // The free slots in ring order: from the tail to the end of the
        // storage, then from its start.
        for (slot, &b) in back.iter_mut().chain(front).zip(src.iter().take(n))
        {
            *slot = b;
        }
        // `n` is at most `free()`: no saturation.
        self.len = self.len.saturating_add(n);
        n
    }

    /// Move the oldest bytes into `dst`, as many as it holds or the queue
    /// has; returns the count moved.
    pub fn pop(&mut self, dst: &mut [u8]) -> usize
    {
        let n = dst.len().min(self.len);
        let Some((front, back)) = self.bytes.split_at_checked(self.head)
        else
        {
            return 0;
        };
        // The held bytes in ring order: from the head to the end of the
        // storage, then from its start.
        for (slot, &b) in dst.iter_mut().zip(back.iter().chain(front)).take(n)
        {
            *slot = b;
        }
        self.head = self.slot(n);
        // `n` is at most `len`: no saturation.
        self.len = self.len.saturating_sub(n);
        n
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// A device that completes a transmission only while it is `running`.
    struct Port
    {
        running: bool,
        in_flight: bool,
        sent: Vec<Vec<u8>>,
    }

    impl Transmit for Port
    {
        fn settle(&mut self) -> bool
        {
            self.in_flight &= !self.running;
            !self.in_flight
        }

        fn send(&mut self, bytes: &[u8]) -> bool
        {
            assert!(!self.in_flight, "the buffer the device reads was written");
            self.in_flight = true;
            self.sent.push(bytes.to_vec());
            true
        }
    }

    // Defect caught: a write that waits for good on a device that completes
    // none; bytes the device holds reported as not taken, so the client sends
    // them twice; or a write that overwrites the buffer of one still in flight.
    #[test]
    fn a_write_the_device_does_not_complete_is_answered_with_the_bytes_it_took()
    {
        let mut port = Port {
            running: false,
            in_flight: false,
            sent: Vec::new(),
        };
        assert_eq!(write(&mut port, b""), Ok(()));
        assert_eq!(write(&mut port, b"abc"), Err(3));
        assert_eq!(write(&mut port, b"de"), Err(0));
        assert_eq!(write(&mut port, b""), Err(0));
        port.running = true;
        assert_eq!(write(&mut port, b"de"), Ok(()));
        assert_eq!(write(&mut port, b""), Ok(()));
        assert_eq!(port.sent, [b"abc".to_vec(), b"de".to_vec()]);
    }

    #[test]
    fn bytes_leave_in_the_order_they_arrived_across_the_wrap()
    {
        let mut q = RxQueue::<8>::new();
        assert_eq!(q.push(b"abcdef"), 6);
        let mut out = [0u8; 4];
        assert_eq!(q.pop(&mut out), 4);
        assert_eq!(&out, b"abcd");
        // The next push wraps past the end of the storage.
        assert_eq!(q.push(b"ghijk"), 5);
        let mut out = [0u8; 16];
        assert_eq!(q.pop(&mut out), 7);
        assert_eq!(&out[..7], b"efghijk");
        assert!(q.is_empty());
    }

    #[test]
    fn a_push_past_the_room_left_takes_only_what_fits()
    {
        let mut q = RxQueue::<4>::new();
        assert_eq!(q.push(b"abc"), 3);
        assert_eq!(q.free(), 1);
        assert_eq!(q.push(b"de"), 1);
        assert_eq!(q.free(), 0);
        assert_eq!(q.push(b"f"), 0);
        let mut out = [0u8; 8];
        assert_eq!(q.pop(&mut out), 4);
        assert_eq!(&out[..4], b"abcd");
    }

    #[test]
    fn a_queue_of_no_bytes_takes_and_gives_none()
    {
        let mut q = RxQueue::<0>::new();
        assert_eq!(q.free(), 0);
        assert_eq!(q.push(b"ab"), 0);
        let mut out = [0u8; 2];
        assert_eq!(q.pop(&mut out), 0);
        assert!(q.is_empty());
    }

    #[test]
    fn a_full_queue_wraps_its_head_back_to_the_first_slot()
    {
        let mut q = RxQueue::<4>::new();
        assert_eq!(q.push(b"abcd"), 4);
        let mut out = [0u8; 4];
        assert_eq!(q.pop(&mut out), 4);
        assert_eq!(&out, b"abcd");
        assert_eq!(q.push(b"efgh"), 4);
        assert_eq!(q.pop(&mut out), 4);
        assert_eq!(&out, b"efgh");
    }

    #[test]
    fn a_pop_into_a_short_buffer_leaves_the_rest_queued()
    {
        let mut q = RxQueue::<8>::new();
        q.push(b"xyz");
        let mut out = [0u8; 2];
        assert_eq!(q.pop(&mut out), 2);
        assert_eq!(q.len(), 1);
        assert_eq!(q.pop(&mut []), 0);
        let mut out = [0u8; 2];
        assert_eq!(q.pop(&mut out), 1);
        assert_eq!(out[0], b'z');
    }
}
