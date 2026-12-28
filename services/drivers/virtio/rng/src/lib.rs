// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/rng/src/lib.rs

//! Host-testable logic of the `VirtIO` entropy driver.
//!
//! The driver binary (`main.rs`) owns the device, the request virtqueue, and
//! the IPC loop. This library holds the length arithmetic of a read (how much
//! of the request buffer the driver posts, and how many bytes of a completion
//! it hands the caller, given a length the device wrote and so does not vouch
//! for) and its turns on the request buffer ([`fill`]), which end with bytes
//! or with none in time.

use hwrng_protocol::MAX_READ_BYTES;

/// The length of the device-writable buffer the driver posts for a read of
/// `asked` bytes: `asked`, at most [`MAX_READ_BYTES`], so the device is
/// asked for no more than the caller takes and the reply carries.
#[must_use]
pub fn post_len(asked: usize) -> u32
{
    u32::try_from(asked.min(MAX_READ_BYTES)).unwrap_or(0)
}

/// The bytes of a completion the driver hands a read of `asked` bytes: the
/// length the device reports writing, `written`, clamped to the `posted`
/// buffer's length, since the used ring is device-written and a length past
/// the buffer would read memory the device did not fill, then to `asked`.
/// A buffer posted for an earlier read that timed out may be longer or
/// shorter than `asked`; the caller gets at most what it asked for.
#[must_use]
pub fn delivered_len(written: u32, posted: u32, asked: usize) -> usize
{
    usize::try_from(written.min(posted)).map_or(0, |n| n.min(asked))
}

/// The request buffer as a read of the device takes turns on it ([`fill`]).
pub trait RequestBuffer
{
    /// Post the buffer for a read of `asked` bytes, unless an earlier read's
    /// is still posted. `false` when the queue takes no buffer.
    fn post(&mut self, asked: usize) -> bool;

    /// Wait for the posted buffer to complete. Returns the length the device
    /// reports writing and the posted length, or `None` once the read's bound
    /// has passed, with the buffer still posted.
    fn wait(&mut self) -> Option<(u32, u32)>;

    /// Pause before the device is asked again. Returns whether the read's
    /// bound still stands: `false` once it has passed, when the device is not
    /// asked again.
    fn pause(&mut self) -> bool;
}

/// Have the device fill `buffer` for a read of `asked` bytes, more than 0.
/// Returns the count of bytes to hand the caller, at least 1, or `None` when
/// the device produced none within the read's bound
/// (`hwrng_protocol::errors::NOT_READY`). A completion that carries no byte
/// is not an answer: the device is asked again after a pause, so one that
/// completes every buffer empty at once is not asked in a tight loop, nor past
/// the read's bound.
pub fn fill(buffer: &mut impl RequestBuffer, asked: usize) -> Option<usize>
{
    loop
    {
        if !buffer.post(asked)
        {
            return None;
        }
        let (written, posted) = buffer.wait()?;
        let len = delivered_len(written, posted, asked);
        if len > 0
        {
            return Some(len);
        }
        if !buffer.pause()
        {
            return None;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A device that completes each posted buffer with the next of
    /// `written`, and completes none once they run out. The read's bound
    /// passes at the `bound`th pause.
    struct Script<'a>
    {
        written: &'a [u32],
        posts: usize,
        pauses: usize,
        bound: usize,
    }

    impl RequestBuffer for Script<'_>
    {
        fn post(&mut self, _asked: usize) -> bool
        {
            self.posts += 1;
            true
        }

        fn wait(&mut self) -> Option<(u32, u32)>
        {
            let (&written, rest) = self.written.split_first()?;
            self.written = rest;
            Some((written, 32))
        }

        fn pause(&mut self) -> bool
        {
            self.pauses += 1;
            self.pauses < self.bound
        }
    }

    // Defect caught: a completion of no bytes handed to the caller as a
    // success of 0 bytes, which the protocol gives a read of 0 bytes alone.
    #[test]
    fn a_device_that_only_completes_empty_fills_nothing()
    {
        let mut device = Script {
            written: &[0, 0],
            posts: 0,
            pauses: 0,
            bound: usize::MAX,
        };
        assert_eq!(fill(&mut device, 32), None);
        assert_eq!((device.posts, device.pauses), (3, 2));
    }

    // Defect caught: a read given up at an empty completion, although the
    // device produces bytes within the read's bound.
    #[test]
    fn an_empty_completion_is_followed_by_another_ask()
    {
        let mut device = Script {
            written: &[0, 5],
            posts: 0,
            pauses: 0,
            bound: usize::MAX,
        };
        assert_eq!(fill(&mut device, 32), Some(5));
        assert_eq!((device.posts, device.pauses), (2, 1));
    }

    // Defect caught: a device that completes every buffer empty before it is
    // looked at keeping a read, and the driver's one thread, for good.
    #[test]
    fn a_device_that_never_stops_completing_empty_is_given_up_at_the_bound()
    {
        let mut device = Script {
            written: &[0; 100],
            posts: 0,
            pauses: 0,
            bound: 4,
        };
        assert_eq!(fill(&mut device, 32), None);
        assert_eq!((device.posts, device.pauses), (4, 4));
    }

    #[test]
    fn post_len_asks_the_device_for_no_more_than_one_reply_carries()
    {
        assert_eq!(post_len(16), 16);
        assert_eq!(
            post_len(MAX_READ_BYTES + 1),
            u32::try_from(MAX_READ_BYTES).unwrap()
        );
    }

    #[test]
    fn delivered_len_never_reads_past_the_posted_buffer()
    {
        // A device reporting more than the buffer holds gets the buffer.
        assert_eq!(delivered_len(4096, 32, 64), 32);
    }

    #[test]
    fn delivered_len_never_hands_more_than_was_asked()
    {
        // A buffer posted for an earlier, longer read that timed out.
        assert_eq!(delivered_len(64, 64, 8), 8);
    }

    #[test]
    fn delivered_len_hands_a_short_completion_as_it_is()
    {
        assert_eq!(delivered_len(5, 32, 32), 5);
        assert_eq!(delivered_len(0, 32, 32), 0);
    }
}
