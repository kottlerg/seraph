// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/input/src/lib.rs

//! Host-testable logic of the `VirtIO` input driver.
//!
//! The driver binary (`main.rs`) owns the device, the event virtqueue, and
//! the IPC loop. This library holds the judgement of an eventq completion's
//! length ([`is_whole_event`]).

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

#[cfg(test)]
mod tests
{
    use super::*;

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
