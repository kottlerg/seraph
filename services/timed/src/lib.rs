// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/timed/src/lib.rs

//! Host-testable part of timed (services/timed/README.md): what timed knows
//! of the wall clock while the thread that resolves the RTC runs, and after.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

/// The wall-clock offset, the wall time less the uptime of the same instant
/// in microseconds, as the resolving thread gives it.
pub enum Clock
{
    /// The thread has given nothing yet. It sends the offset once it has it,
    /// and drops its sender without one when there is none.
    Resolving(Receiver<u64>),
    /// The offset.
    Known(u64),
    /// The thread ended with no offset.
    Absent,
}

impl Clock
{
    /// Wait at most `bound` for the resolving thread to end, and take what it
    /// gave. With the bound passed the clock stays [`Self::Resolving`].
    pub fn wait(&mut self, bound: Duration)
    {
        let Self::Resolving(resolved) = self
        else
        {
            return;
        };
        match resolved.recv_timeout(bound)
        {
            Ok(offset) => *self = Self::Known(offset),
            Err(RecvTimeoutError::Disconnected) => *self = Self::Absent,
            Err(RecvTimeoutError::Timeout) =>
            {}
        }
    }

    /// The offset, once the resolving thread has given it, however late;
    /// `None` until then, and for good when it ended without one.
    pub fn offset(&mut self) -> Option<u64>
    {
        self.wait(Duration::ZERO);
        match self
        {
            Self::Known(offset) => Some(*offset),
            Self::Resolving(_) | Self::Absent => None,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::sync::mpsc::channel;

    // Defect caught: a timed that gives the RTC's driver up when its wait
    // ends, and so has no wall clock for the boot when devmgr serves it later.
    #[test]
    fn an_offset_given_after_the_wait_ended_is_served()
    {
        let (send, resolved) = channel();
        let mut clock = Clock::Resolving(resolved);
        clock.wait(Duration::from_millis(1));
        assert!(matches!(clock, Clock::Resolving(_)));
        assert_eq!(clock.offset(), None);
        send.send(7).unwrap();
        assert_eq!(clock.offset(), Some(7));
        drop(send);
        assert_eq!(clock.offset(), Some(7), "the offset outlives the thread");
    }

    #[test]
    fn a_wait_ends_with_the_thread_whatever_it_gave()
    {
        let (send, resolved) = channel();
        let mut clock = Clock::Resolving(resolved);
        send.send(9).unwrap();
        clock.wait(Duration::MAX);
        assert!(matches!(clock, Clock::Known(9)));

        let (send, resolved) = channel();
        let mut clock = Clock::Resolving(resolved);
        drop(send);
        clock.wait(Duration::MAX);
        assert!(matches!(clock, Clock::Absent));
        assert_eq!(clock.offset(), None);
    }
}
