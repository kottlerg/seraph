// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/deadline.rs

//! The hangup deadlines (services/sessiond/README.md § Role): the
//! clock they are kept on, the bound of each service thread's wait, and the
//! end of each session whose hangup's grace ran out.

use std::time::Instant;

use crate::Sessiond;

/// Milliseconds since `epoch` on the monotonic clock, at least 1, so a
/// deadline taken from it is never the 0 that reads as none.
pub fn now_ms(epoch: Instant) -> u64
{
    u64::try_from(epoch.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

impl Sessiond
{
    /// End every session whose hangup's grace ran out.
    pub(crate) fn end_expired(&self)
    {
        loop
        {
            let now = now_ms(self.epoch);
            let expired = self.tables().retire_expired(now);
            let Some(slot) = expired
            else
            {
                return;
            };
            self.end_retired(slot, "its hangup's grace ran out");
        }
    }

    /// How long a service thread waits for its next wake: until the earliest
    /// armed deadline, at least 1 ms, or with no bound (0) when none is armed.
    pub(crate) fn wait_bound_ms(&self) -> u64
    {
        let deadline = self.tables().next_deadline();
        deadline.map_or(0, |deadline| {
            deadline.saturating_sub(now_ms(self.epoch)).max(1)
        })
    }
}
