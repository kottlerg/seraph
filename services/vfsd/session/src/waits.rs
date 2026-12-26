// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/waits.rs

//! What one operation waits for each filesystem driver it calls ([`Waits`]),
//! apart from the calls (`services/vfsd/docs/vfs-ipc-interface.md` § Bounds).
//!
//! The end of a minter's sessions calls a driver once for each session that
//! reached it. A bound on each call alone would let a driver that answers every
//! one just in time hold the operation for as many bounds as there are sessions,
//! so the bound is the driver's, for all its calls of the operation together.

use alloc::vec::Vec;
use core::time::Duration;

/// The time an operation has left for each driver instance it called.
#[derive(Debug)]
pub struct Waits
{
    /// What the calls to one instance may take together.
    bound: Duration,
    /// Each instance called, with the time it has left.
    left: Vec<(u64, Duration)>,
}

impl Waits
{
    /// An operation that waits for each driver instance for `bound` in all.
    #[must_use]
    pub const fn new(bound: Duration) -> Self
    {
        Self {
            bound,
            left: Vec::new(),
        }
    }

    /// Call driver `instance` through `call`, given the time the call may take,
    /// which returns the time it left, or `None` when the driver did not answer
    /// as it must. An instance a call failed to, or with no time left, is called
    /// no more, and neither is one there is no memory to count the time of.
    pub fn call(&mut self, instance: u64, call: impl FnOnce(Duration) -> Option<Duration>)
    {
        let known = self.left.iter().position(|&(of, _)| of == instance);
        let at = match known
        {
            Some(at) => at,
            None if self.left.try_reserve(1).is_ok() =>
            {
                let at = self.left.len();
                self.left.push((instance, self.bound));
                at
            }
            None => return,
        };
        let Some((_, left)) = self.left.get_mut(at)
        else
        {
            return;
        };
        if !left.is_zero()
        {
            *left = call(*left).map_or(Duration::ZERO, |after| after.min(*left));
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const BOUND: Duration = Duration::from_secs(10);

    // Defect caught: each call given the whole bound, so a driver that answers
    // each one just in time holds a reset for a bound per session.
    #[test]
    fn the_calls_to_one_driver_share_one_bound()
    {
        let mut waits = Waits::new(BOUND);
        let mut waited = Duration::ZERO;
        let mut calls = 0;
        for _ in 0..1024
        {
            waits.call(7, |left| {
                let took = left.min(Duration::from_secs(4));
                waited += took;
                calls += 1;
                left.checked_sub(took)
            });
        }
        assert_eq!(waited, BOUND);
        assert_eq!(calls, 3);
    }

    // Defect caught: a driver that uses its time up leaves a healthy one untold.
    #[test]
    fn a_driver_s_time_is_its_own()
    {
        let mut waits = Waits::new(BOUND);
        waits.call(7, |_| Some(Duration::ZERO));
        let mut given = None;
        waits.call(8, |left| {
            given = Some(left);
            Some(left)
        });
        assert_eq!(given, Some(BOUND));
    }

    // Defect caught: a driver that failed a call waited for again at the next
    // session.
    #[test]
    fn a_driver_that_failed_a_call_is_called_no_more()
    {
        let mut waits = Waits::new(BOUND);
        waits.call(7, |_| None);
        waits.call(7, |_| panic!("the driver failed a call"));
    }
}
