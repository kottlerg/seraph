// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/wait.rs

//! A thread's wait that a debugger's stop does not end.

use syscall_abi::SyscallError;

/// `wait`'s result, waiting again each time it ends with `Interrupted`, which
/// a stop of the waiting thread gives it (docs/fault-handling.md § Asynchronous
/// Upcalls).
///
/// # Errors
/// Any other error of `wait`'s, which waiting again would not get past.
pub fn uninterrupted(mut wait: impl FnMut() -> Result<u64, i64>) -> Result<u64, i64>
{
    loop
    {
        match wait()
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            ended => return ended,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a thread of logd's that ends for good at one stop of a
    // debugger, or one that spins on a wait that can only fail.
    #[test]
    fn only_an_interrupted_wait_is_waited_again()
    {
        let interrupted = Err(SyscallError::Interrupted as i64);
        let gone = Err(SyscallError::InvalidCapability as i64);
        for (ends, taken) in [
            (vec![interrupted, interrupted, Ok(3), gone], (Ok(3), 3)),
            (vec![interrupted, gone, Ok(3)], (gone, 2)),
            (vec![Ok(1), gone], (Ok(1), 1)),
        ]
        {
            let mut waits = 0;
            let ended = uninterrupted(|| {
                waits += 1;
                ends[waits - 1]
            });
            assert_eq!((ended, waits), taken);
        }
    }
}
