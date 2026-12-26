// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/file_ops.rs

//! The bounds on svcmgr's own file operations: a walk, a directory's listing,
//! a state directory's look-up and creation.
//!
//! vfsd, which svcmgr trusts, serves the first component of a path, and the
//! filesystem driver of the partition the rest of it lies on serves the
//! others, which svcmgr does not trust (docs/supervision.md § Fatal Services).
//! Each operation's calls are given [`FILE_OP_BOUND_MS`] in all
//! (`std::os::seraph::with_call_deadline`), so a driver that never answers
//! holds svcmgr's main loop for a bounded time. One the bound ends fails with
//! `TimedOut`, which says the driver was slow and not that the file is
//! absent, so svcmgr makes it again ([`retried`]); a create's walk is made
//! once, since the launch retry makes the whole create again
//! ([`crate::launch_retry`]).

use std::io;

/// The most the calls of one file operation take in all: 20 s, twice the bound
/// on one answer of a filesystem driver (`ipc::fs_labels::FS_ANSWER_TIMEOUT_MS`).
/// vfsd passes a name its own tree does not hold on to the root filesystem's
/// driver within that bound, so a stall there reaches svcmgr as vfsd's own
/// error, and as much is left for the driver svcmgr then calls itself.
pub const FILE_OP_BOUND_MS: u64 = 2 * ipc::fs_labels::FS_ANSWER_TIMEOUT_MS as u64;

/// How often svcmgr makes an operation whose failure nothing later makes
/// good: 3 times, so an operation holds the main loop for 60 s at most.
pub const FILE_OP_TRIES: u32 = 3;

/// The outcome of `op`, made again while it fails `TimedOut`, at most
/// [`FILE_OP_TRIES`] times in all.
///
/// # Errors
/// The last try's.
pub fn retried<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T>
{
    for _ in 1..FILE_OP_TRIES
    {
        match op()
        {
            Err(e) if e.kind() == io::ErrorKind::TimedOut =>
            {}
            outcome => return outcome,
        }
    }
    op()
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// How often [`retried`] makes an operation whose tries give `outcomes` in
    /// turn, and what it returns.
    fn made(outcomes: &[Result<u8, io::ErrorKind>]) -> (usize, Result<u8, io::ErrorKind>)
    {
        let mut tries = 0;
        let outcome = retried(|| {
            let outcome = outcomes[tries];
            tries += 1;
            outcome.map_err(io::Error::from)
        });
        (tries, outcome.map_err(|e| e.kind()))
    }

    // Defect caught: a directory or a configuration file given up at the first
    // slow answer, which nothing reads again for the life of the boot; an
    // answer retried; or a driver that never answers asked without end.
    #[test]
    fn only_an_unanswered_operation_is_made_again_and_only_so_often()
    {
        const SLOW: Result<u8, io::ErrorKind> = Err(io::ErrorKind::TimedOut);
        let absent = Err(io::ErrorKind::NotFound);
        assert_eq!(made(&[Ok(1)]), (1, Ok(1)));
        assert_eq!(made(&[absent, Ok(1)]), (1, absent));
        assert_eq!(made(&[SLOW, SLOW, Ok(1)]), (3, Ok(1)));
        assert_eq!(made(&[SLOW, SLOW, absent]), (3, absent));
        assert_eq!(made(&[SLOW, SLOW, SLOW, Ok(1)]), (3, SLOW));
    }
}
