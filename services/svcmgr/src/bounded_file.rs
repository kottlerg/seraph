// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/bounded_file.rs

//! svcmgr's file operations, bounded: each walks through vfsd to a filesystem
//! driver svcmgr does not trust, which must not hold its main loop
//! (`svcmgr_defs::file_ops`).

use std::io;
use std::time::{Duration, Instant};

use svcmgr_defs::file_ops::{FILE_OP_BOUND_MS, retried};

/// The outcome of `op`, one file operation, whose calls end within
/// `FILE_OP_BOUND_MS` in all.
///
/// # Errors
/// `TimedOut` once the bound has passed; otherwise `op`'s.
pub(crate) fn once<T>(op: impl FnOnce() -> io::Result<T>) -> io::Result<T>
{
    // The clock counts from boot, so the sum does not overflow; were it to,
    // the operation is not made rather than made with no bound.
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(FILE_OP_BOUND_MS))
        .ok_or(io::ErrorKind::TimedOut)?;
    std::os::seraph::with_call_deadline(deadline, op)
}

/// [`once`], made again while a file server is slow or fails it, a bounded
/// number of times (`svcmgr_defs::file_ops::retried`): for an operation whose
/// failure nothing later makes good.
///
/// # Errors
/// The last try's.
pub(crate) fn persisted<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T>
{
    retried(|| once(&mut op))
}
