// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/bounded_file.rs

//! svcmgr's file operations, bounded: each walks through vfsd to a filesystem
//! driver svcmgr does not trust, which must not hold its main loop
//! (`svcmgr_defs::file_ops`). What svcmgr knows of a sleep that holds the
//! disks comes from devmgr, which it asks once a bound has passed.

use std::io;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use held_disk::Sleeps;
use svcmgr_defs::file_ops::{FILE_OP_BOUND_MS, retried, through_phases};

static SLEEPS: OnceLock<Sleeps> = OnceLock::new();

/// Mint the SEND on which svcmgr asks devmgr whether a system sleep holds the
/// disks from `registry_source`, its badge-0 SEND on devmgr's registry, before
/// the first file operation. Without a source, or when the mint fails, a driver
/// is given up at its bound whatever holds its disk.
pub(crate) fn learn_phases(registry_source: u64)
{
    let minted = syscall::cap_derive_badge(
        registry_source,
        syscall::RIGHTS_EP_SEND,
        ipc::devmgr_labels::authority_badge(ipc::devmgr_labels::PHASE_QUERY),
    );
    if minted.is_err()
    {
        std::os::seraph::log!(warn: "no SEND to ask devmgr for device phases");
    }
    let _ = SLEEPS.set(Sleeps::new(minted.unwrap_or(0)));
}

/// The outcome of `op`, one file operation, whose calls end within
/// `FILE_OP_BOUND_MS` in all, a system sleep's device phase not counted: one
/// that a phase held is made again after it.
///
/// # Errors
/// `TimedOut` once the bound has passed; otherwise `op`'s.
pub(crate) fn once<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T>
{
    // Set at svcmgr's start; until then no phase is known of.
    let sleeps = SLEEPS.get_or_init(|| Sleeps::new(0));
    through_phases(sleeps, || bounded(&mut op))
}

/// The outcome of `op`, whose calls end within `FILE_OP_BOUND_MS` in all.
fn bounded<T>(op: impl FnOnce() -> io::Result<T>) -> io::Result<T>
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
