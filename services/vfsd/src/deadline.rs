// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/deadline.rs

//! The bound on what one request waits for filesystem drivers.
//!
//! A driver is less trusted than vfsd, so every wait on one is bounded, and
//! the bound is the request's, not the call's: a request that makes several
//! calls (an endpoint's hand-over, a walk, the relay itself) gives each only
//! the time the ones before it left, so it holds the thread that serves it
//! for [`FALLTHROUGH_TIMEOUT_MS`] at most, however many calls it makes.

use std::time::{Duration, Instant};

use ipc::IpcMessage;

/// Bound on what one request waits for filesystem drivers. The namespace
/// thread serves every walk of the system's tree, and a session wait set's
/// thread every session of the set, so a driver that stops answering would
/// otherwise hold up every request behind the one waiting on it, those into
/// healthy mounts included.
pub const FALLTHROUGH_TIMEOUT_MS: u32 = ipc::fs_labels::FS_ANSWER_TIMEOUT_MS;

/// [`FALLTHROUGH_TIMEOUT_MS`] as a duration.
const FALLTHROUGH_TIMEOUT: Duration = Duration::from_millis(FALLTHROUGH_TIMEOUT_MS as u64);

/// When one request's waits on filesystem drivers end:
/// [`FALLTHROUGH_TIMEOUT_MS`] after [`Deadline::start`].
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Instant);

impl Deadline
{
    /// The deadline of a request received now.
    pub fn start() -> Self
    {
        Self(Instant::now())
    }

    /// The time left; zero once the deadline has passed.
    pub fn left(self) -> Duration
    {
        FALLTHROUGH_TIMEOUT.saturating_sub(self.0.elapsed())
    }

    /// Call `cap` with `msg`, within the time left. `ipc_buf` is the calling
    /// thread's registered IPC buffer.
    ///
    /// # Errors
    ///
    /// As `ipc::ipc_call_within`: `WouldBlock` when the deadline ended the
    /// call, or had passed before it, nothing then sent.
    pub fn call(self, cap: u64, msg: &IpcMessage, ipc_buf: *mut u64) -> Result<IpcMessage, i64>
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        unsafe { ipc::ipc_call_within(cap, msg, ipc_buf, Some(self.left())) }
    }
}
