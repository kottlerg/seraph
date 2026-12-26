// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/devmgr_busy.rs

//! A registry request devmgr's bound on the requests that hold a worker while
//! they wait can refuse: every acpid request its control thread answers
//! (`devmgr_labels::ACPI_REGION_GRANT` and the others of
//! `devmgr_labels::ACPI_AUTHORITY`), `devmgr_labels::QUERY_HOST_BRIDGE`, and a
//! `devmgr_labels::QUERY_DEVICE` or `devmgr_labels::QUERY_DEVICE_LOCATION` whose
//! answer a job can still change (services/devmgr/docs/responsibilities.md §
//! Registry Workers).
//!
//! devmgr admits [`devmgr_labels::ACPI_CALLERS`](crate::devmgr_labels::ACPI_CALLERS)
//! such requests of one badge at a time and one fewer in all than it has
//! workers, and refuses the rest `devmgr_errors::BUSY` before it acts on them.
//! None of them carries a capability, so [`call`] sends the same message again
//! after a pause, until devmgr answers otherwise or the caller's deadline
//! passes.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::time::Duration;

use syscall_abi::{SyscallError, SystemInfoType};

use crate::procmgr_busy::next_pause;
use crate::{CallTimeout, IpcMessage, call_timeout, devmgr_errors, ipc_call_within};

/// Send `msg`, which carries no capability, to devmgr through `ep` until it is
/// answered otherwise than `devmgr_errors::BUSY`, and return that answer.
///
/// Each refusal is followed by a pause of [`next_pause`], 1 ms doubling to 16
/// (`syscall::thread_sleep`; a sleep cut short only asks again sooner).
/// `timeout_ms` bounds the whole, attempts and pauses, on the `ElapsedUs`
/// clock; `None` asks until devmgr admits the request. A clock that cannot be
/// read is a bound that has passed. Logs nothing.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's registered IPC buffer page.
///
/// # Errors
/// As [`ipc_call_within`]: a failed attempt's error, and `WouldBlock` once
/// the bound has passed.
pub unsafe fn call(
    ep: u64,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
    timeout_ms: Option<u32>,
) -> Result<IpcMessage, i64>
{
    let start = timeout_ms.and_then(|_| now_us());
    retry(
        // SAFETY: the caller guarantees `ipc_buf` is the registered IPC buffer.
        |left| unsafe { ipc_call_within(ep, msg, ipc_buf, left) },
        |ms| {
            let _ = syscall::thread_sleep(ms);
        },
        || timeout_ms.map(|ms| time_left(ms, start, now_us())),
    )
}

/// The `ElapsedUs` clock; `None` when it cannot be read.
fn now_us() -> Option<u64>
{
    syscall::system_info(SystemInfoType::ElapsedUs as u64).ok()
}

/// What is left at `now` of a bound of `timeout_ms` that began at `start`,
/// both `ElapsedUs` readings: nothing when either is missing.
fn time_left(timeout_ms: u32, start: Option<u64>, now: Option<u64>) -> Duration
{
    start.zip(now).map_or(Duration::ZERO, |(start, now)| {
        Duration::from_millis(u64::from(timeout_ms))
            .saturating_sub(Duration::from_micros(now.saturating_sub(start)))
    })
}

/// The loop of [`call`]: `attempt` sends the request once, bounded by the
/// time left it is given, and `pause` waits the milliseconds it is given.
///
/// # Errors
/// `attempt`'s error; `WouldBlock` once `time_left` reads zero after a
/// refusal.
pub fn retry(
    mut attempt: impl FnMut(Option<Duration>) -> Result<IpcMessage, i64>,
    mut pause: impl FnMut(u64),
    mut time_left: impl FnMut() -> Option<Duration>,
) -> Result<IpcMessage, i64>
{
    let mut pause_ms = 0;
    loop
    {
        let reply = attempt(time_left())?;
        if reply.label != devmgr_errors::BUSY
        {
            return Ok(reply);
        }
        pause_ms = next_pause(pause_ms);
        match call_timeout(time_left())
        {
            CallTimeout::Unbounded => pause(pause_ms),
            CallTimeout::Ms(left) => pause(pause_ms.min(u64::from(left))),
            CallTimeout::Expired => return Err(SyscallError::WouldBlock as i64),
        }
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// Drive [`retry`] over a devmgr that refuses `refusals` times and then
    /// answers `SUCCESS`, on a clock only the pauses move, with `bound_ms` to
    /// run; the result, the attempts and the pauses.
    fn drive(refusals: usize, bound_ms: Option<u64>) -> (Result<u64, i64>, usize, Vec<u64>)
    {
        let mut attempts = 0usize;
        let pauses = core::cell::RefCell::new(Vec::new());
        let result = retry(
            |_| {
                attempts += 1;
                Ok(IpcMessage::new(
                    if attempts > refusals
                    {
                        devmgr_errors::SUCCESS
                    }
                    else
                    {
                        devmgr_errors::BUSY
                    },
                ))
            },
            |ms| pauses.borrow_mut().push(ms),
            || {
                bound_ms.map(|ms| {
                    Duration::from_millis(ms.saturating_sub(pauses.borrow().iter().sum()))
                })
            },
        );
        (result.map(|r| r.label), attempts, pauses.into_inner())
    }

    // Defect caught: a refusal returned to the caller as devmgr's answer, or
    // a retry that asks again without a pause.
    #[test]
    fn a_busy_devmgr_is_asked_again_after_a_growing_pause()
    {
        let (result, attempts, pauses) = drive(6, None);
        assert_eq!(result, Ok(devmgr_errors::SUCCESS));
        assert_eq!(attempts, 7);
        assert_eq!(pauses, [1, 2, 4, 8, 16, 16]);
        assert_eq!(drive(0, None), (Ok(devmgr_errors::SUCCESS), 1, Vec::new()));
    }

    // Defect caught: a caller with a bound held past it by the pauses.
    #[test]
    fn the_callers_bound_ends_the_retry()
    {
        let (result, attempts, pauses) = drive(usize::MAX, Some(10));
        assert_eq!(result, Err(SyscallError::WouldBlock as i64));
        assert_eq!(pauses.iter().sum::<u64>(), 10);
        assert_eq!(attempts, pauses.len() + 1);
    }

    #[test]
    fn a_failed_attempt_ends_the_retry_with_its_error()
    {
        assert_eq!(
            retry(|_| Err(-5), |_| panic!("no pause"), || None).map(|r| r.label),
            Err(-5)
        );
    }

    #[test]
    fn a_bound_runs_on_the_clock_and_a_missing_reading_ends_it()
    {
        let ms = Duration::from_millis;
        assert_eq!(time_left(10, Some(5_000), Some(5_000)), ms(10));
        assert_eq!(time_left(10, Some(5_000), Some(9_000)), ms(6));
        assert_eq!(time_left(10, Some(5_000), Some(15_000)), Duration::ZERO);
        assert_eq!(time_left(10, Some(5_000), Some(u64::MAX)), Duration::ZERO);
        assert_eq!(time_left(10, None, Some(9_000)), Duration::ZERO);
        assert_eq!(time_left(10, Some(5_000), None), Duration::ZERO);
    }
}
