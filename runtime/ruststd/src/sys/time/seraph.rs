// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/time/seraph.rs

//! `Instant` reads the kernel's microsecond-granularity elapsed counter via
//! `SYS_SYSTEM_INFO(SystemInfoType::ElapsedUs)` (see `abi/syscall/src/lib.rs`).
//! `SystemTime::now()` finds the `timed` service by name first, the
//! floor's `process_abi::TIMED_NAME` that a session's leader and every
//! process its view service installs are given
//! (`std::os::seraph::bootstrap_cap`: its named rounds or its granted table), and otherwise
//! through the per-process `service_registry_cap`, zero in a session's tree
//! (installed by `_start` from `ProcessInfo` into
//! `registry_client::REGISTRY_CAP`); it calls `timed_labels::GET_WALL_TIME`
//! and returns the reply as a Duration since the Unix epoch. The cap found is
//! cached for the rest of the process lifetime in a process-global atomic;
//! subsequent calls skip the lookup. When neither names `timed`, or on any
//! IPC failure, `now()` returns `UNIX_EPOCH` — the documented
//! degraded-mode behaviour matching `timed_errors::WALL_CLOCK_UNAVAILABLE`.

use crate::time::Duration;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ipc::{IpcMessage, timed_errors, timed_labels};
use syscall_abi::SystemInfoType;

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Instant(Duration);

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct SystemTime(Duration);

pub const UNIX_EPOCH: SystemTime = SystemTime(Duration::from_secs(0));

/// Cached SEND cap on `timed`'s service endpoint. Zero means "not yet
/// resolved or resolution failed"; any non-zero value is a valid slot in
/// this process's CSpace for the rest of its lifetime, or until a restore
/// ([`rebind_timed`]): the runtime's named entry, or the registry's answer.
// restore: rebound
static TIMED_CAP: AtomicU64 = AtomicU64::new(0);

/// Resolution state machine for `TIMED_CAP`:
/// `0` = untried, or given back by a lookup its thread's call deadline cut
/// short (`std::os::seraph::with_call_deadline`), `1` = resolving (some
/// thread is doing the registry lookup), `2` = resolved (success or
/// terminal failure; readers should load `TIMED_CAP` and accept it as
/// final).
// restore: rebound
static TIMED_RESOLVED: AtomicU32 = AtomicU32::new(0);

/// Forget `timed`'s cap in the process a restore created
/// (docs/checkpoint-restore.md § Restore entry and handle rebinding): it names
/// a slot of the captured process. The next `SystemTime::now` resolves it
/// again.
// restore: reset
pub(crate) fn rebind_timed()
{
    TIMED_CAP.store(0, Ordering::Release);
    TIMED_RESOLVED.store(0, Ordering::Release);
}

/// How long a thread waits on another thread's in-flight `timed` lookup
/// before doing its own, in microseconds: 100 ms, many registry round trips,
/// on the kernel's clock rather than a spin count, so the bound does not
/// scale with CPU speed.
const RESOLVE_WAIT_US: u64 = 100_000;

/// The kernel's elapsed-microsecond clock (`SystemInfoType::ElapsedUs`), or
/// `u64::MAX` when the query fails, which ends a [`RESOLVE_WAIT_US`] wait at
/// once instead of leaving it unbounded.
fn elapsed_us() -> u64
{
    syscall::system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(u64::MAX)
}

/// The floor's `timed` capability this process was given by name
/// (`std::os::seraph::bootstrap_cap`), which stays the runtime's entry and is
/// never deleted here; `None` when no round and no granted table named it.
fn named_timed() -> Option<u64>
{
    crate::os::seraph::bootstrap_cap(process_abi::TIMED_NAME).filter(|&cap| cap != 0)
}

/// Resolve `timed` exactly once per process, even under concurrent
/// `SystemTime::now()` calls: by name ([`named_timed`]), else through the
/// registry. Returns zero on failure.
///
/// Liveness: the gate is designed to survive a resolver that panics
/// or is killed mid-lookup — a single hung `SystemTime::now()` must
/// not propagate to the whole process. Waiting threads bound their
/// spin to [`RESOLVE_WAIT_US`] of the kernel's elapsed clock, then perform
/// the lookup themselves. The straggler tries to install its result via a second
/// compare-exchange; on collision (resolver finished first) it deletes
/// its now-redundant cap and returns the resolver's. This bounds
/// CSpace consumption to one slot per stuck-resolver event.
fn timed_cap_once(ipc_buf: *mut u64) -> u64
{
    let c = TIMED_CAP.load(Ordering::Acquire);
    if c != 0
    {
        return c;
    }
    let mut deadline: Option<u64> = None;
    loop
    {
        match TIMED_RESOLVED.compare_exchange(
            0,
            1,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        {
            Ok(_) =>
            {
                // We claimed the resolution duty.
                if let Some(cap) = named_timed()
                {
                    TIMED_CAP.store(cap, Ordering::Release);
                    TIMED_RESOLVED.store(2, Ordering::Release);
                    return cap;
                }
                let left = crate::os::seraph::call_time_left();
                // SAFETY: ipc_buf is the registered IPC buffer page.
                let resolved = match unsafe { registry_client::lookup_within(b"timed", ipc_buf, left) }
                {
                    Ok(cap) => cap.unwrap_or(0),
                    // The thread's call deadline passed: no answer says the
                    // name is absent, so the duty is given back for a later
                    // call to resolve.
                    Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 =>
                    {
                        TIMED_RESOLVED.store(0, Ordering::Release);
                        return 0;
                    }
                    Err(_) => 0,
                };
                if resolved != 0
                {
                    TIMED_CAP.store(resolved, Ordering::Release);
                }
                TIMED_RESOLVED.store(2, Ordering::Release);
                return resolved;
            }
            Err(2) => return TIMED_CAP.load(Ordering::Acquire),
            // 1 means another thread is resolving. Spin briefly, then
            // give up on the wait and do our own lookup so a panicked
            // or cancelled resolver cannot wedge us forever.
            Err(_) =>
            {
                let now = elapsed_us();
                if now >= *deadline.get_or_insert(now.saturating_add(RESOLVE_WAIT_US))
                {
                    // A named entry needs no lookup, and is the runtime's:
                    // it is never deleted as a straggler's lookup is.
                    if let Some(cap) = named_timed()
                    {
                        return match TIMED_CAP.compare_exchange(
                            0,
                            cap,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        {
                            Ok(_) => cap,
                            Err(installed) => installed,
                        };
                    }
                    let left = crate::os::seraph::call_time_left();
                    // SAFETY: ipc_buf is the registered IPC buffer page.
                    let fallback =
                        unsafe { registry_client::lookup_within(b"timed", ipc_buf, left) }
                            .ok()
                            .flatten()
                            .unwrap_or(0);
                    if fallback == 0
                    {
                        return 0;
                    }
                    // Try to install our result. If the resolver finished
                    // first and stored its own cap, delete ours and use
                    // theirs — keeps the per-process CSpace bounded.
                    match TIMED_CAP.compare_exchange(
                        0,
                        fallback,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    {
                        Ok(_) => return fallback,
                        Err(installed) =>
                        {
                            let _ = syscall::cap_delete(fallback);
                            return installed;
                        }
                    }
                }
                core::hint::spin_loop();
            }
        }
    }
}

impl Instant {
    pub fn now() -> Instant {
        // SystemInfoType::ElapsedUs returns microseconds since kernel timer
        // init, or 0 if the timer is not yet live. Treat the pre-timer
        // interval as a zero-point rather than panicking — any derived
        // Duration is still monotonic and consistent across calls.
        let us = syscall::system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0);
        Instant(Duration::from_micros(us))
    }

    pub fn checked_sub_instant(&self, other: &Instant) -> Option<Duration> {
        self.0.checked_sub(other.0)
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<Instant> {
        Some(Instant(self.0.checked_add(*other)?))
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<Instant> {
        Some(Instant(self.0.checked_sub(*other)?))
    }
}

impl SystemTime {
    pub const MAX: SystemTime = SystemTime(Duration::MAX);
    pub const MIN: SystemTime = SystemTime(Duration::ZERO);

    pub fn now() -> SystemTime {
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        if ipc_buf.is_null() {
            return UNIX_EPOCH;
        }

        let cap = timed_cap_once(ipc_buf);
        if cap == 0 {
            return UNIX_EPOCH;
        }

        let request = IpcMessage::new(timed_labels::GET_WALL_TIME);
        // SAFETY: ipc_buf is the registered IPC buffer page for this thread.
        let Ok(reply) = (unsafe { crate::os::seraph::deadline_call(cap, &request, ipc_buf) }) else {
            return UNIX_EPOCH;
        };
        if reply.label != timed_errors::SUCCESS {
            return UNIX_EPOCH;
        }
        SystemTime(Duration::from_micros(reply.word(0)))
    }

    pub fn sub_time(&self, other: &SystemTime) -> Result<Duration, Duration> {
        self.0.checked_sub(other.0).ok_or_else(|| other.0 - self.0)
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<SystemTime> {
        Some(SystemTime(self.0.checked_add(*other)?))
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<SystemTime> {
        Some(SystemTime(self.0.checked_sub(*other)?))
    }
}
