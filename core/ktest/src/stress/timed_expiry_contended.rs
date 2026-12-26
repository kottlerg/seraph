// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/timed_expiry_contended.rs

//! Stress: a timed notification wait whose notification every other CPU
//! takes in a tight loop returns within a bound of its timeout.
//!
//! ## The hazard
//!
//! The sleep-list timer expires a timed park through
//! `syscall::thread::cancel_for_timeout`, which reaches the park's source
//! lock from the thread's `sched_lock` in interrupt context. With only
//! try-locks, a lock on which other CPUs keep a ticket outstanding at every
//! try holds the timeout off for as long as they do. Each tick therefore
//! resolves the expiry its CPU has carried longest through the lock's ticket
//! queue, which bounds a carried expiry's delay by the expiries carried ahead
//! of it (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List
//! Invariants, invariant 6, and § Timed-Wake Delay).
//!
//! ## How this exercises it
//!
//! One notification, to which nothing is sent. The controller, pinned to
//! CPU 0, makes [`ROUNDS`] timed waits of [`WAIT_MS`] on it, timing each on
//! the `ElapsedUs` clock, while hammers pinned to every other CPU, up to
//! [`HAMMERS`], loop on `notification_try_wait` of the same notification,
//! which takes its lock on every call. Each wait must return its timeout
//! within [`BOUND_US`] (scaled) of `WAIT_MS`: the carried expiry's tick and
//! one wait in the lock's ticket queue, with room for the host. Without the
//! ticket wait, 15 hammers held a timeout off for seconds on a 16-vCPU
//! x86_64 KVM guest. A hammer stops after [`CAP_BOUNDS`] bounds whatever
//! happens, so a timeout held off for good ends and fails the bound.
//!
//! Needs **≥ 3 CPUs** (two hammers).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_notification, cap_create_thread, cap_delete, notification_try_wait,
    notification_wait_timeout, system_info, thread_configure, thread_exit, thread_set_affinity,
    thread_start,
};
use syscall_abi::{SyscallError, SystemInfoType};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::timed_expiry_contended";

/// CPUs needed: the controller and two hammers.
const MIN_CPUS: u64 = 3;

/// Hammer threads at most.
const HAMMERS: usize = 15;

/// Timed waits.
const ROUNDS: u32 = 500;

/// Each wait's timeout, in milliseconds.
const WAIT_MS: u64 = 2;

/// Lateness past `WAIT_MS` counted as late in the log, in microseconds: past
/// the deadline's rounding to the next tick and one more tick.
const LATE_US: u64 = 3_000;

/// Most a wait may return past `WAIT_MS`, in microseconds, before
/// `crate::scaled_bound`: far above the bounded delay (a few ticks and one
/// ticket wait), far below a timeout held off for the hammers' run.
const BOUND_US: u64 = 1_000_000;

/// Longest the hammers run, as a multiple of the scaled bound: a timeout held
/// off for the whole run is past the bound.
const CAP_BOUNDS: u64 = 4;

/// Set by the controller to start the phase's hammers.
static GO: AtomicU32 = AtomicU32::new(0);
/// Set by the controller to end the phase's hammers.
static STOP: AtomicU32 = AtomicU32::new(0);
/// The phase's hammer count; hammer `i` runs while `i < ACTIVE`.
static ACTIVE: AtomicU32 = AtomicU32::new(0);
/// Set by the controller to end the hammers' threads.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Hammers that have exited.
static EXITED: AtomicU32 = AtomicU32::new(0);
/// Hammers that reached the phase cap.
static CAPPED: AtomicU32 = AtomicU32::new(0);
/// Longest the hammers run, in microseconds: [`CAP_BOUNDS`] scaled bounds.
static CAP_US: AtomicU64 = AtomicU64::new(0);
/// Calls each hammer made in the phase.
static CALLS: [AtomicU64; HAMMERS] = [const { AtomicU64::new(0) }; HAMMERS];
/// Hammers parked between phases.
static IDLE: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct ChildArgs
{
    sig: u64,
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, HAMMERS> =
    spawn::ArgBlock::new(ChildArgs { sig: 0, slot: 0 });

#[derive(Default)]
struct Parts
{
    sig: Option<u64>,
    hammers: [Option<u64>; HAMMERS],
    count: usize,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::timed_expiry_contended: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::timed_expiry_contended SKIP (need 3+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "stress::timed_expiry_contended: pin controller failed")?;
    let result = cell(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::timed_expiry_contended: restore controller affinity failed");
    result?;
    restore
}

fn cell(ctx: &TestContext) -> TestResult
{
    for c in [&GO, &STOP, &ACTIVE, &QUIT, &EXITED, &CAPPED, &IDLE]
    {
        c.store(0, Ordering::Release);
    }
    CAP_US.store(
        crate::scaled_bound(BOUND_US).saturating_mul(CAP_BOUNDS),
        Ordering::Release,
    );
    let mut parts = Parts::default();
    let result = setup(ctx, &mut parts).and_then(|()| {
        let sig = parts
            .sig
            .ok_or("stress::timed_expiry_contended: no notification")?;
        phase(sig, parts.count)
    });
    STOP.store(1, Ordering::Release);
    QUIT.store(1, Ordering::Release);
    let _ = super::await_within(crate::scaled_bound(2_000_000), || {
        EXITED.load(Ordering::Acquire) == u32::try_from(parts.count).unwrap_or(u32::MAX)
    });
    let mut ok = true;
    for th in parts.hammers.iter().flatten()
    {
        ok &= cap_delete(*th).is_ok();
    }
    if let Some(sig) = parts.sig
    {
        ok &= cap_delete(sig).is_ok();
    }
    result?;
    if ok
    {
        Ok(())
    }
    else
    {
        Err("stress::timed_expiry_contended: teardown failed")
    }
}

fn setup(ctx: &TestContext, parts: &mut Parts) -> TestResult
{
    let sig = *parts.sig.insert(
        cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::timed_expiry_contended: create notification failed")?,
    );
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::timed_expiry_contended: system_info(CpuCount) failed")?;
    parts.count = usize::try_from(cpus.saturating_sub(1))
        .unwrap_or(HAMMERS)
        .min(HAMMERS);
    let count = parts.count;
    for (i, slot) in parts.hammers.iter_mut().enumerate().take(count)
    {
        let stack = i;
        let cpu = u32::try_from(i.saturating_add(1)).unwrap_or(u32::MAX);
        // SAFETY: each entry is published once, before its child starts.
        let arg = unsafe { CHILD_ARGS.publish(i, ChildArgs { sig, slot: i }) };
        let th = *slot.insert(
            cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
                .map_err(|_| "stress::timed_expiry_contended: create thread failed")?,
        );
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
        // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the stack
        // is this child's own.
        unsafe { thread_configure(th, hammer_entry as *const () as u64, top, arg) }
            .map_err(|_| "stress::timed_expiry_contended: thread_configure failed")?;
        thread_set_affinity(th, cpu)
            .map_err(|_| "stress::timed_expiry_contended: pin hammer failed")?;
        thread_start(th).map_err(|_| "stress::timed_expiry_contended: start hammer failed")?;
    }
    Ok(())
}

fn phase(sig: u64, threads: usize) -> TestResult
{
    let hammers = threads;
    super::require_within(
        crate::scaled_bound(2_000_000),
        "stress::timed_expiry_contended: hammers did not settle",
        || IDLE.load(Ordering::Acquire) == u32::try_from(threads).unwrap_or(u32::MAX),
    )?;
    for c in &CALLS
    {
        c.store(0, Ordering::Release);
    }
    CAPPED.store(0, Ordering::Release);
    STOP.store(0, Ordering::Release);
    ACTIVE.store(u32::try_from(hammers).unwrap_or(0), Ordering::Release);
    GO.fetch_add(1, Ordering::AcqRel);
    let mut max_us = 0u64;
    let mut sum_us = 0u64;
    let mut late = 0u64;
    let mut very_late = 0u64;
    let mut bad = 0u64;
    for _ in 0..ROUNDS
    {
        let start = super::elapsed_us()?;
        let r = notification_wait_timeout(sig, WAIT_MS);
        let end = super::elapsed_us()?;
        let ok = matches!(r, Ok(0)) || matches!(r, Err(e) if e == SyscallError::WouldBlock as i64);
        if !ok
        {
            bad = bad.saturating_add(1);
        }
        let over = end
            .saturating_sub(start)
            .saturating_sub(WAIT_MS.saturating_mul(1000));
        max_us = max_us.max(over);
        sum_us = sum_us.saturating_add(over);
        if over > LATE_US
        {
            late = late.saturating_add(1);
        }
        if over > 10_000
        {
            very_late = very_late.saturating_add(1);
        }
    }
    STOP.store(1, Ordering::Release);
    super::require_within(
        crate::scaled_bound(2_000_000),
        "stress::timed_expiry_contended: hammers did not stop",
        || IDLE.load(Ordering::Acquire) == u32::try_from(threads).unwrap_or(u32::MAX),
    )?;
    let mut calls = 0u64;
    for c in CALLS.iter().take(hammers)
    {
        calls = calls.saturating_add(c.load(Ordering::Acquire));
    }
    crate::log_args(format_args!(
        "{CELL} hammers={hammers} max_late_us={max_us} mean_late_us={} late_waits={late} \
         over_10ms={very_late} bad_results={bad} capped={} calls={calls}",
        sum_us.checked_div(u64::from(ROUNDS)).unwrap_or(0),
        CAPPED.load(Ordering::Acquire)
    ));
    if bad != 0
    {
        return Err("stress::timed_expiry_contended: a timed wait returned other than its timeout");
    }
    if max_us > crate::scaled_bound(BOUND_US)
    {
        return Err("stress::timed_expiry_contended: a timed wait returned past the bound");
    }
    Ok(())
}

extern "C" fn hammer_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `setup` published for this child.
    let ChildArgs { sig, slot } = unsafe { spawn::child_args(arg) };
    let mut seen = 0u32;
    while QUIT.load(Ordering::Acquire) == 0
    {
        IDLE.fetch_add(1, Ordering::AcqRel);
        while GO.load(Ordering::Acquire) == seen && QUIT.load(Ordering::Acquire) == 0
        {
            core::hint::spin_loop();
        }
        seen = GO.load(Ordering::Acquire);
        IDLE.fetch_sub(1, Ordering::AcqRel);
        if u32::try_from(slot).unwrap_or(u32::MAX) >= ACTIVE.load(Ordering::Acquire)
        {
            while STOP.load(Ordering::Acquire) == 0 && QUIT.load(Ordering::Acquire) == 0
            {
                core::hint::spin_loop();
            }
            continue;
        }
        let start = super::elapsed_us().unwrap_or(0);
        let cap = CAP_US.load(Ordering::Acquire);
        let mut n = 0u64;
        while STOP.load(Ordering::Acquire) == 0
        {
            let _ = notification_try_wait(sig);
            n = n.wrapping_add(1);
            if n % 4096 == 0
                && super::elapsed_us()
                    .unwrap_or(u64::MAX)
                    .saturating_sub(start)
                    > cap
            {
                CAPPED.fetch_add(1, Ordering::AcqRel);
                break;
            }
        }
        if let Some(c) = CALLS.get(slot)
        {
            c.store(n, Ordering::Release);
        }
        while STOP.load(Ordering::Acquire) == 0
        {
            core::hint::spin_loop();
        }
    }
    EXITED.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}
