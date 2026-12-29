// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/idle_wake_race.rs

//! Stress test: cross-CPU idle → wake race.
//!
//! Pins a worker to CPU 1 and the driver, the harness's own thread, to CPU 0,
//! and drives `ITERATIONS` notification-send → notification-wait round trips
//! between them, so every trip crosses CPUs both ways. The worker parks in
//! `notification_wait` between two trips and nothing else runs on CPU 1, so a
//! send that finds it parked triggers `enqueue_and_wake(worker, cpu=1)` on a
//! CPU in the idle path: the cross-CPU idle-wake / wake-IPI primitive.
//!
//! The trips alternate between two kinds. Before an even one the driver waits
//! until the worker reads parked and off its CPU, so its send always wakes an
//! idle CPU 1, whatever the CPUs' relative speed. In an odd one it sends at
//! once, so the send can also land while the worker is still on its way into
//! the park.
//!
//! Pass criterion is structural: every round trip must complete with the
//! exact ack bits, with the driver read on CPU 0 and the worker on CPU 1 in
//! each one, so a pin that did not hold fails the cell. The sends of the even
//! trips that found CPU 1 running its idle thread are counted from the
//! worker's placement counters and logged (`idle_wakes`); a run without one
//! fails, so the odd trips cannot hide an even half that no longer wakes an
//! idle CPU. A genuinely lost wake (dropped IPI, `wfi` slept past the
//! wake) parks the worker permanently, so `notification_wait` never returns and
//! the run trips the harness's global timeout — an unambiguous failure that
//! does not depend on host timing.
//!
//! Per-iteration round-trip latency (`worst_us`, and `outliers` over the
//! [`OUTLIER_US`] threshold) is recorded and logged for regression
//! tracking, but does NOT gate the result. `ElapsedUs` is guest-virtual
//! time that folds in host preemption of the (TCG/KVM) vCPU thread, so an
//! absolute latency budget would track host load rather than kernel
//! behaviour; a real wake-path regression shows up structurally (lost wake
//! → timeout), not as a marginal outlier count.
//!
//! Requires ≥ 2 CPUs. On UP configs, logs "SKIP" and passes trivially.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_info_thread_placement, notification_send,
    notification_wait, system_info, thread_exit, thread_read_regs, thread_set_affinity,
};
use syscall_abi::{SystemInfoType, THREAD_PLACEMENT_IDLE_WAKES, THREAD_REGS_SYSCALL};

use crate::{ChildStack, TestContext, TestResult};

/// Number of wake round trips per test run.
///
/// High enough to reliably catch a race that only manifests under a small
/// timing window; each iteration is one sub-millisecond round trip, and the
/// run's measured total is logged as `total_us`.
const ITERATIONS: u32 = 50_000;

/// Per-iteration latency threshold for the reported `outliers` metric, in
/// microseconds.
///
/// A healthy idle-wake round trip completes in tens to low hundreds of
/// microseconds; iterations exceeding this threshold are counted and logged
/// as outliers for regression tracking. Reporting only — it does not gate
/// the test (see the module doc: the guest-virtual clock folds in host
/// preemption, so an absolute latency budget tracks host load, not the
/// kernel).
const OUTLIER_US: u64 = 5_000;

/// The CPU of the driver, and the worker's.
const DRIVER_CPU: u32 = 0;
const WORKER_CPU: u32 = 1;

/// Bound on the driver's waits for its own move to [`DRIVER_CPU`] and for the
/// worker to park, in microseconds, applied through [`crate::scaled_bound`].
/// Each ends as soon as its state is seen; one that runs out fails the cell.
const STATE_WAIT_US: u64 = 5_000_000;

/// Bits exchanged on each notification.
const BIT_GO: u64 = 0x1;
const BIT_ACK: u64 = 0x1;

const RIGHTS_NOTIFY_WAIT: u64 = syscall_abi::RIGHTS_NTF_NOTIFY | syscall_abi::RIGHTS_NTF_WAIT;

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;

/// Slot of the child's c2p notification in the child's cspace, written by the
/// parent before `thread_start`.
static mut CHILD_C2P_SLOT: u64 = 0;

/// Wakes the worker took on another CPU than [`WORKER_CPU`].
static WORKER_ELSEWHERE: AtomicU32 = AtomicU32::new(0);

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::idle_wake_race: system_info(CpuCount) failed")?;

    if cpus < 2
    {
        crate::log("stress::idle_wake_race SKIP (need 2+ CPUs)");
        return Ok(());
    }

    thread_set_affinity(ctx.thread_cap, DRIVER_CPU)
        .map_err(|_| "stress::idle_wake_race: pin driver failed")?;
    let result = round_trips(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::idle_wake_race: restore driver affinity failed");
    result?;
    restore
}

/// Start the worker, make the round trips from this thread, pinned to
/// [`DRIVER_CPU`], check and log them, and reap the worker.
fn round_trips(ctx: &TestContext) -> TestResult
{
    super::require_within(
        crate::scaled_bound(STATE_WAIT_US),
        "stress::idle_wake_race: the driver did not reach its CPU",
        || current_cpu() == DRIVER_CPU,
    )?;
    WORKER_ELSEWHERE.store(0, Ordering::Release);

    let p2c = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::idle_wake_race: cap_create_notification (p2c) failed")?;
    let c2p = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::idle_wake_race: cap_create_notification (c2p) failed")?;

    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "stress::idle_wake_race: spawn::new_child failed")?;

    let child_p2c = cap_copy(p2c, child.cs, RIGHTS_NOTIFY_WAIT)
        .map_err(|_| "stress::idle_wake_race: cap_copy (p2c) failed")?;
    let child_c2p = cap_copy(c2p, child.cs, RIGHTS_NOTIFY_WAIT)
        .map_err(|_| "stress::idle_wake_race: cap_copy (c2p) failed")?;

    // SAFETY: single-threaded at this point; child not yet started.
    unsafe { CHILD_C2P_SLOT = child_c2p };

    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(
            &child,
            worker_entry,
            stack_top,
            child_p2c,
            WORKER_CPU,
        )
    }
    .map_err(|_| "stress::idle_wake_race: configure_and_start_pinned failed")?;

    // Wait, bounded, for the worker to reach its notification_wait loop.
    let mut ready = 0u64;
    crate::tally::await_report(
        c2p,
        &mut ready,
        BIT_ACK,
        "stress::idle_wake_race: worker never reported ready",
    )?;
    if ready != BIT_ACK
    {
        return Err("stress::idle_wake_race: child sent wrong readiness bits");
    }

    let idle_wakes = trips(child.th, p2c, c2p)?;

    // Tell the worker to exit and wait for its final ack before tearing
    // down, so the worker's `thread_exit` happens before we drop the
    // thread cap.
    notification_send(p2c, BIT_GO | 0x2)
        .map_err(|_| "stress::idle_wake_race: notification_send (quit) failed")?;
    let mut final_ack = 0u64;
    crate::tally::await_report(
        c2p,
        &mut final_ack,
        BIT_ACK,
        "stress::idle_wake_race: worker never acknowledged the quit",
    )?;

    let elsewhere = WORKER_ELSEWHERE.load(Ordering::Acquire);
    if elsewhere != 0
    {
        crate::log_u64(
            "stress::idle_wake_race wakes off the worker's CPU=",
            u64::from(elsewhere),
        );
        return Err("stress::idle_wake_race: the worker left its CPU");
    }

    if idle_wakes == 0
    {
        return Err("stress::idle_wake_race: no send woke an idle CPU");
    }

    // Cleanup.
    child
        .delete_thread()
        .map_err(|_| "stress::idle_wake_race: cap_delete (thread) failed")?;
    child
        .delete_cspace()
        .map_err(|_| "stress::idle_wake_race: cap_delete (cspace) failed")?;
    cap_delete(p2c).map_err(|_| "stress::idle_wake_race: cap_delete (p2c) failed")?;
    cap_delete(c2p).map_err(|_| "stress::idle_wake_race: cap_delete (c2p) failed")?;

    Ok(())
}

/// Make and check the `ITERATIONS` round trips, log their times, and return
/// how many of the even trips' sends the kernel counted as idle wakes.
fn trips(worker: u64, p2c: u64, c2p: u64) -> Result<u32, &'static str>
{
    let overall_start = elapsed_us();
    let mut worst_us: u64 = 0;
    let mut outlier_count: u32 = 0;
    let mut idle_wakes: u32 = 0;

    for trip in 0..ITERATIONS
    {
        let waited = trip & 1 == 0;
        let mut idle_before = 0;
        if waited
        {
            await_parked(worker)?;
            idle_before = idle_wake_count(worker)?;
        }
        let t0 = elapsed_us();

        notification_send(p2c, BIT_GO)
            .map_err(|_| "stress::idle_wake_race: notification_send (go) failed")?;

        let bits = notification_wait(c2p)
            .map_err(|_| "stress::idle_wake_race: notification_wait (ack) failed")?;
        if bits != BIT_ACK
        {
            return Err("stress::idle_wake_race: worker sent wrong ack bits");
        }

        let t1 = elapsed_us();
        if current_cpu() != DRIVER_CPU
        {
            return Err("stress::idle_wake_race: the driver left its CPU");
        }
        if waited && idle_wake_count(worker)? != idle_before
        {
            idle_wakes = idle_wakes.saturating_add(1);
        }
        let dt = t1.saturating_sub(t0);
        if dt > worst_us
        {
            worst_us = dt;
        }
        if dt > OUTLIER_US
        {
            outlier_count = outlier_count.saturating_add(1);
        }
    }

    let overall = elapsed_us().saturating_sub(overall_start);
    crate::log_u64("stress::idle_wake_race iters=", u64::from(ITERATIONS));
    crate::log_u64("stress::idle_wake_race worst_us=", worst_us);
    crate::log_u64("stress::idle_wake_race total_us=", overall);
    crate::log_u64("stress::idle_wake_race outliers=", u64::from(outlier_count));
    crate::log_u64("stress::idle_wake_race idle_wakes=", u64::from(idle_wakes));
    Ok(idle_wakes)
}

fn elapsed_us() -> u64
{
    system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// The CPU this thread runs on; `u32::MAX`, no CPU, when the read fails.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32)
}

/// The worker's wakes that found their CPU running its idle thread, a
/// free-running count.
fn idle_wake_count(worker: u64) -> Result<u64, &'static str>
{
    cap_info_thread_placement(worker, THREAD_PLACEMENT_IDLE_WAKES)
        .map_err(|_| "stress::idle_wake_race: read of the worker's idle wakes failed")
}

/// Wait until the worker reads parked in its wait, its switch off its CPU
/// done.
fn await_parked(worker: u64) -> TestResult
{
    let mut regs = [0u8; 8];
    super::require_within(
        crate::scaled_bound(STATE_WAIT_US),
        "stress::idle_wake_race: the worker did not park",
        // A running worker is refused, which is not yet the state awaited.
        || {
            thread_read_regs(worker, 0, &mut regs)
                .is_ok_and(|read| read.held == THREAD_REGS_SYSCALL)
        },
    )
}

/// Worker entry point. Signals readiness on `c2p`, then loops acking each GO
/// until bit 0x2 (quit) is seen.
///
/// The `notification_wait` on `p2c` is the per-iteration park: the kernel records
/// this TCB as the notification's waiter, commits it `Blocked`, and calls
/// `schedule()`, so the hosting CPU switches to its idle thread immediately.
extern "C" fn worker_entry(p2c: u64) -> !
{
    // SAFETY: CHILD_C2P_SLOT written by parent before thread_start.
    let c2p = unsafe { CHILD_C2P_SLOT };

    // Signal readiness.
    notification_send(c2p, BIT_ACK).ok();

    while let Ok(bits) = notification_wait(p2c)
    {
        if current_cpu() != WORKER_CPU
        {
            WORKER_ELSEWHERE.fetch_add(1, Ordering::AcqRel);
        }
        notification_send(c2p, BIT_ACK).ok();

        if bits & 0x2 != 0
        {
            break;
        }
    }

    thread_exit()
}
