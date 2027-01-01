// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/idle_tick_stops.rs

//! Integration: an idle CPU's tick stops, and starts again for the thread a wake
//! brings the CPU (core/kernel/docs/scheduler.md § The Stopped Tick).
//!
//! 1. ktest's main thread, the only thread when this cell runs, pins itself to each
//!    of the first [`COUNTED_CPUS`] CPUs in turn, the boot CPU included, and sleeps
//!    for [`WINDOW_MS`]. The halts of that CPU's idle thread over the sleep
//!    (`SYS_SYSTEM_INFO(IdleHalts)`) count the interrupts it took and are at most one
//!    per longest idle interval and [`OTHER_HALTS`]. With a tick of 1 ms they are
//!    about [`WINDOW_MS`].
//! 2. A fair child pinned to one CPU waits on a notification for [`STOPPED_MS`], long
//!    enough for that CPU to stop its tick. The main thread, on another CPU, then
//!    sends it. The child spins and counts the ticks that found it running
//!    (`SYS_SYSTEM_INFO(FairTicks)`): the tick runs again although no timer interrupt
//!    ended the idle. The boot CPU and CPU 1 each take the child once. The step needs
//!    two CPUs.
//!
//! Defects caught: an idle CPU that keeps its tick, or stops it only where one of the
//! timer's modes allows it; a CPU that dispatches a thread and leaves its tick
//! stopped, so that the thread runs with no slice, no run limit and no late-tick
//! record until the due time the idle CPU chose.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, fair_ticks, idle_halts, notification_send,
    notification_wait, system_info, thread_exit, thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{RIGHTS_ALL, SystemInfoType};

use crate::{ChildStack, TestContext, TestResult};

/// The CPUs whose halts are counted. The tick of every CPU runs the same code, apart
/// from the boot CPU's, so a few stand for the rest and a wide boot stays short.
const COUNTED_CPUS: u32 = 4;

/// The sleep over which a CPU's halts are counted, in ms: two longest idle intervals.
const WINDOW_MS: u64 = 1000;

/// The longest interval between two timer interrupts of an idle CPU
/// (core/kernel/docs/scheduling-internals.md § Softlockup Watchdog), in ms.
const LONGEST_IDLE_MS: u64 = 500;

/// The halts allowed beside one per [`LONGEST_IDLE_MS`]: the one the sleep begins with,
/// the tick that stops the tick, the ticks in which the boot CPU ends a watchdog scan,
/// and the few interrupts of other CPUs a quiet machine still sends.
const OTHER_HALTS: u64 = 10;

/// Windows on one CPU before it fails: a CPU that ends an earlier cell's work (its
/// deallocations, their shootdowns) in one window takes more interrupts there.
const WINDOWS: u32 = 3;

/// How long the child's CPU idles before the wake, in ms: many ticks, and far less than
/// [`LONGEST_IDLE_MS`], so most of a stopped tick's interval is left at the wake.
const STOPPED_MS: u64 = 50;

/// The child's spin, in µs: twenty ticks.
const SPIN_US: u64 = 20_000;

/// The child's spins before it reports no tick: a host that holds the CPU for a whole
/// spin leaves its ticks untaken. Together they end before the interval left does.
const SPINS: u32 = 5;

/// Yields that let the scheduler move the pinned thread to its CPU.
const MAX_YIELDS: u32 = 1000;

/// The affinity argument that clears a thread's hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// The child's outcome: no outcome yet, a tick counted, none in any spin, or a failed
/// syscall.
const NONE: u64 = 0;
const TICKED: u64 = 1;
const NO_TICK: u64 = 2;
const FAILED: u64 = 3;

static OUTCOME: AtomicU64 = AtomicU64::new(NONE);

/// The notification the child waits on, in its `CSpace`.
static WAKE: AtomicU64 = AtomicU64::new(0);

/// The child's stack; one child runs on it at a time.
static mut STACK: ChildStack = ChildStack::ZERO;

fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "idle_tick_stops: system_info(ElapsedUs) failed")
}

/// Pin the calling thread to `cpu` and yield until it runs there.
fn run_on(thread: u64, cpu: u32) -> TestResult
{
    thread_set_affinity(thread, cpu).map_err(|_| "idle_tick_stops: pin failed")?;
    for _ in 0..MAX_YIELDS
    {
        if system_info(SystemInfoType::CurrentCpu as u64) == Ok(u64::from(cpu))
        {
            return Ok(());
        }
        let _ = thread_yield();
    }
    Err("idle_tick_stops: the thread never ran on its CPU")
}

/// Pin the calling thread, `thread`, to `cpu`, sleep there for `window_ms`, and return
/// the halts of the CPU's idle thread over the sleep and the sleep's length in ms. The
/// thread stays pinned.
pub fn halts_over_a_sleep(thread: u64, cpu: u32, window_ms: u64)
-> Result<(u64, u64), &'static str>
{
    run_on(thread, cpu)?;
    // The call marks the CPU; its value answers for the time before.
    let _ = idle_halts();
    let start = elapsed_us()?;
    thread_sleep(window_ms).map_err(|_| "idle_tick_stops: thread_sleep failed")?;
    let halts = idle_halts().map_err(|_| "idle_tick_stops: the halts were not counted")?;
    Ok((halts, elapsed_us()?.saturating_sub(start) / 1000))
}

/// Step 1 on `cpu`.
fn halts_stay_at_the_bound(thread: u64, cpu: u32) -> TestResult
{
    for _ in 0..WINDOWS
    {
        let (halts, slept_ms) = halts_over_a_sleep(thread, cpu, WINDOW_MS)?;
        let most = slept_ms
            .div_ceil(LONGEST_IDLE_MS)
            .saturating_add(OTHER_HALTS);
        crate::log_args(format_args!(
            "idle_tick_stops: cpu={cpu} slept_ms={slept_ms} halts={halts} most={most}"
        ));
        // A sleep measured more than a millisecond short of its window counts nothing.
        if slept_ms.saturating_add(1) >= WINDOW_MS && halts <= most
        {
            return Ok(());
        }
    }
    Err("an idle CPU took more timer interrupts than its stopped tick allows")
}

/// Step 2's child: waits, then counts the ticks that find it running.
extern "C" fn child(done: u64) -> !
{
    let outcome = notification_wait(WAKE.load(Ordering::Acquire))
        .ok()
        .and_then(|_| ticks_while_running())
        .unwrap_or(FAILED);
    OUTCOME.store(outcome, Ordering::Release);
    notification_send(done, 1).ok();
    thread_exit()
}

/// The child's spins: [`TICKED`] at the first that counts a tick, [`NO_TICK`] when none
/// does, or `None` when a syscall failed.
fn ticks_while_running() -> Option<u64>
{
    for _ in 0..SPINS
    {
        let start = elapsed_us().ok()?;
        let _ = fair_ticks();
        while elapsed_us().ok()?.saturating_sub(start) < SPIN_US
        {
            core::hint::spin_loop();
        }
        if fair_ticks().ok()? != 0
        {
            return Some(TICKED);
        }
    }
    Some(NO_TICK)
}

/// Step 2 with the child on `cpu` and the main thread on `waker`.
fn tick_restarts_for_a_woken_thread(ctx: &TestContext, cpu: u32, waker: u32) -> TestResult
{
    run_on(ctx.thread_cap, waker)?;
    OUTCOME.store(NONE, Ordering::Release);
    let wake = cap_create_notification(ctx.memory_base)
        .map_err(|_| "idle_tick_stops: cap_create_notification failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "idle_tick_stops: cap_create_notification failed")?;
    let mut thread =
        crate::spawn::new_child(ctx).map_err(|_| "idle_tick_stops: spawn::new_child failed")?;
    let child_wake = cap_copy(wake, thread.cs, RIGHTS_ALL)
        .map_err(|_| "idle_tick_stops: cap_copy of the wake failed")?;
    let child_done = cap_copy(done, thread.cs, RIGHTS_ALL)
        .map_err(|_| "idle_tick_stops: cap_copy of the completion failed")?;
    WAKE.store(child_wake, Ordering::Release);
    // SAFETY: `STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK)) };
    // SAFETY: the stack is `STACK`, this cell's own `ChildStack`, on which no other live
    // thread runs: each child is deleted below before the next starts.
    unsafe { crate::spawn::configure_and_start_pinned(&thread, child, stack_top, child_done, cpu) }
        .map_err(|_| "idle_tick_stops: configure_and_start_pinned failed")?;
    let ran = thread_sleep(STOPPED_MS)
        .and_then(|()| notification_send(wake, 1))
        .and_then(|()| notification_wait(done));
    thread
        .delete_thread()
        .map_err(|_| "idle_tick_stops: cap_delete of the child failed")?;
    for cap in [wake, done]
    {
        cap_delete(cap).map_err(|_| "idle_tick_stops: cap_delete of a notification failed")?;
    }
    thread
        .delete_cspace()
        .map_err(|_| "idle_tick_stops: cap_delete of the child's CSpace failed")?;
    ran.map_err(|_| "idle_tick_stops: the wake or the wait for the child failed")?;
    match OUTCOME.load(Ordering::Acquire)
    {
        TICKED => Ok(()),
        NO_TICK =>
        {
            crate::log_u64("idle_tick_stops: no tick on cpu=", u64::from(cpu));
            Err("a thread woken on an idle CPU ran without a tick")
        }
        _ => Err("idle_tick_stops: a syscall of the child failed"),
    }
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "idle_tick_stops: system_info(CpuCount) failed")?;
    let cpus = u32::try_from(cpus).map_err(|_| "idle_tick_stops: CPU count out of range")?;
    let outcome = (0..cpus.min(COUNTED_CPUS))
        .try_for_each(|cpu| halts_stay_at_the_bound(ctx.thread_cap, cpu))
        .and_then(|()| {
            if cpus < 2
            {
                crate::log("idle_tick_stops: restart step SKIP (need 2+ CPUs)");
                return Ok(());
            }
            tick_restarts_for_a_woken_thread(ctx, 0, 1)?;
            tick_restarts_for_a_woken_thread(ctx, 1, 0)
        });
    let _ = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    outcome
}
