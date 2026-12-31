// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/timed_sleep_each_cpu.rs

//! Integration: a timed sleep on each CPU, the boot CPU included, ends at its
//! deadline while every other CPU idles.
//!
//! Each CPU times out the sleepers of its own list
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants), so
//! the CPU the sleeper left idle must take a timer interrupt for the deadline
//! itself: no other CPU's timer does it. ktest's main thread is the only thread
//! when this cell runs. It pins itself to each CPU in turn and sleeps there,
//! which leaves every CPU idle until the deadline.
//!
//! Defect caught: a CPU whose timer is not set for its own list's earliest
//! deadline, so its sleeper wakes at whatever interrupt the CPU takes next, or a
//! list that only some CPUs expire.

use syscall::{system_info, thread_set_affinity, thread_sleep, thread_yield};
use syscall_abi::SystemInfoType;

use crate::{TestContext, TestResult};

/// The sleep on each CPU: many ticks, so the CPU idles through several of them.
const SLEEP_MS: u64 = 20;

/// The most a sleep may overrun: half the 500 ms that is the longest interval
/// between two timer interrupts of an idle CPU
/// (core/kernel/docs/scheduling-internals.md § Softlockup Watchdog), so a sleeper
/// woken only by that interrupt overruns by more, and a busy host's delay by less.
const LATE_MS: u64 = 250;

/// Sleeps on one CPU before it fails: a host that holds the CPU off, or a wake
/// left pending from an earlier cell, spoils one sleep. Taken through
/// [`crate::scaled_polls`], which stretches it past [`crate::UNSCALED_CPUS`] CPUs,
/// where a CPU waits for a host core.
const TRIES: u32 = 5;

/// Yields that let the scheduler move the pinned thread to its CPU.
const MAX_YIELDS: u32 = 1000;

/// The affinity argument that clears a thread's hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "timed_sleep_each_cpu: system_info(ElapsedUs) failed")
}

/// Pin the calling thread to `cpu` and yield until it runs there.
fn run_on(thread: u64, cpu: u32) -> TestResult
{
    thread_set_affinity(thread, cpu).map_err(|_| "timed_sleep_each_cpu: pin failed")?;
    for _ in 0..MAX_YIELDS
    {
        if system_info(SystemInfoType::CurrentCpu as u64) == Ok(u64::from(cpu))
        {
            return Ok(());
        }
        let _ = thread_yield();
    }
    Err("timed_sleep_each_cpu: the thread never ran on its CPU")
}

/// Whether one sleep of [`SLEEP_MS`] ended at its deadline: no sooner, and at
/// most [`LATE_MS`] later.
fn sleeps_to_its_deadline() -> Result<bool, &'static str>
{
    let start = elapsed_us()?;
    thread_sleep(SLEEP_MS).map_err(|_| "timed_sleep_each_cpu: thread_sleep failed")?;
    let slept = elapsed_us()?.saturating_sub(start);
    // The deadline is a whole tick, so the sleep can be up to one tick short.
    let least = (SLEEP_MS - 1) * 1000;
    Ok((least..=(SLEEP_MS + LATE_MS) * 1000).contains(&slept))
}

fn sleep_on(thread: u64, cpu: u32) -> TestResult
{
    run_on(thread, cpu)?;
    for _ in 0..crate::scaled_polls(TRIES)
    {
        if sleeps_to_its_deadline()?
        {
            return Ok(());
        }
    }
    crate::log_u64(
        "timed_sleep_each_cpu: no sleep ended at its deadline on cpu=",
        u64::from(cpu),
    );
    Err("a timed sleep on an otherwise idle machine did not end at its deadline")
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "timed_sleep_each_cpu: system_info(CpuCount) failed")?;
    let cpus = u32::try_from(cpus).map_err(|_| "timed_sleep_each_cpu: CPU count out of range")?;
    let outcome = (0..cpus).try_for_each(|cpu| sleep_on(ctx.thread_cap, cpu));
    let _ = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    outcome
}
