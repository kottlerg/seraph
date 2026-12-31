// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/thread_mutual_delete.rs

//! Stress: two threads on two CPUs each delete the last capability to the other
//! at once; both are torn down, and neither CPU is held
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § The caller is itself
//! stopped).
//!
//! ## The hazard
//!
//! The teardown of a `Thread` commits it `Exited` and then waits, with
//! preemption disabled, until it has left its CPU. Two threads that free each
//! other at once each wait for the other, which leaves its CPU only once its own
//! wait is over. The wait therefore ends when the waiting thread is itself found
//! stopped, and the reaper finishes the teardown.
//!
//! ## How this exercises it
//!
//! Each round makes two threads of ktest's own `CSpace`, pinned to CPUs 0 and 1.
//! Each waits until both have arrived at a gate, then deletes the capability to
//! the other. A thread whose delete returns to it reports so and exits, and the
//! controller deletes its capability; one stopped by the other's delete never
//! reports.
//!
//! ## Pass criterion
//!
//! After every round the memory of both threads is back within a bound of
//! polls: a kernel whose two waits are for each other keeps both CPUs, and the
//! round fails or the boot hangs. The measure is the memory before the first
//! round, so the cell before this one must leave no teardown to the reaper.
//! The log counts the rounds in which neither thread reported, so in which the
//! two deletes met.
//!
//! Needs 2 CPUs.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use syscall::{
    cap_create_thread, cap_delete, cap_info, system_info, thread_configure, thread_exit,
    thread_set_affinity, thread_sleep, thread_start,
};
use syscall_abi::{CAP_INFO_MEMORY_AVAILABLE, SystemInfoType};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The log name of this cell.
const CELL: &str = "stress::thread_mutual_delete";
/// Rounds of the cell.
const ROUNDS: u32 = 256;
/// The threads of a round, one a CPU.
const PAIR: usize = 2;
/// 1 ms polls of the memory in a round, in [`crate::scaled_polls`] units.
const RECLAIM_POLLS: u32 = 5000;

/// Threads of the round at its gate.
static ARRIVED: AtomicUsize = AtomicUsize::new(0);
/// Whether each thread's delete returned to it.
static RETURNED: [AtomicBool; PAIR] = [const { AtomicBool::new(false) }; PAIR];

/// A thread's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct Args
{
    /// The capability to the other thread, in ktest's `CSpace`.
    other: u64,
    /// Its own index.
    own: usize,
}

static ARGS: spawn::ArgBlock<Args, PAIR> = spawn::ArgBlock::new(Args { other: 0, own: 0 });

/// Meet the other thread at the gate, delete the last capability to it, and
/// report if that delete returns.
extern "C" fn entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_pair` published for this thread.
    let Args { other, own } = unsafe { spawn::child_args(arg) };
    ARRIVED.fetch_add(1, Ordering::AcqRel);
    while ARRIVED.load(Ordering::Acquire) != PAIR
    {
        core::hint::spin_loop();
    }
    // An error is the other's delete of this thread, ahead of this call's.
    let _ = cap_delete(other);
    if let Some(returned) = RETURNED.get(own)
    {
        returned.store(true, Ordering::Release);
    }
    thread_exit()
}

/// Available bytes of the Memory capability `memory`.
fn available(memory: u64) -> Result<u64, &'static str>
{
    cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stress::thread_mutual_delete: cap_info(MEMORY_AVAILABLE) failed")
}

/// Configure and start both threads, each to delete the other, thread `i`
/// pinned to CPU `i`.
fn start_pair(threads: [u64; PAIR]) -> TestResult
{
    let [first, second] = threads;
    for (own, (cpu, thread, other)) in [(0, first, second), (1, second, first)]
        .into_iter()
        .enumerate()
    {
        // SAFETY: `own` < PAIR; the last round's reader of the entry is gone.
        let arg = unsafe { ARGS.publish(own, Args { other, own }) };
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through
        // `addr_of!`.
        let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), own) }?;
        // SAFETY: the entry is of the entry ABI, and the stack is this thread's own:
        // the last round's thread on it is gone, and stress cells run one at a time.
        unsafe { thread_configure(thread, entry as *const () as u64, top, arg) }
            .map_err(|_| "stress::thread_mutual_delete: thread_configure failed")?;
        thread_set_affinity(thread, cpu)
            .map_err(|_| "stress::thread_mutual_delete: thread_set_affinity failed")?;
    }
    for thread in threads
    {
        thread_start(thread).map_err(|_| "stress::thread_mutual_delete: thread_start failed")?;
    }
    Ok(())
}

/// Delete the capability of each thread that reports, until the memory of both
/// is back; returns whether neither reported. A round that fails logs its number
/// and both values: fewer bytes than the baseline are a thread that was not freed,
/// more are a baseline taken too early.
fn reap(memory: u64, baseline: u64, round: u32, threads: [u64; PAIR])
-> Result<bool, &'static str>
{
    let mut met = true;
    for _ in 0..crate::scaled_polls(RECLAIM_POLLS)
    {
        for (returned, thread) in RETURNED.iter().zip(threads)
        {
            if returned.swap(false, Ordering::AcqRel)
            {
                met = false;
                // An error is the other's delete of it: nothing takes the slot
                // again before the next round.
                let _ = cap_delete(thread);
            }
        }
        if available(memory)? == baseline
        {
            return Ok(met);
        }
        let _ = thread_sleep(1);
    }
    crate::tally::log_cell_u64(CELL, " failed round=", u64::from(round));
    crate::tally::log_cell_u64(CELL, " baseline bytes=", baseline);
    crate::tally::log_cell_u64(CELL, " available bytes=", available(memory)?);
    Err("stress::thread_mutual_delete: two threads that delete each other were not both freed")
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::thread_mutual_delete: system_info(CpuCount) failed")?;
    if cpus < PAIR as u64
    {
        crate::log("stress::thread_mutual_delete SKIP (need 2+ CPUs)");
        return Ok(());
    }
    let baseline = available(ctx.memory_base)?;
    let mut met = 0u64;
    for round in 0..ROUNDS
    {
        ARRIVED.store(0, Ordering::Release);
        for returned in &RETURNED
        {
            returned.store(false, Ordering::Release);
        }
        let mut threads = [0u64; PAIR];
        for thread in &mut threads
        {
            *thread = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
                .map_err(|_| "stress::thread_mutual_delete: cap_create_thread failed")?;
        }
        start_pair(threads)?;
        met = met.saturating_add(u64::from(reap(ctx.memory_base, baseline, round, threads)?));
    }
    crate::tally::log_cell_u64(CELL, " rounds=", u64::from(ROUNDS));
    crate::tally::log_cell_u64(CELL, " met=", met);
    Ok(())
}
