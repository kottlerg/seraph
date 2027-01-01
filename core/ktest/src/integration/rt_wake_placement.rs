// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/rt_wake_placement.rs

//! Integration: the wake of an RT thread whose preferred CPU runs a thread it
//! does not outrank goes to a CPU where it runs at once, one running a lower
//! level (core/kernel/docs/scheduler.md § Thread Assignment).
//!
//! ## The hazard
//!
//! A CPU's load counts the threads linked on it, not the level of the one it
//! runs, so a CPU running an RT thread reads as loaded as one running a fair
//! thread. A wake placed by load alone keeps an RT thread on its preferred
//! CPU while that CPU's load is within the imbalance threshold of the least,
//! behind a thread of its own level or above, while another CPU runs a fair
//! thread the woken one would preempt at once.
//!
//! ## How this exercises it
//!
//! Needs 4 CPUs and the `SchedControl` cap (skips otherwise). The harness, at
//! the harness's `INIT_PRIORITY` (30), pins itself to CPU 0. Spinners that
//! yield in a loop are pinned to CPU 1 and CPU 3 at [`WORKER_PRIORITY`], and
//! to CPU 2 at the floor (fair) level. A worker at [`WORKER_PRIORITY`], pinned
//! to CPU 1 beside its spinner, parks there; the harness, on CPU 0, clears the
//! parked worker's affinity and wakes it. Every CPU runs a thread, so every load
//! reads alike, and only CPU 2 runs a level the worker outranks. The harness
//! then pins the worker back to CPU 1, where it reports and parks again, for
//! [`ROUNDS`] rounds.
//!
//! The harness judges the CPU the wake linked the worker on, not one the
//! worker reads once it runs, which a later move can change. It reads the
//! worker's CPU and pull count (`CAP_INFO_THREAD_PLACEMENT`) around the send,
//! before it pins the worker back: with no pull between the reads, the CPU is
//! the wake's. Two moves are kept out of the round:
//!
//! - The worker stays pinned until it is parked, and the harness pins it back
//!   once it has read where the wake linked it. Unpinned before its park, it
//!   stands beside a spinner of its own level, from where CPU 1's RT push can
//!   take it to CPU 0 while the harness blocks.
//! - The harness waits until the worker reads as blocked in its wait
//!   ([`spawn::wait_until_in_syscall`]), its switch off CPU 1 done. The send
//!   then always finds it parked, and the save-window pin never keeps it on
//!   CPU 1.
//!
//! ## Pass criterion
//!
//! No judged wake lands on CPU 0, CPU 1 or CPU 3, which run a level at or above
//! the worker's: at 4 CPUs each lands on CPU 2, and above 4 on CPU 2 or an idle
//! CPU. A round whose worker was pulled between the reads is not judged; at
//! least half the rounds are.

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_info_thread_placement, notification_send,
    notification_wait, notification_wait_timeout, system_info, thread_exit, thread_set_affinity,
    thread_yield,
};
use syscall_abi::{
    SYS_NOTIFICATION_WAIT, SystemInfoType, THREAD_PLACEMENT_CPU, THREAD_PLACEMENT_PULLS,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Wakes placed, one per round.
const ROUNDS: u32 = 16;

/// The level of the worker and of the spinners on CPU 1 and CPU 3: an RT
/// level below the harness's `INIT_PRIORITY` (30), so neither CPU is one
/// where the worker runs at once.
const WORKER_PRIORITY: u8 = 24;

/// The harness's CPU.
const HARNESS_CPU: u32 = 0;

/// The worker's preferred CPU, beside a spinner at its own level.
const HOME_CPU: u32 = 1;

/// The CPU whose spinner runs at the floor (fair) level.
const FAIR_CPU: u32 = 2;

/// The other CPU whose spinner runs at the worker's level.
const PEER_CPU: u32 = 3;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the harness takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms polls the harness gives the worker to park, and then waits for its
/// report of a round; applied through [`crate::scaled_polls`].
const PARK_POLLS: u32 = 2_000;
const REPORT_POLLS: u32 = 2_000;

#[derive(Clone, Copy)]
struct WorkerArgs
{
    /// The worker's copy of `go` (wait).
    go: u64,
    /// Its copy of `done` (notify).
    done: u64,
}

static WORKER_ARGS: spawn::ArgBlock<WorkerArgs, 1> =
    spawn::ArgBlock::new(WorkerArgs { go: 0, done: 0 });

/// Stacks: the worker on 0, the spinners of CPU 1, 2 and 3 after it.
static mut STACKS: [ChildStack; 4] = [const { ChildStack::ZERO }; 4];

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "rt_wake_placement: system_info(CpuCount) failed")?;
    if cpus < 4
    {
        crate::log("rt_wake_placement SKIP (needs 4 CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("rt_wake_placement SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }

    let go = cap_create_notification(ctx.memory_base)
        .map_err(|_| "rt_wake_placement: cap_create_notification go failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(go);
        return Err("rt_wake_placement: cap_create_notification done failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 4];
    let result = pin_self(ctx).and_then(|()| rounds(ctx, go, done, &mut children));
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    let deleted_go = cap_delete(go);
    let deleted_done = cap_delete(done);
    result?;
    restored.map_err(|_| "rt_wake_placement: restore affinity failed")?;
    deleted_go.map_err(|_| "rt_wake_placement: cap_delete go failed")?;
    deleted_done.map_err(|_| "rt_wake_placement: cap_delete done failed")?;
    Ok(())
}

/// The CPU this thread runs on.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32)
}

/// Yield until this thread, just pinned to `cpu`, runs there.
fn reach(cpu: u32) -> bool
{
    for _ in 0..MAX_YIELDS
    {
        if current_cpu() == cpu
        {
            return true;
        }
        let _ = thread_yield();
    }
    current_cpu() == cpu
}

/// Pin the harness to [`HARNESS_CPU`] and run there.
fn pin_self(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, HARNESS_CPU)
        .map_err(|_| "rt_wake_placement: pin failed")?;
    if !reach(HARNESS_CPU)
    {
        return Err("rt_wake_placement: the harness never ran on its CPU");
    }
    Ok(())
}

/// Start one child pinned to `cpu` on stack `slot`.
fn start(
    child: &mut spawn::SpawnedChild,
    entry: extern "C" fn(u64) -> !,
    slot: usize,
    arg: u64,
    cpu: u32,
) -> TestResult
{
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "rt_wake_placement: start child failed")
}

/// Start the spinners and the worker, run the rounds, and check where the
/// wakes went.
fn rounds(
    ctx: &TestContext,
    go: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild; 4],
) -> TestResult
{
    let (worker, spinners) = children.split_at_mut(1);
    for (slot, (spinner, cpu)) in spinners
        .iter_mut()
        .zip([HOME_CPU, FAIR_CPU, PEER_CPU])
        .enumerate()
    {
        *spinner = if cpu == FAIR_CPU
        {
            spawn::new_child(ctx)
        }
        else
        {
            spawn::new_child_at(ctx, ctx.sched_control_cap, WORKER_PRIORITY, 0)
        }
        .map_err(|_| "rt_wake_placement: spawn spinner failed")?;
        start(spinner, spinner_entry, slot.saturating_add(1), 0, cpu)?;
    }

    let _ = notification_wait_timeout(go, 1);
    let _ = notification_wait_timeout(done, 1);
    let worker = worker
        .first_mut()
        .ok_or("rt_wake_placement: no worker slot")?;
    *worker = spawn::new_child_at(ctx, ctx.sched_control_cap, WORKER_PRIORITY, 0)
        .map_err(|_| "rt_wake_placement: spawn worker failed")?;
    let worker_go = cap_copy(go, worker.cs, syscall_abi::RIGHTS_NTF_WAIT)
        .map_err(|_| "rt_wake_placement: cap_copy go failed")?;
    let worker_done = cap_copy(done, worker.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "rt_wake_placement: cap_copy done failed")?;
    // SAFETY: slot 0 < 1; the worker has not started, and the entry's previous
    // worker, from an earlier run, has been deleted.
    let arg = unsafe {
        WORKER_ARGS.publish(
            0,
            WorkerArgs {
                go: worker_go,
                done: worker_done,
            },
        )
    };
    start(worker, worker_entry, 0, arg, HOME_CPU)?;

    let mut placed = 0u32;
    for _ in 0..ROUNDS
    {
        spawn::wait_until_in_syscall(
            worker.th,
            SYS_NOTIFICATION_WAIT,
            crate::scaled_polls(PARK_POLLS),
        )?;
        let woke_on = place_wake(worker.th, go)?;
        thread_set_affinity(worker.th, HOME_CPU)
            .map_err(|_| "rt_wake_placement: pin of the worker failed")?;
        await_report(done)?;
        let Some(cpu) = woke_on
        else
        {
            continue;
        };
        if [HARNESS_CPU, HOME_CPU, PEER_CPU]
            .map(u64::from)
            .contains(&cpu)
        {
            crate::log_u64(
                "rt_wake_placement placed behind a thread it does not outrank on ",
                cpu,
            );
            return Err("rt_wake_placement: an RT wake went to a CPU running its level or above");
        }
        placed = placed.saturating_add(1);
    }
    crate::log_u64("rt_wake_placement placed=", u64::from(placed));
    if placed < ROUNDS / 2
    {
        return Err("rt_wake_placement: fewer than half the wakes were judged");
    }
    Ok(())
}

/// Clear the parked worker's affinity and wake it through `go`: the CPU the
/// wake linked it on, or `None` when a pull moved it before that CPU was read.
///
/// The worker stays unpinned, so nothing but a pull moves it before the caller
/// pins it again.
fn place_wake(worker: u64, go: u64) -> Result<Option<u64>, &'static str>
{
    let pulls = || {
        cap_info_thread_placement(worker, THREAD_PLACEMENT_PULLS)
            .map_err(|_| "rt_wake_placement: read of the worker's pulls failed")
    };
    thread_set_affinity(worker, AFFINITY_ANY)
        .map_err(|_| "rt_wake_placement: unpin of the worker failed")?;
    let before = pulls()?;
    notification_send(go, 1).map_err(|_| "rt_wake_placement: send go failed")?;
    let cpu = cap_info_thread_placement(worker, THREAD_PLACEMENT_CPU)
        .map_err(|_| "rt_wake_placement: read of the worker's CPU failed")?;
    Ok((pulls()? == before).then_some(cpu))
}

/// Block until the worker reports that it is back on [`HOME_CPU`].
fn await_report(done: u64) -> TestResult
{
    for _ in 0..crate::scaled_polls(REPORT_POLLS)
    {
        if notification_wait_timeout(done, 1).is_ok_and(|bits| bits != 0)
        {
            return Ok(());
        }
    }
    Err("rt_wake_placement: the worker never reported its wake")
}

/// Each round: park on `go`, yield until the harness has pinned this thread
/// back to [`HOME_CPU`] and it runs there, and report on `done`. A failed call
/// ends the thread, which the harness's next wait for it finds.
extern "C" fn worker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for this worker.
    let WorkerArgs { go, done } = unsafe { spawn::child_args(arg) };
    for _ in 0..ROUNDS
    {
        if notification_wait(go).is_err()
        {
            break;
        }
        while current_cpu() != HOME_CPU
        {
            let _ = thread_yield();
        }
        if notification_send(done, 1).is_err()
        {
            break;
        }
    }
    thread_exit()
}

/// Yield in a loop on the pinned CPU: the CPU keeps running the spinner's
/// level, and a worker of the same level pinned there shares it.
extern "C" fn spinner_entry(_arg: u64) -> !
{
    loop
    {
        let _ = thread_yield();
    }
}
