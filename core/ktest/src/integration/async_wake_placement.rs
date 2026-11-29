// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/async_wake_placement.rs

//! Integration: a fair thread woken with no pass, whose preferred CPU runs
//! another thread while a CPU of its wake window idles, is placed on an idle
//! CPU by the wake itself (core/kernel/docs/scheduler.md § Thread
//! Assignment).
//!
//! ## The hazard
//!
//! A wake that keeps a fair thread on a busy preferred CPU whose load is within
//! the imbalance threshold of the least load leaves it queued behind the
//! thread the CPU runs, a load of 2 against an idle CPU's 0, while another CPU
//! idles. A producer that wakes its consumer through a notification and runs
//! on then shares one CPU with it, the consumer waiting
//! until the producer blocks or an idle CPU's pull takes it a tick or two
//! later; a pipeline whose handoffs drain within a tick never runs its two
//! sides in parallel.
//!
//! ## How this exercises it
//!
//! Needs 2 CPUs (skips otherwise). The harness pins itself to the last CPU, P.
//! A worker at the default fair level runs on P, clears its affinity, so that
//! P is its preferred CPU, reads its own placement counts
//! (`CAP_INFO_THREAD_PLACEMENT`) and parks on a notification. The harness,
//! blocked meanwhile, waits a further millisecond for the worker's switch-out,
//! sends the notification from P, where it runs on, and only then blocks for
//! the worker's report. The worker records the CPU it woke on and the growth
//! of its wake-move and pull counts across the park, pins itself back to P,
//! and parks again, for [`ROUNDS`] rounds.
//!
//! ## Pass criterion
//!
//! A round that woke off P was moved off it by its wake: its wake-move count
//! grew by 1. Its pull count does not judge it: an idle CPU's pull takes a
//! thread queued on another CPU that has not run it within a tick, the idle CPU
//! the wake linked it on included (core/kernel/docs/scheduler.md § Load
//! Balancing), so a pull can follow the wake's move before the worker runs. At
//! least half the rounds wake off P (a round whose send beat the park takes the
//! bits without a wake, and stays on P). Without the rule every wake links the
//! worker on P behind the harness, with no wake move, and it runs there when the
//! harness blocks or off P only when a pull takes it.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, notification_send, notification_wait,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity, thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Wakes placed, one per round.
const ROUNDS: u32 = 16;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the harness or the worker takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms waits the harness gives the worker to park, and then to report a
/// round; applied through [`crate::scaled_polls`].
const PARK_POLLS: u32 = 2_000;
const REPORT_POLLS: u32 = 2_000;

/// The round the worker is about to park for (1-based; 0 before the first).
static PARKING: AtomicU32 = AtomicU32::new(0);

/// The CPU the worker woke on in each round, and the growth of its wake-move
/// and pull counts across that round's park.
static WOKE_ON: [AtomicU32; ROUNDS as usize] =
    [const { AtomicU32::new(u32::MAX) }; ROUNDS as usize];
static MOVES: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static PULLS: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];

/// Syscall failures in the worker.
static WORKER_ERRORS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct WorkerArgs
{
    /// The worker's copy of its own Thread cap.
    me: u64,
    /// Its copy of `go` (wait).
    go: u64,
    /// Its copy of `done` (notify).
    done: u64,
    /// P.
    home: u32,
}

static WORKER_ARGS: spawn::ArgBlock<WorkerArgs, 1> = spawn::ArgBlock::new(WorkerArgs {
    me: 0,
    go: 0,
    done: 0,
    home: 0,
});

/// The worker's stack.
static mut STACKS: [ChildStack; 1] = [const { ChildStack::ZERO }; 1];

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "async_wake_placement: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("ktest: async_wake_placement SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let home = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "async_wake_placement: CPU count past u32")?;

    let go = cap_create_notification(ctx.memory_base)
        .map_err(|_| "async_wake_placement: cap_create_notification go failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(go);
        return Err("async_wake_placement: cap_create_notification done failed");
    };
    let mut worker = spawn::SpawnedChild::EMPTY;
    let result = pin_self(ctx, home).and_then(|()| rounds(ctx, home, go, done, &mut worker));
    let _ = worker.delete_thread();
    let _ = worker.delete_cspace();
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    let deleted_go = cap_delete(go);
    let deleted_done = cap_delete(done);
    result?;
    restored.map_err(|_| "async_wake_placement: restore affinity failed")?;
    deleted_go.map_err(|_| "async_wake_placement: cap_delete go failed")?;
    deleted_done.map_err(|_| "async_wake_placement: cap_delete done failed")?;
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

/// Pin the harness to `cpu` and run there.
fn pin_self(ctx: &TestContext, cpu: u32) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, cpu).map_err(|_| "async_wake_placement: pin failed")?;
    if !reach(cpu)
    {
        return Err("async_wake_placement: the harness never ran on its CPU");
    }
    Ok(())
}

/// Start the worker on `home`, run the rounds, and check where the wakes
/// placed it.
fn rounds(
    ctx: &TestContext,
    home: u32,
    go: u64,
    done: u64,
    worker: &mut spawn::SpawnedChild,
) -> TestResult
{
    PARKING.store(0, Ordering::Release);
    WORKER_ERRORS.store(0, Ordering::Release);
    for woke_on in &WOKE_ON
    {
        woke_on.store(u32::MAX, Ordering::Release);
    }
    for count in MOVES.iter().chain(&PULLS)
    {
        count.store(0, Ordering::Release);
    }
    let _ = notification_wait_timeout(go, 1);
    let _ = notification_wait_timeout(done, 1);
    *worker = spawn::new_child(ctx).map_err(|_| "async_wake_placement: spawn worker failed")?;
    let me = cap_copy(worker.th, worker.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
        .map_err(|_| "async_wake_placement: cap_copy thread failed")?;
    let worker_go = cap_copy(go, worker.cs, syscall_abi::RIGHTS_NTF_WAIT)
        .map_err(|_| "async_wake_placement: cap_copy go failed")?;
    let worker_done = cap_copy(done, worker.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "async_wake_placement: cap_copy done failed")?;
    // SAFETY: slot 0 < 1; the worker has not started, and the entry's previous
    // worker, from an earlier run, has been deleted.
    let arg = unsafe {
        WORKER_ARGS.publish(
            0,
            WorkerArgs {
                me,
                go: worker_go,
                done: worker_done,
                home,
            },
        )
    };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), 0) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(worker, worker_entry, stack, arg, home) }
        .map_err(|_| "async_wake_placement: start worker failed")?;

    for round in 1..=ROUNDS
    {
        wake_round(round, go, done)?;
    }
    if WORKER_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("async_wake_placement: a worker syscall failed");
    }
    check(home)
}

/// One round: block while the worker, on this CPU, reaches its park and
/// switches out, wake it from this CPU, and block for its report.
fn wake_round(round: u32, go: u64, done: u64) -> TestResult
{
    let mut parking = false;
    for _ in 0..crate::scaled_polls(PARK_POLLS)
    {
        let _ = notification_wait_timeout(done, 1);
        if PARKING.load(Ordering::Acquire) == round
        {
            parking = true;
            break;
        }
    }
    if !parking
    {
        return Err("async_wake_placement: the worker never reached its park");
    }
    let _ = notification_wait_timeout(done, 1);
    notification_send(go, 1).map_err(|_| "async_wake_placement: send go failed")?;
    for _ in 0..crate::scaled_polls(REPORT_POLLS)
    {
        if notification_wait_timeout(done, 1).is_ok_and(|bits| bits != 0)
        {
            return Ok(());
        }
    }
    Err("async_wake_placement: the worker never reported its wake")
}

/// Fail a round that woke off `home` with no wake move, or a run of rounds of
/// which fewer than half woke off `home`.
fn check(home: u32) -> TestResult
{
    let mut placed = 0u32;
    for ((woke_on, moves), pulls) in WOKE_ON.iter().zip(&MOVES).zip(&PULLS)
    {
        let cpu = woke_on.load(Ordering::Acquire);
        if cpu == home
        {
            continue;
        }
        let moves = moves.load(Ordering::Acquire);
        let pulls = pulls.load(Ordering::Acquire);
        if moves != 1
        {
            crate::log_args(format_args!(
                "ktest: async_wake_placement woke on CPU {cpu} with wake_moves={moves} pulls={pulls}"
            ));
            return Err(
                "async_wake_placement: a round left the worker's CPU by other than its wake",
            );
        }
        placed = placed.saturating_add(1);
    }
    crate::log_u64("ktest: async_wake_placement placed=", u64::from(placed));
    if placed < ROUNDS / 2
    {
        return Err(
            "async_wake_placement: fewer than half the wakes left a busy preferred CPU for an idle one",
        );
    }
    Ok(())
}

/// The worker's wake-move and pull counts, `None` when a read fails.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each count is a 32-bit counter"
)]
fn counts(me: u64) -> Option<[u32; 2]>
{
    let moves = syscall::cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_WAKE_MOVES);
    let pulls = syscall::cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_PULLS);
    Some([moves.ok()? as u32, pulls.ok()? as u32])
}

/// Record round `round`'s CPU and count differences.
fn record(round: u32, cpu: u32, before: [u32; 2], after: [u32; 2])
{
    let Some(index) = round.checked_sub(1).and_then(|i| usize::try_from(i).ok())
    else
    {
        return;
    };
    let [moves_before, pulls_before] = before;
    let [moves_after, pulls_after] = after;
    if let (Some(woke_on), Some(moves), Some(pulls)) =
        (WOKE_ON.get(index), MOVES.get(index), PULLS.get(index))
    {
        moves.store(moves_after.wrapping_sub(moves_before), Ordering::Release);
        pulls.store(pulls_after.wrapping_sub(pulls_before), Ordering::Release);
        woke_on.store(cpu, Ordering::Release);
    }
}

/// Each round: clear this thread's affinity (it stays on `home` until it
/// parks), read its counts, publish the round, park on `go`, record the CPU
/// the wake placed it on and the counts' growth, pin back to `home`, return
/// there, and report on `done`.
extern "C" fn worker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for this worker.
    let WorkerArgs { me, go, done, home } = unsafe { spawn::child_args(arg) };
    let fail = || {
        WORKER_ERRORS.fetch_add(1, Ordering::AcqRel);
    };
    for round in 1..=ROUNDS
    {
        if thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        let before = counts(me);
        PARKING.store(round, Ordering::Release);
        if notification_wait(go).is_err()
        {
            fail();
        }
        let cpu = current_cpu();
        match (before, counts(me))
        {
            (Some(before), Some(after)) => record(round, cpu, before, after),
            _ => fail(),
        }
        if thread_set_affinity(me, home).is_err() || !reach(home)
        {
            fail();
        }
        if notification_send(done, 1).is_err()
        {
            fail();
        }
    }
    thread_exit()
}
