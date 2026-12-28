// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/idle_push_backlog.rs

//! Integration: a CPU whose running thread never blocks or yields moves the
//! unpinned threads queued behind it to idle CPUs at its own timer tick,
//! several a tick, so a backlog of [`BATCH`] threads runs within a bound
//! (core/kernel/docs/scheduler.md § Load Balancing, "Idle push").
//!
//! Setup (≥ 2 CPUs):
//!
//! - Spinner (an RT level above the queued threads', below this harness's
//!   `INIT_PRIORITY`): pinned to the last CPU, posts its "spinning" bit, then
//!   spins on [`STOP`] with no syscall.
//! - [`BATCH`] queued threads (a fair level) a round, for [`ROUNDS`] rounds:
//!   each is started pinned to the spinner's CPU, so all of them stand `Ready`
//!   there, and then cleared to `AFFINITY_ANY`, which migrates nothing. Each
//!   records the CPU it runs on, posts its bit and exits.
//!
//! The harness blocks while it waits, so every CPU but the spinner's idles. An
//! idle CPU looks for no work elsewhere, at its tick or in its loop, so the
//! spinner's CPU is the only one that can move them.
//!
//! Verification: every thread's bit arrives within `PUSH_BUDGET_US` of the last
//! unpin, stretched past 16 CPUs ([`crate::scaled_bound`]); every one ran off
//! the spinner's CPU, and its pull count grew, so the push moved it. The bound
//! the design gives, with no push refused by a lock, is 2 + (`BATCH` - 1) / c
//! ticks of the spinner's CPU, c being 4 or the number of idle CPUs when fewer;
//! the slowest round's time is logged. Skipped below 2 CPUs, and if no
//! `SchedControl` cap exists in the initial cap set.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_info_thread_placement, notification_send,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// NOTIFY right (send) only.
const RIGHTS_NOTIFY: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;

/// Level of the spinner: an RT level above [`QUEUED_PRIORITY`] and below this
/// harness's `INIT_PRIORITY` (30).
const SPINNER_PRIORITY: u8 = 26;

/// Level of the queued threads: a fair one, which the RT push does not move.
const QUEUED_PRIORITY: u8 = 10;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Threads queued behind the spinner in a round: twice what one tick moves.
const BATCH: usize = 8;

/// Backlogs queued and moved, one after another.
const ROUNDS: u32 = 4;

/// Wall-time budget a backlog has to run after its last unpin (µs): the push's
/// few ticks, with room for a slow emulated host. Applied through
/// [`crate::scaled_bound`].
const PUSH_BUDGET_US: u64 = 50_000;

/// Wall-time budget the spinner has to post its "spinning" bit (ms).
const SPINNER_START_MS: u64 = 5_000;

/// 1 ms polls each queued thread has, after posting its bit, to reach `Exited`
/// before its stack is reused. Applied through [`crate::scaled_polls`].
const EXIT_POLLS: u32 = 1_000;

/// 5 s windows the test waits, at most, for the spinner to see [`STOP`].
const SPINNER_DRAIN_WINDOWS: u32 = 4;

/// `done` bit of queued thread 0; thread `n` posts this shifted by `n`.
const QUEUED_BIT: u64 = 0x1;
/// The bits of a whole backlog.
const ALL_QUEUED: u64 = (1 << BATCH) - 1;
/// `done` bit the spinner posts when it starts spinning.
const SPINNING_BIT: u64 = 1 << BATCH;
/// `done` bit the spinner posts when it stops.
const STOPPED_BIT: u64 = 1 << (BATCH + 1);

/// Set by the harness to end the spinner's spin.
static STOP: AtomicBool = AtomicBool::new(false);

/// The CPU each queued thread of the round ran on.
static RAN_ON: [AtomicU32; BATCH] = [const { AtomicU32::new(u32::MAX) }; BATCH];

#[derive(Clone, Copy)]
struct QueuedArgs
{
    /// The thread's copy of `done` (notify).
    done: u64,
    /// Its place in the backlog.
    index: usize,
}

static QUEUED_ARGS: spawn::ArgBlock<QueuedArgs, BATCH> =
    spawn::ArgBlock::new(QueuedArgs { done: 0, index: 0 });

static mut SPINNER_STACK: ChildStack = ChildStack::ZERO;
static mut QUEUED_STACKS: [ChildStack; BATCH] = [const { ChildStack::ZERO }; BATCH];

/// Post [`SPINNING_BIT`] on `done_slot`, spin until [`STOP`] is set, then post
/// [`STOPPED_BIT`].
extern "C" fn spinner_entry(done_slot: u64) -> !
{
    notification_send(done_slot, SPINNING_BIT).ok();
    while !STOP.load(Ordering::Acquire)
    {
        core::hint::spin_loop();
    }
    notification_send(done_slot, STOPPED_BIT).ok();
    thread_exit();
}

/// Record the CPU this thread runs on, post its bit and exit.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
extern "C" fn queued_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `push_round` published for this thread.
    let QueuedArgs { done, index } = unsafe { spawn::child_args(arg) };
    let cpu = system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32);
    if let Some(ran_on) = RAN_ON.get(index)
    {
        ran_on.store(cpu, Ordering::Release);
    }
    notification_send(done, QUEUED_BIT << index).ok();
    thread_exit();
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "idle_push_backlog: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("idle_push_backlog SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let sched_cap = ctx.sched_control_cap;
    if sched_cap == 0
    {
        crate::log("idle_push_backlog SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpu = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "idle_push_backlog: CPU count past u32")?;

    STOP.store(false, Ordering::Release);
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "idle_push_backlog: cap_create_notification failed")?;
    let mut spinner = spawn::new_child_at(ctx, sched_cap, SPINNER_PRIORITY, 0)
        .map_err(|_| "idle_push_backlog: spawn::new_child_at (spinner) failed")?;
    let result = rounds(ctx, sched_cap, done, cpu, &spinner);

    // Stop the spinner on every path, and delete it wherever it is after the
    // drain windows.
    STOP.store(true, Ordering::Release);
    let mut seen = 0;
    for _ in 0..SPINNER_DRAIN_WINDOWS
    {
        if seen & STOPPED_BIT != 0
        {
            break;
        }
        seen |= notification_wait_timeout(done, 5_000).unwrap_or(0);
    }
    spinner.delete_thread().ok();
    spinner.delete_cspace().ok();
    cap_delete(done).ok();
    result
}

/// Start `spinner` on `cpu`, then run [`ROUNDS`] backlogs through
/// [`push_round`].
fn rounds(
    ctx: &TestContext,
    sched_cap: u64,
    done: u64,
    cpu: u32,
    spinner: &spawn::SpawnedChild,
) -> TestResult
{
    let spinner_done = cap_copy(done, spinner.cs, RIGHTS_NOTIFY)
        .map_err(|_| "idle_push_backlog: cap_copy (spinner) failed")?;
    // SAFETY: `SPINNER_STACK` is a static stack, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top(core::ptr::addr_of!(SPINNER_STACK)) };
    // SAFETY: the stack is `SPINNER_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(spinner, spinner_entry, stack, spinner_done, cpu) }?;
    let bits = notification_wait_timeout(done, SPINNER_START_MS)
        .map_err(|_| "idle_push_backlog: wait for the spinner failed")?;
    if bits & SPINNING_BIT == 0
    {
        return Err("idle_push_backlog: spinner did not start");
    }

    let budget_us = crate::scaled_bound(PUSH_BUDGET_US);
    let mut slowest_us = 0;
    for _ in 0..ROUNDS
    {
        let mut queued = [const { spawn::SpawnedChild::EMPTY }; BATCH];
        slowest_us = slowest_us.max(push_round(
            ctx,
            sched_cap,
            done,
            cpu,
            budget_us,
            &mut queued,
        )?);
    }
    crate::log_u64("idle_push_backlog: slowest backlog us=", slowest_us);
    Ok(())
}

/// One round: queue a backlog on `cpu` behind the spinner, unpin it, and wait
/// for every thread's bit. Returns the time from the last unpin to the last bit
/// (µs). The threads have exited on success, so the next round may reuse their
/// stacks; `queued` deletes them.
fn push_round(
    ctx: &TestContext,
    sched_cap: u64,
    done: u64,
    cpu: u32,
    budget_us: u64,
    queued: &mut [spawn::SpawnedChild; BATCH],
) -> Result<u64, &'static str>
{
    for (index, child) in queued.iter_mut().enumerate()
    {
        *child = spawn::new_child_at(ctx, sched_cap, QUEUED_PRIORITY, 0)
            .map_err(|_| "idle_push_backlog: spawn::new_child_at (queued) failed")?;
        let child_done = cap_copy(done, child.cs, RIGHTS_NOTIFY)
            .map_err(|_| "idle_push_backlog: cap_copy (queued) failed")?;
        // SAFETY: `index` is below `BATCH`, the block's length, and the
        // thread the entry last went to has exited.
        let arg = unsafe {
            QUEUED_ARGS.publish(
                index,
                QueuedArgs {
                    done: child_done,
                    index,
                },
            )
        };
        // SAFETY: `QUEUED_STACKS` is a static array of stacks, reached only
        // through `addr_of!`.
        let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(QUEUED_STACKS), index) }?;
        // SAFETY: the stack is this test's own, and the thread that last ran on
        // it has exited (`ChildStack`'s rule).
        unsafe { spawn::configure_and_start_pinned(child, queued_entry, stack, arg, cpu) }?;
    }
    for child in queued.iter()
    {
        thread_set_affinity(child.th, AFFINITY_ANY)
            .map_err(|_| "idle_push_backlog: thread_set_affinity (unpin) failed")?;
    }
    let start = elapsed_us()?;
    let mut bits = 0;
    let mut elapsed = 0;
    while bits & ALL_QUEUED != ALL_QUEUED
    {
        let left_ms = budget_us.saturating_sub(elapsed) / 1000;
        if left_ms == 0
        {
            crate::log_u64("idle_push_backlog: bits=", bits);
            return Err(
                "idle_push_backlog: a queued thread was not moved to an idle CPU in budget",
            );
        }
        bits |= notification_wait_timeout(done, left_ms)
            .map_err(|_| "idle_push_backlog: notification_wait_timeout failed")?;
        elapsed = elapsed_us()?.wrapping_sub(start);
    }
    for (child, ran_on) in queued.iter().zip(&RAN_ON)
    {
        spawn::wait_until_exited(child.th, crate::scaled_polls(EXIT_POLLS))?;
        let pulls = cap_info_thread_placement(child.th, syscall_abi::THREAD_PLACEMENT_PULLS)
            .map_err(|_| "idle_push_backlog: read the placement counts failed")?;
        if ran_on.load(Ordering::Acquire) == cpu || pulls == 0
        {
            return Err("idle_push_backlog: a thread ran without a push off the spinner's CPU");
        }
    }
    Ok(elapsed)
}

/// Microseconds since boot.
fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "idle_push_backlog: system_info(ElapsedUs) failed")
}
