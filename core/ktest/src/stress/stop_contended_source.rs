// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/stop_contended_source.rs

//! Stress: stop a waiter parked on a notification whose lock two other CPUs
//! take in a tight loop, so the stop's cancellation takes its place in the
//! lock's ticket queue among a steady stream of other takers.
//!
//! ## The hazard
//!
//! A stop of a thread parked on a notification cancels the park under the
//! notification's lock, reached through `ipc::lock_bound_source`: it takes a
//! ticket on that ticket spinlock while it holds the parked thread's
//! `sched_lock`, and when the ticket is not served at once, waits for it with the
//! `sched_lock` released. It once try-locked the source and retried, with
//! interrupts masked; a lock that other CPUs take back to back, so that it never
//! has a free instant, starved that retry, and the stop never returned. The
//! stop now queues in the lock's ticket queue and is served in its turn.
//!
//! ## How this exercises it
//!
//! One notification, to which nothing is ever sent, so nothing but a stop ends
//! the waiter's wait. A waiter pinned to CPU 1 loops on `notification_wait`,
//! counting each wait it enters and each result by kind (`Interrupted` or anything
//! else). Two hammers, pinned to CPUs 2 and 3, loop on `notification_try_wait` of the
//! same notification, which takes its lock on every call and returns
//! `WouldBlock`, each counting its calls; they run for the whole cell, across
//! every stop. The controller, pinned to CPU 0, runs [`ROUNDS`] rounds. Each waits,
//! bounded by [`ROUND_WAIT_US`], until the waiter has entered a new wait and reads
//! blocked in it, reads both hammers' counters, stops the waiter, reads it
//! `Stopped`, requires both hammers to have advanced past their counters, and
//! restarts the waiter, which must return `Interrupted` from the stopped wait
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § `sys_thread_stop` Cross-CPU
//! Stop Protocol; core/kernel/docs/syscalls.md § `SYS_THREAD_STOP`), bounded by the
//! same wait. Any other result of a wait fails the cell.
//!
//! The guest cannot force the lock to have no free instant, so the cell cannot
//! reliably fail the old retry. It pins the new protocol's liveness under
//! contention: a ticket never served, or a stop that waits for the hammers to
//! end, hangs the stop and fails the cell
//! (core/kernel/docs/scheduling-internals.md § Lock Hierarchy, rule 7).
//!
//! Needs **≥ 4 CPUs**: the controller, the waiter and both hammers each take
//! one.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_notification, cap_create_thread, cap_delete, notification_send,
    notification_try_wait, notification_wait, system_info, thread_configure, thread_exit,
    thread_read_regs, thread_set_affinity, thread_start, thread_stop,
};
use syscall_abi::{
    REGS_RISCV64_SIZE, REGS_X86_64_SIZE, SyscallError, SystemInfoType, THREAD_REGS_STOPPED,
    THREAD_REGS_SYSCALL,
};

use crate::tally::{BadTally, log_cell_u64, log_error};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::stop_contended_source";

/// Stop rounds.
const ROUNDS: u32 = 512;

/// CPUs needed: the controller, the waiter and two hammers.
const MIN_CPUS: u64 = 4;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const WAITER_CPU: u32 = 1;
const HAMMER_CPUS: [u32; HAMMERS] = [2, 3];

/// Hammer threads.
const HAMMERS: usize = 2;

/// Stress stack indices of the waiter and of the hammers.
const WAITER_STACK: usize = 0;
const HAMMER_STACKS: [usize; HAMMERS] = [1, 2];

/// Bound on each of the controller's waits in a round (the waiter's entry
/// into a wait and its block, a hammer's progress after the stop, the
/// restarted wait's return), and on its wait for the children to exit, in
/// microseconds.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const ROUND_WAIT_US: u64 = 2_000_000;

/// Size of the buffer the waiter's state is read into: at least either
/// architecture's register file.
const REGS_BUF_SIZE: usize = 512;
const _: () = assert!(REGS_BUF_SIZE >= REGS_X86_64_SIZE && REGS_BUF_SIZE >= REGS_RISCV64_SIZE);

/// Set by the controller to end the waiter at its next loop top.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set by the controller to end the hammers at their next loop top.
static HAMMER_STOP: AtomicU32 = AtomicU32::new(0);
/// Children that have exited.
static EXITED: AtomicU32 = AtomicU32::new(0);
/// Waits the waiter entered, incremented right before each call.
static WAITS_ENTERED: AtomicU32 = AtomicU32::new(0);
/// Waits that returned `Interrupted`.
static INTERRUPTED: AtomicU32 = AtomicU32::new(0);
/// Waits that returned anything else (with the wait's value or error).
static BAD_WAITS: BadTally = BadTally::new();
/// Calls each hammer has made.
static HAMMER_CALLS: [AtomicU64; HAMMERS] = [AtomicU64::new(0), AtomicU64::new(0)];

/// A child's argument: the notification, a handle in ktest's `CSpace`, and, for a
/// hammer, its index.
#[derive(Clone, Copy)]
struct ChildArgs
{
    sig: u64,
    slot: usize,
}

/// Entry 0 is the waiter's, entries 1 and 2 the hammers'.
static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 3> =
    spawn::ArgBlock::new(ChildArgs { sig: 0, slot: 0 });

/// What the cell creates; each is released on every path. The children run in
/// ktest's own `CSpace`, so they share the controller's handles.
#[derive(Default)]
struct Parts
{
    sig: Option<u64>,
    waiter: Option<u64>,
    hammers: [Option<u64>; HAMMERS],
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::stop_contended_source: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::stop_contended_source SKIP (need 4+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::stop_contended_source: pin controller failed")?;
    let result = cell(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::stop_contended_source: restore controller affinity failed");
    result?;
    restore
}

/// Create the notification and the children, run the rounds, end the
/// children, and release everything whatever the outcome.
fn cell(ctx: &TestContext) -> TestResult
{
    for counter in [
        &QUIT,
        &HAMMER_STOP,
        &EXITED,
        &WAITS_ENTERED,
        &INTERRUPTED,
        &BAD_WAITS_COUNTED,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    for calls in &HAMMER_CALLS
    {
        calls.store(0, Ordering::Release);
    }
    BAD_WAITS.reset();

    let mut parts = Parts::default();
    let result = setup(ctx, &mut parts).and_then(|()| {
        let waiter = parts
            .waiter
            .ok_or("stress::stop_contended_source: no waiter")?;
        let sig = parts
            .sig
            .ok_or("stress::stop_contended_source: no notification")?;
        let ran = rounds(waiter);
        for (i, calls) in HAMMER_CALLS.iter().enumerate()
        {
            log_cell_u64(CELL, format_label(i), calls.load(Ordering::Acquire));
        }
        let ended = finish(sig);
        if ran.is_err() || ended.is_err()
        {
            BAD_WAITS.check(
                CELL,
                "stress::stop_contended_source: a wait returned a wrong result",
            )?;
        }
        ran?;
        ended?;
        BAD_WAITS.check(
            CELL,
            "stress::stop_contended_source: a wait returned a wrong result",
        )
    });
    // On a failed path a child may still run: stop them, then delete.
    QUIT.store(1, Ordering::Release);
    HAMMER_STOP.store(1, Ordering::Release);
    let released = release(&parts);
    result?;
    released
}

/// The log suffix of hammer `index`'s call count.
fn format_label(index: usize) -> &'static str
{
    match index
    {
        0 => " hammer 0 calls=",
        _ => " hammer 1 calls=",
    }
}

/// Create the notification, publish the children's arguments, create the
/// waiter and the hammers in ktest's own `CSpace`, and start them.
fn setup(ctx: &TestContext, parts: &mut Parts) -> TestResult
{
    let sig = *parts.sig.insert(
        cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::stop_contended_source: create notification failed")?,
    );
    // SAFETY: each entry is published once, before its child starts; the
    // previous run's children have exited and been deleted.
    let waiter_arg = unsafe { CHILD_ARGS.publish(0, ChildArgs { sig, slot: 0 }) };
    // SAFETY: as for the waiter's entry.
    let first_hammer_arg = unsafe { CHILD_ARGS.publish(1, ChildArgs { sig, slot: 0 }) };
    // SAFETY: as for the waiter's entry.
    let second_hammer_arg = unsafe { CHILD_ARGS.publish(2, ChildArgs { sig, slot: 1 }) };
    let hammer_args = [first_hammer_arg, second_hammer_arg];
    create_thread(
        ctx,
        &mut parts.waiter,
        waiter_entry,
        WAITER_STACK,
        waiter_arg,
        WAITER_CPU,
    )?;
    for (((slot, arg), stack), cpu) in parts
        .hammers
        .iter_mut()
        .zip(hammer_args)
        .zip(HAMMER_STACKS)
        .zip(HAMMER_CPUS)
    {
        create_thread(ctx, slot, hammer_entry, stack, arg, cpu)?;
    }
    for th in parts
        .hammers
        .iter()
        .chain(core::iter::once(&parts.waiter))
        .flatten()
    {
        thread_start(*th).map_err(|_| "stress::stop_contended_source: start child failed")?;
    }
    Ok(())
}

/// Create a thread in ktest's own `CSpace`, configured to enter `entry(arg)`
/// on stress stack `stack` and pinned to `cpu`, not yet started. The thread
/// is recorded in `slot` before anything else can fail.
fn create_thread(
    ctx: &TestContext,
    slot: &mut Option<u64>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    cpu: u32,
) -> TestResult
{
    let th = *slot.insert(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0)
            .map_err(|_| "stress::stop_contended_source: create thread failed")?,
    );
    // Stress stacks 0 to 2 belong to this cell's children; stress cells run
    // sequentially, and the previous cell's children have exited and been
    // deleted.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, entry as *const () as u64, top, arg) }
        .map_err(|_| "stress::stop_contended_source: thread_configure failed")?;
    thread_set_affinity(th, cpu).map_err(|_| "stress::stop_contended_source: pin thread failed")
}

/// Run [`ROUNDS`] stop and restart rounds on the waiter.
fn rounds(waiter: u64) -> TestResult
{
    // The waiter's entry count at its last stop: a wait entered since has a
    // count above it.
    let mut entered_base = 0u32;
    for round in 0..ROUNDS
    {
        await_round(round, "no new blocked wait", || {
            WAITS_ENTERED.load(Ordering::Acquire) != entered_base
                && matches!(waiter_state(waiter), Ok(Some(THREAD_REGS_SYSCALL)))
        })?;
        let before = hammer_calls();
        thread_stop(waiter).map_err(|e| {
            log_round(round, "thread_stop failed");
            log_error("stress::stop_contended_source thread_stop error=", e);
            "stress::stop_contended_source: thread_stop of the waiter failed"
        })?;
        if !matches!(waiter_state(waiter), Ok(Some(THREAD_REGS_STOPPED)))
        {
            log_round(round, "the waiter did not read Stopped");
            return Err("stress::stop_contended_source: the stopped waiter did not read Stopped");
        }
        // Stopped and off its CPU: its counts are stable until the restart.
        entered_base = WAITS_ENTERED.load(Ordering::Acquire);
        let interrupted = INTERRUPTED.load(Ordering::Acquire);
        // Every stop is followed by the hammers' progress: they run across
        // the stop and after it, not only before it.
        await_round(round, "a hammer did not advance across the stop", || {
            hammer_calls()
                .iter()
                .zip(before)
                .all(|(now, then)| *now > then)
        })?;
        thread_start(waiter).map_err(|e| {
            log_round(round, "thread_start failed");
            log_error("stress::stop_contended_source thread_start error=", e);
            "stress::stop_contended_source: thread_start of the waiter failed"
        })?;
        await_round(
            round,
            "the restarted wait did not return Interrupted",
            || {
                INTERRUPTED.load(Ordering::Acquire) != interrupted
                    || BAD_WAITS_COUNTED.load(Ordering::Acquire) != 0
            },
        )?;
    }
    Ok(())
}

/// Set by the waiter when it recorded a wrong result, so a round's wait ends
/// at once and the cell reports the result.
static BAD_WAITS_COUNTED: AtomicU32 = AtomicU32::new(0);

/// Both hammers' call counts.
fn hammer_calls() -> [u64; HAMMERS]
{
    [
        HAMMER_CALLS[0].load(Ordering::Acquire),
        HAMMER_CALLS[1].load(Ordering::Acquire),
    ]
}

/// Log which round failed and why, before the cell's error returns.
fn log_round(round: u32, what: &str)
{
    crate::log_args(format_args!("{CELL} round {round}: {what}"));
}

/// Wait, bounded by [`ROUND_WAIT_US`], until `done` holds in `round`; a timeout
/// logs the round and `what` and fails the cell.
fn await_round(round: u32, what: &str, done: impl FnMut() -> bool) -> TestResult
{
    if super::await_within(crate::scaled_bound(ROUND_WAIT_US), done)?
    {
        return Ok(());
    }
    log_round(round, what);
    for (i, now) in hammer_calls().iter().enumerate()
    {
        log_cell_u64(CELL, format_label(i), *now);
    }
    log_cell_u64(
        CELL,
        " waits_entered=",
        u64::from(WAITS_ENTERED.load(Ordering::Acquire)),
    );
    log_cell_u64(
        CELL,
        " interrupted=",
        u64::from(INTERRUPTED.load(Ordering::Acquire)),
    );
    Err("stress::stop_contended_source: a round's wait timed out")
}

/// The waiter's state as `SYS_THREAD_READ_REGS` reads it:
/// [`THREAD_REGS_SYSCALL`] when blocked in a syscall, [`THREAD_REGS_STOPPED`] when
/// stopped, and `None` for a thread in neither state (refused with
/// `InvalidState`, which is no failure).
fn waiter_state(waiter: u64) -> Result<Option<u64>, &'static str>
{
    let mut regs = [0u8; REGS_BUF_SIZE];
    match thread_read_regs(waiter, &mut regs)
    {
        Ok((_, state)) => Ok(Some(state)),
        Err(e) if e == SyscallError::InvalidState as i64 => Ok(None),
        Err(_) => Err("stress::stop_contended_source: read of the waiter's state failed"),
    }
}

/// End the children: stop the hammers and wait for them to exit, so none can
/// take the bit meant for the waiter, then end the waiter with that bit after
/// setting [`QUIT`], so its wait returns and its loop ends.
fn finish(sig: u64) -> TestResult
{
    HAMMER_STOP.store(1, Ordering::Release);
    let bound = crate::scaled_bound(ROUND_WAIT_US);
    let hammers = u32::try_from(HAMMERS).unwrap_or(u32::MAX);
    let children = hammers.saturating_add(1);
    super::require_within(
        bound,
        "stress::stop_contended_source: a hammer did not exit",
        || EXITED.load(Ordering::Acquire) == hammers,
    )?;
    QUIT.store(1, Ordering::Release);
    // Wakes the waiter if it is parked; a bit left behind by an exited waiter
    // is deleted with the notification.
    notification_send(sig, 1).map_err(|_| "stress::stop_contended_source: end waiter failed")?;
    super::require_within(
        bound,
        "stress::stop_contended_source: the waiter did not exit",
        || EXITED.load(Ordering::Acquire) == children,
    )
}

/// Delete the children (a deletion ends a thread wherever it is, so the
/// stacks are free for the next cell even after a failed round) and the
/// notification.
fn release(parts: &Parts) -> TestResult
{
    let mut ok = true;
    for th in parts
        .hammers
        .iter()
        .chain(core::iter::once(&parts.waiter))
        .flatten()
    {
        ok &= cap_delete(*th).is_ok();
    }
    if let Some(sig) = parts.sig
    {
        ok &= cap_delete(sig).is_ok();
    }
    if ok
    {
        Ok(())
    }
    else
    {
        Err("stress::stop_contended_source: teardown failed")
    }
}

/// Waiter: until told to quit, wait on the notification, counting each wait
/// it enters and classifying each result.
extern "C" fn waiter_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `setup` published for this child.
    let ChildArgs { sig, .. } = unsafe { spawn::child_args(arg) };
    while QUIT.load(Ordering::Acquire) == 0
    {
        WAITS_ENTERED.fetch_add(1, Ordering::AcqRel);
        let result = notification_wait(sig);
        if QUIT.load(Ordering::Acquire) != 0
        {
            break;
        }
        match result
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {
                INTERRUPTED.fetch_add(1, Ordering::AcqRel);
            }
            other =>
            {
                #[expect(clippy::cast_sign_loss, reason = "the raw result word is only logged")]
                let word = other.unwrap_or_else(|e| e as u64);
                BAD_WAITS.record(word);
                BAD_WAITS_COUNTED.store(1, Ordering::Release);
            }
        }
    }
    EXITED.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}

/// Hammer: until told to stop, take the notification's lock with a try-wait
/// and count the call.
extern "C" fn hammer_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `setup` published for this child.
    let ChildArgs { sig, slot } = unsafe { spawn::child_args(arg) };
    if let Some(calls) = HAMMER_CALLS.get(slot)
    {
        while HAMMER_STOP.load(Ordering::Acquire) == 0
        {
            // `WouldBlock` with no bit pending; the result is no check, the
            // call's lock is the load.
            let _ = notification_try_wait(sig);
            calls.fetch_add(1, Ordering::AcqRel);
        }
    }
    EXITED.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}
