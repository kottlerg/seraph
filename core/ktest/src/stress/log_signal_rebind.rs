// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/log_signal_rebind.rs

//! Stress: the signal of the kernel log's reader reaches the wait set that holds
//! the bound notification, although the log is unbound before the signal is over.
//!
//! The timer tick signals the notification, and goes past a bounded number of the
//! threads whose waits there are over
//! (core/kernel/docs/wait-protocol.md § An Event in an Interrupt). What is left is
//! done after the tick. A rest that only the log's binding led to would be lost with
//! the binding: the notification would keep its bits, and a thread parked on its wait
//! set would never learn of them.
//!
//! The cell queues [`STALE`] timed waiters on the notification and parks one thread
//! on the set, all on CPU 0 with the controller, which outranks them. It spins past
//! the timeouts, so the waits are over and none of those threads can leave the queue.
//! Then it binds the notification, starts a thread of its own priority and yields to
//! it: its fault makes the kernel append a record. The controller spins for a tick and somewhat more,
//! while only ticks signal, unbinds, and lets the parked thread run: it must have the
//! member's badge.
//!
//! A try in which a timed waiter ran early, or in which the log was unbound before the
//! first signal, tests nothing and is run again with longer times, at most
//! [`RETRIES`] times. Runs at any CPU count.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_create_notification, cap_create_thread, cap_delete, kernel_log_bind, notification_try_wait,
    notification_wait_timeout, thread_exit, thread_set_affinity, thread_yield, wait_set_add,
    wait_set_create, wait_set_wait,
};
use syscall_abi::{PRIORITY_MAX, SYS_NOTIFICATION_WAIT, SYS_WAIT_SET_WAIT};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Timed waiters on the notification: a signal goes past them in four holds of its
/// lock (`PAST_PER_HOLD`, docs/limits.md, 16 for each), the last of which is the one
/// to tell the set.
const STALE: usize = 3 * 16 + 1;

/// The stack of the thread parked on the set, and that of the one that faults.
const PARKED_STACK: usize = STALE;
const FAULT_STACK: usize = STALE + 1;

const _: () = assert!(FAULT_STACK < super::MAX_STRESS_THREADS);

/// The affinity of a thread that may run on any CPU.
const AFFINITY_ANY: u32 = u32::MAX;

/// Timeout of the timed waits in the first try, in milliseconds: time for every one
/// of them to start and block. Applied through [`crate::scaled_bound`].
const TIMEOUT_MS: u64 = 100;

/// How far past the last timeout the controller spins, in milliseconds.
const SPIN_PAST_MS: u64 = 20;

/// How long the controller spins after the append in the first try, in microseconds:
/// one tick for certain, and fewer than the signal would take with one hold for each.
const SPIN_TICK_US: u64 = 1_500;

/// Tries after the first.
const RETRIES: u32 = 4;

/// Bound on the controller's waits for other threads, in milliseconds, applied
/// through [`crate::scaled_bound`].
const REPORT_MS: u64 = 5_000;

/// The badge of the member.
const BADGE: u64 = 0x5A;

/// The unmapped address the faulting thread stores to, in the region that
/// `unit::klog` faults in.
const FAULT_VA: u64 = 0x3E_0020_0000;

/// Timed waits that have returned.
static STALE_RAN: AtomicU32 = AtomicU32::new(0);

/// What the thread parked on the set got: 0 for nothing yet, 1 for the member's badge,
/// 2 for anything else.
static PARKED_GOT: AtomicU32 = AtomicU32::new(0);

/// What a waiter waits on, and for how long (0 for no timeout).
#[derive(Clone, Copy)]
struct Args
{
    object: u64,
    timeout_ms: u64,
}

/// The timed waiters' argument, and the parked thread's.
static ARGS: spawn::ArgBlock<Args, 2> = spawn::ArgBlock::new(Args {
    object: 0,
    timeout_ms: 0,
});

/// Whether a try tested what it exists to test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Try
{
    Done,
    /// A timed waiter ran before the unbind, or no signal had begun by then.
    Again,
}

/// What one try made, to be deleted whatever it returned. A zero capability is one
/// that was not made.
struct Objects
{
    notification: u64,
    set: u64,
    threads: [u64; STALE + 1],
}

/// Run tries with the controller on CPU 0 until one tests something.
pub fn run(ctx: &TestContext) -> TestResult
{
    let log = crate::unit::klog::klog_cap(ctx)?;
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "stress::log_signal_rebind: pin the controller failed")?;
    let result = tries(ctx, log);
    kernel_log_bind(log, 0, 0).ok();
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY)
        .map_err(|_| "stress::log_signal_rebind: unpin the controller failed");
    result.and(restored)
}

fn tries(ctx: &TestContext, log: u64) -> TestResult
{
    let (mut timeout_ms, mut spin_us) = (crate::scaled_bound(TIMEOUT_MS), SPIN_TICK_US);
    for _ in 0..=RETRIES
    {
        let mut objects = Objects {
            notification: 0,
            set: 0,
            threads: [0; STALE + 1],
        };
        let result = attempt(ctx, log, &mut objects, timeout_ms, spin_us);
        let deleted = objects.delete();
        if result? == Try::Done
        {
            return deleted;
        }
        deleted?;
        timeout_ms = timeout_ms.saturating_mul(2);
        spin_us = spin_us.saturating_mul(2);
    }
    Err("stress::log_signal_rebind: no try had a signal under way at the unbind")
}

/// One try on fresh objects.
fn attempt(
    ctx: &TestContext,
    log: u64,
    objects: &mut Objects,
    timeout_ms: u64,
    spin_us: u64,
) -> Result<Try, &'static str>
{
    STALE_RAN.store(0, Ordering::Release);
    PARKED_GOT.store(0, Ordering::Release);
    objects.notification = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::log_signal_rebind: create the notification failed")?;
    objects.set = wait_set_create(ctx.memory_base, 1)
        .map_err(|_| "stress::log_signal_rebind: create the set failed")?;
    wait_set_add(objects.set, objects.notification, BADGE)
        .map_err(|_| "stress::log_signal_rebind: add the member failed")?;
    if objects.park(ctx, timeout_ms)? == Try::Again
    {
        return Ok(Try::Again);
    }
    // The records until now are written, so the log's reader is not taken for stalled,
    // and the next record is the fault's.
    crate::klog::drain();
    // From here to the unbind the controller never blocks, so no waiter runs.
    kernel_log_bind(log, objects.notification, 1)
        .map_err(|_| "stress::log_signal_rebind: the bind failed")?;
    let mut child = spawn::new_child_at(ctx, ctx.sched_control_cap, PRIORITY_MAX, 0)?;
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top =
        unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), FAULT_STACK) }?;
    // SAFETY: `top` tops this thread's own stack, on which no other live thread runs.
    unsafe { spawn::configure_and_start_pinned(&child, fault_entry, top, FAULT_VA, 0) }?;
    // No waiter has the controller's priority, so the thread that faults is next.
    thread_yield().map_err(|_| "stress::log_signal_rebind: the yield failed")?;
    spin_for(spin_us)?;
    let early = STALE_RAN.load(Ordering::Acquire) != 0;
    kernel_log_bind(log, 0, 0).map_err(|_| "stress::log_signal_rebind: the unbind failed")?;

    spawn::wait_until_exited(child.th, crate::scaled_polls(2000))?;
    child.delete_thread().ok();
    child.delete_cspace().ok();
    let woken = super::require_within(
        crate::scaled_bound(REPORT_MS).saturating_mul(1000),
        "stress::log_signal_rebind: the thread parked on the set was not woken",
        || PARKED_GOT.load(Ordering::Acquire) != 0,
    );
    match PARKED_GOT.load(Ordering::Acquire)
    {
        1 if early => Ok(Try::Again),
        1 => Ok(Try::Done),
        // With no bits the unbind came before the signal, or a timed waiter took them.
        0 if early || notification_try_wait(objects.notification).is_err() => Ok(Try::Again),
        0 => woken.map(|()| Try::Again),
        _ => Err("stress::log_signal_rebind: the parked thread had the wrong badge"),
    }
}

impl Objects
{
    /// Park one thread on the set and every timed waiter on the notification, and spin
    /// until the timed waits are over.
    fn park(&mut self, ctx: &TestContext, timeout_ms: u64) -> Result<Try, &'static str>
    {
        let on_notification = Args {
            object: self.notification,
            timeout_ms,
        };
        let on_set = Args {
            object: self.set,
            timeout_ms: 0,
        };
        // SAFETY: no waiter runs: those of the try before were deleted.
        let timed = unsafe { ARGS.publish(0, on_notification) };
        // SAFETY: as above.
        let parked = unsafe { ARGS.publish(1, on_set) };
        for (index, thread) in self.threads.iter_mut().enumerate()
        {
            let (entry, arg): (extern "C" fn(u64) -> !, u64) = if index == PARKED_STACK
            {
                (parked_entry, parked)
            }
            else
            {
                (timed_entry, timed)
            };
            start_waiter(ctx, index, entry, arg, thread)?;
        }
        for (index, &thread) in self.threads.iter().enumerate()
        {
            let number = if index == PARKED_STACK
            {
                SYS_WAIT_SET_WAIT
            }
            else
            {
                SYS_NOTIFICATION_WAIT
            };
            let start = super::elapsed_us()?;
            // Each poll that finds the waiter not blocked sleeps 1 ms, which lets it run.
            while spawn::wait_until_in_syscall(thread, number, 1).is_err()
            {
                if STALE_RAN.load(Ordering::Acquire) != 0
                {
                    return Ok(Try::Again);
                }
                if super::elapsed_us()?.saturating_sub(start)
                    > crate::scaled_bound(REPORT_MS).saturating_mul(1000)
                {
                    return Err("stress::log_signal_rebind: a waiter never blocked");
                }
            }
        }
        spin_for(timeout_ms.saturating_add(SPIN_PAST_MS).saturating_mul(1000))?;
        Ok(
            if STALE_RAN.load(Ordering::Acquire) == 0
            {
                Try::Done
            }
            else
            {
                Try::Again
            },
        )
    }

    /// Delete what was made. The sources go first, which releases a thread still
    /// blocked on one.
    fn delete(&mut self) -> TestResult
    {
        let mut result = Ok(());
        let caps = [&mut self.notification, &mut self.set];
        for cap in caps.into_iter().chain(&mut self.threads)
        {
            let gone = core::mem::take(cap);
            if gone != 0 && cap_delete(gone).is_err()
            {
                result = Err("stress::log_signal_rebind: a delete failed");
            }
        }
        result
    }
}

/// Spin for `us` microseconds.
fn spin_for(us: u64) -> TestResult
{
    let until = super::elapsed_us()?.saturating_add(us);
    while super::elapsed_us()? < until
    {
        core::hint::spin_loop();
    }
    Ok(())
}

/// Create the waiter of stack `index` on CPU 0, store it in `thread` before anything
/// else can fail, and start it.
fn start_waiter(
    ctx: &TestContext,
    index: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    thread: &mut u64,
) -> TestResult
{
    *thread = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map_err(|_| "stress::log_signal_rebind: create a waiter failed")?;
    thread_set_affinity(*thread, 0)
        .map_err(|_| "stress::log_signal_rebind: pin a waiter failed")?;
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), index) }?;
    // SAFETY: `top` tops this waiter's own stack, on which no other live
    // thread runs: stress cells run one at a time.
    unsafe { spawn::configure_and_start_thread(*thread, entry, top, arg) }
}

/// Wait on the notification once, with a timeout.
extern "C" fn timed_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `park` published before it started this thread.
    let args: Args = unsafe { spawn::child_args(arg) };
    let _ = notification_wait_timeout(args.object, args.timeout_ms);
    STALE_RAN.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}

/// Wait on the set once, with no timeout.
extern "C" fn parked_entry(arg: u64) -> !
{
    // SAFETY: as in `timed_entry`.
    let args: Args = unsafe { spawn::child_args(arg) };
    let got = if wait_set_wait(args.object) == Ok(BADGE)
    {
        1
    }
    else
    {
        2
    };
    PARKED_GOT.store(got, Ordering::Release);
    thread_exit()
}

/// Store to the unmapped `va`, a fault that kills the thread and that the kernel
/// reports.
extern "C" fn fault_entry(va: u64) -> !
{
    // SAFETY: deliberately faulting: `va` is unmapped, so the store raises a page fault,
    // which the kernel answers by terminating this thread.
    unsafe { (va as *mut u64).write_volatile(0) };
    thread_exit()
}
