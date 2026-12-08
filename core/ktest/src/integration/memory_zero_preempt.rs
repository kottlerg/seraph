// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/memory_zero_preempt.rs

//! Integration: a `SYS_MEMORY_ZERO` stops at the batch after the wake of a
//! thread that outranks its caller, returning the pages zeroed so far, and
//! the woken thread runs before the caller resumes; and it stops at the batch
//! after its caller's slice expires with a thread of the caller's own run queue
//! queued on its CPU, which then runs before the caller resumes
//! (core/kernel/docs/syscalls.md § `SYS_MEMORY_ZERO` (79);
//! core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points).
//!
//! The case runs twice: with the waiter at [`WAITER_PRIORITY`], above the
//! zeroer, and with the waiter at the zeroer's own [`ZEROER_PRIORITY`]. A
//! zeroer and a waiter are pinned to [`TARGET_CPU`]; the waiter, started
//! first, blocks on `wake`.
//! The zeroer runs the zeroing loop ([`crate::zero_loop`]). A signaller
//! pinned to [`SIGNAL_CPU`] waits for a call after the loop's first to be
//! under way and signals `wake`. The waiter records the calls recorded when
//! it runs, ends the loop, and exits; the zeroer then records the call it was
//! in, if any, and exits.
//!
//! The zeroer is inside a call almost all of the time, so the wake finds it
//! there however long the host holds the signaller's vCPU before the wake
//! lands. The call it was in returned to user mode only after the waiter ran
//! when the zeroer recorded exactly one call after the waiter's record. An
//! attempt is conclusive when that call returned a count short of the piece:
//! it passes when the count is at a batch boundary, with the batches below it
//! zeroed and the rest intact.
//!
//! A waiter of the zeroer's own level does not run at its wake: it is linked
//! on the zeroer's run queue while the zeroer runs, and runs when the zeroer's
//! slice expires, at most one slice later. The tick of that expiry lands inside a call almost always,
//! where it cannot switch, and owes the CPU to the waiter, so the call stops
//! at its next batch and its return links the zeroer behind the waiter; its
//! landing stands in for the wake's below.
//!
//! An attempt is inconclusive, and made again, up to [`ATTEMPT_LIMIT`]
//! attempts, when the wake (or, at the zeroer's level, the expiry) landed
//! during the call's last batch, so the call ended whole, or found the zeroer
//! in user mode, in its pattern writes, where the waiter runs at once. The first is one batch of the call's 512;
//! the second is the pattern writes' share of the loop, which store two
//! words of each batch where the call stores all of its 64 KiB. A slower
//! accelerator or a loaded host stretches the loop as a whole, or holds a
//! vCPU at a point of it that its share of the loop's time chooses, so
//! neither share depends on the cell that runs the case (TCG, KVM, and KVM on
//! CET shadow stacks; both architectures): most attempts are conclusive, and
//! [`ATTEMPT_LIMIT`] inconclusive attempts in a row do not happen while the
//! kernel is right. A kernel that runs the call to its end whatever outranks
//! it, or whatever thread of its queue its expired slice leaves waiting,
//! returns the whole piece every time, and one that lets the caller of a
//! call that ended for the wake back into user mode before the waiter runs
//! lets the zeroer record that call first, so no attempt is conclusive and
//! the case fails.
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise).

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_info, mem_map, mem_unmap, memory_merge,
    memory_split, notification_send, notification_wait, notification_wait_timeout, system_info,
    thread_exit,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE, RIGHTS_MEM_MAP_RW, SystemInfoType,
};

use crate::zero_loop::{BATCH_PAGES, PIECE_PAGES, ZeroLoop};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Level of the signaller, and of the waiter of the first run: an RT level
/// above [`ZEROER_PRIORITY`] and below the harness's `INIT_PRIORITY` (30).
const WAITER_PRIORITY: u8 = 26;
/// Level of the zeroer, an RT level, so only a higher RT level outranks it.
const ZEROER_PRIORITY: u8 = 22;
/// The CPU of the zeroer and the waiter.
const TARGET_CPU: u32 = 1;
/// The CPU of the signaller.
const SIGNAL_CPU: u32 = 0;
/// The scratch VA the piece is mapped at (crate docs § Scratch VAs).
const PIECE_VA: u64 = 0x1_7400_0000;
/// Attempts made at most before the case fails for want of a conclusive one.
const ATTEMPT_LIMIT: u32 = 16;
/// The signaller's wait for a call after the loop's first to be under way
/// (ms), applied through [`crate::scaled_bound`]: far past two calls of the
/// whole piece.
const UNDER_WAY_TIMEOUT_MS: u64 = 10_000;
/// 5 s windows the harness waits, at most, for an attempt's children.
const REPORT_WINDOWS: u32 = 12;

/// `done` bits.
const ZEROER_DONE: u64 = 1 << 0;
/// The waiter ran, and [`WAITER_CALLS`] holds the calls recorded then.
const WAITER_RAN: u64 = 1 << 1;
/// The signaller signalled `wake`.
const SIGNALLED: u64 = 1 << 2;
/// No call after the loop's first was under way in time.
const SIGNAL_TIMED_OUT: u64 = 1 << 3;
const SIGNAL_BITS: u64 = SIGNALLED | SIGNAL_TIMED_OUT;

/// The zeroer's loop over the piece.
static LOOP: ZeroLoop = ZeroLoop::new(PIECE_VA);
/// The calls of [`LOOP`] recorded when the waiter ran.
static WAITER_CALLS: AtomicU64 = AtomicU64::new(0);

/// The caps a child holds, in its own `CSpace`, and its deadline.
#[derive(Clone, Copy)]
struct Args
{
    /// The piece (the zeroer), or `wake` (the waiter and the signaller).
    cap: u64,
    /// `done` (notify).
    done: u64,
    /// The signaller's wait for a call after the loop's first (ms).
    timeout_ms: u64,
}

const NO_ARGS: Args = Args {
    cap: 0,
    done: 0,
    timeout_ms: 0,
};

/// One entry per child: the waiter, the signaller, the zeroer.
static ARGS: spawn::ArgBlock<Args, 3> = spawn::ArgBlock::new(NO_ARGS);

/// Stacks, indexed as [`ARGS`].
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];

/// Waiter: block on `wake`, record the calls recorded, end the loop.
extern "C" fn waiter(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    notification_wait(a.cap).ok();
    // The zeroer shares this CPU and is outranked, or linked behind the
    // waiter at its level, so it records nothing until the waiter has exited.
    WAITER_CALLS.store(LOOP.calls(), Ordering::Relaxed);
    LOOP.quit();
    notification_send(a.done, WAITER_RAN).ok();
    thread_exit();
}

/// Signaller: wait for a call after the loop's first to be under way, and
/// signal `wake`.
extern "C" fn signaller(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    let deadline = crate::elapsed_us().saturating_add(a.timeout_ms.saturating_mul(1000));
    let outcome = loop
    {
        if LOOP.later_call_under_way()
        {
            notification_send(a.cap, 1).ok();
            break SIGNALLED;
        }
        if crate::elapsed_us() > deadline
        {
            break SIGNAL_TIMED_OUT;
        }
        core::hint::spin_loop();
    };
    notification_send(a.done, outcome).ok();
    thread_exit();
}

/// Zeroer: run the zeroing loop until the waiter ends it, then report.
extern "C" fn zeroer(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    // SAFETY: the piece's only mapping is the scratch one at PIECE_VA, which
    // no reference covers, and only the zeroer accesses it while it runs.
    unsafe { LOOP.run(a.cap) };
    notification_send(a.done, ZEROER_DONE).ok();
    thread_exit();
}

/// Spawn a child at `priority` holding `cap` with `rights` and `done`,
/// publish its arguments in entry `index`, and start it on `cpu`.
fn start_child(
    ctx: &TestContext,
    index: usize,
    priority: u8,
    entry: extern "C" fn(u64) -> !,
    (cap, rights): (u64, u64),
    done: u64,
    cpu: u32,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let child = spawn::new_child_at(ctx, ctx.sched_control_cap, priority)
        .map_err(|_| "memory_zero_preempt: spawn::new_child_at failed")?;
    let cap =
        cap_copy(cap, child.cs, rights).map_err(|_| "memory_zero_preempt: cap_copy failed")?;
    let done = cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "memory_zero_preempt: cap_copy (done) failed")?;
    // SAFETY: index < 3, and no child reads the entry: each runs once, after
    // its publish, and is reaped before the next attempt publishes again.
    let arg = unsafe {
        ARGS.publish(
            index,
            Args {
                cap,
                done,
                timeout_ms: crate::scaled_bound(UNDER_WAY_TIMEOUT_MS),
            },
        )
    };
    // SAFETY: `STACKS` is a static array of stacks, reached only through
    // `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), index) }?;
    // SAFETY: the stack is this child's own `ChildStack`, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(&child, entry, stack, arg, cpu) }
        .map_err(|_| "memory_zero_preempt: configure_and_start_pinned failed")?;
    Ok(child)
}

/// Wait on `done` until each mask of `groups` has a bit among the bits seen,
/// at most [`REPORT_WINDOWS`] 5 s windows; the bits seen.
fn await_groups(done: u64, mut seen: u64, groups: &[u64]) -> u64
{
    for _ in 0..REPORT_WINDOWS
    {
        if groups.iter().all(|&group| seen & group != 0)
        {
            break;
        }
        seen |= notification_wait_timeout(done, 5_000).unwrap_or(0);
    }
    seen
}

/// What one attempt showed.
enum Attempt
{
    /// The call stopped at a batch after the wake and the waiter ran first.
    Passed,
    /// The attempt tells nothing about the kernel: try again.
    Inconclusive,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    crate::log("memory_zero_preempt: starting");
    if ctx.sched_control_cap == 0
    {
        crate::log("memory_zero_preempt SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "memory_zero_preempt: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("memory_zero_preempt SKIP (needs 2 CPUs)");
        return Ok(());
    }

    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "memory_zero_preempt: cap_info(memory_base, SIZE) failed")?;
    let keep = size
        .checked_sub(PIECE_PAGES * PAGE_SIZE)
        .ok_or("memory_zero_preempt: memory_base is smaller than the piece")?;
    let piece = memory_split(ctx.memory_base, keep)
        .map_err(|_| "memory_zero_preempt: split the piece off memory_base failed")?;
    let outcome = with_piece(ctx, piece);
    memory_merge(ctx.memory_base, piece)
        .map_err(|_| "memory_zero_preempt: merge the piece back failed")?;
    outcome
}

/// Map `piece`, make the attempts, and unmap it.
fn with_piece(ctx: &TestContext, piece: u64) -> TestResult
{
    // SAFETY: PIECE_VA is a scratch VA (crate docs § Scratch VAs), so the span
    // holds no Rust object or IPC page of ktest.
    unsafe {
        mem_map(
            piece,
            ctx.aspace_cap,
            PIECE_VA,
            0,
            PIECE_PAGES,
            MAP_WRITABLE,
        )
    }
    .map_err(|_| "memory_zero_preempt: map the piece failed")?;
    let outcome =
        attempts(ctx, piece, WAITER_PRIORITY).and_then(|()| attempts(ctx, piece, ZEROER_PRIORITY));
    // SAFETY: the span is the scratch mapping above; every child that read it
    // has been reaped.
    unsafe { mem_unmap(ctx.aspace_cap, PIECE_VA, PIECE_PAGES) }
        .map_err(|_| "memory_zero_preempt: unmap the piece failed")?;
    outcome
}

/// Make attempts with the waiter at `waiter_priority` until one is
/// conclusive, at most [`ATTEMPT_LIMIT`].
fn attempts(ctx: &TestContext, piece: u64, waiter_priority: u8) -> TestResult
{
    crate::log_u64(
        "memory_zero_preempt: waiter priority=",
        u64::from(waiter_priority),
    );
    for _ in 0..ATTEMPT_LIMIT
    {
        if let Attempt::Passed = attempt(ctx, piece, waiter_priority)?
        {
            return Ok(());
        }
        crate::log("memory_zero_preempt attempt inconclusive");
    }
    Err("memory_zero_preempt: no attempt of ATTEMPT_LIMIT was conclusive")
}

/// One attempt with the waiter at `waiter_priority`: start the children,
/// let the waiter end the loop, and judge.
fn attempt(ctx: &TestContext, piece: u64, waiter_priority: u8) -> Result<Attempt, &'static str>
{
    LOOP.reset();
    WAITER_CALLS.store(0, Ordering::Relaxed);
    let wake = cap_create_notification(ctx.memory_base)
        .map_err(|_| "memory_zero_preempt: cap_create_notification (wake) failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "memory_zero_preempt: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let wait = (wake, syscall_abi::RIGHTS_NTF_WAIT);
        let notify = (wake, syscall_abi::RIGHTS_NTF_NOTIFY);
        // Started first on the zeroer's CPU, at a level the zeroer does not
        // outrank, the waiter blocks on `wake` before the zeroer runs.
        let waiter = start_child(ctx, 0, waiter_priority, waiter, wait, done, TARGET_CPU)?;
        let signaller = start_child(ctx, 1, WAITER_PRIORITY, signaller, notify, done, SIGNAL_CPU)?;
        let zeroer = start_child(
            ctx,
            2,
            ZEROER_PRIORITY,
            zeroer,
            (piece, RIGHTS_MEM_MAP_RW),
            done,
            TARGET_CPU,
        )?;
        let mut bits = await_groups(done, 0, &[SIGNAL_BITS]);
        if bits & SIGNALLED == 0
        {
            // A signaller that timed out never woke the waiter, which ends
            // the loop.
            notification_send(wake, 1).ok();
        }
        bits = await_groups(done, bits, &[SIGNAL_BITS, WAITER_RAN, ZEROER_DONE]);
        drop(zeroer);
        drop(signaller);
        drop(waiter);
        judge(bits)
    })();
    cap_delete(wake).ok();
    cap_delete(done).ok();
    outcome
}

/// Judge an attempt from its children's `bits`, the calls recorded, the
/// zeroer's last count and the piece's batches.
fn judge(bits: u64) -> Result<Attempt, &'static str>
{
    if bits & ZEROER_DONE == 0 || bits & SIGNAL_BITS == 0 || bits & WAITER_RAN == 0
    {
        crate::log_u64("memory_zero_preempt: bits=", bits);
        return Err("memory_zero_preempt: the children did not report");
    }
    if bits & SIGNAL_TIMED_OUT != 0
    {
        return Err("memory_zero_preempt: no second call of the zeroer got under way");
    }
    let count = LOOP.count();
    if count == u64::MAX || count == 0
    {
        return Err("memory_zero_preempt: the zeroer's call failed");
    }
    let calls = LOOP.calls();
    let waiter_calls = WAITER_CALLS.load(Ordering::Relaxed);
    // The wake found the zeroer in user mode, and the waiter ended the loop
    // before its next call.
    if calls == waiter_calls
    {
        return Ok(Attempt::Inconclusive);
    }
    if calls != waiter_calls.saturating_add(1)
    {
        crate::log_u64(
            "memory_zero_preempt: calls after the waiter=",
            calls.saturating_sub(waiter_calls),
        );
        return Err("memory_zero_preempt: the zeroer made calls after the waiter ended its loop");
    }
    // The wake landed during the call's last batch, which ends the call
    // whole, or found the zeroer in user mode between that call's return and
    // its record.
    if count >= PIECE_PAGES
    {
        return Ok(Attempt::Inconclusive);
    }
    crate::log_u64("memory_zero_preempt: count=", count);
    if !count.is_multiple_of(BATCH_PAGES)
    {
        return Err("memory_zero_preempt: the call stopped inside a batch");
    }
    // SAFETY: the piece is mapped at PIECE_VA, which no reference covers, and
    // every child has been reaped.
    if let Err(batch) = unsafe { LOOP.check_prefix(count) }
    {
        crate::log_u64("memory_zero_preempt: batch=", batch);
        return Err("memory_zero_preempt: the batches zeroed are not the count's prefix");
    }
    Ok(Attempt::Passed)
}
