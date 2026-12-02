// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/memory_zero_stop.rs

//! Integration: a `SYS_THREAD_STOP` of a thread inside a long
//! `SYS_MEMORY_ZERO` ends the call at the next batch, returning the pages
//! zeroed so far, and the call's return deschedules the stopped thread before
//! it runs in user mode again (core/kernel/docs/syscalls.md
//! § `SYS_MEMORY_ZERO` (79), § `SYS_THREAD_STOP` (20)).
//!
//! A zeroer pinned to [`TARGET_CPU`] runs the zeroing loop
//! ([`crate::zero_loop`]). A stopper pinned to [`STOP_CPU`] waits for a
//! call after the loop's first to be under way, stops the zeroer, and records
//! the calls recorded once the stop has returned, that is once the zeroer has
//! left its CPU. The harness then ends the loop and restarts the zeroer,
//! which records the call it was in, if any, and exits.
//!
//! The zeroer is inside a call almost all of the time, so the stop finds it
//! there however long the host holds the stopper's vCPU before the stop
//! lands. The call it was in returned to user mode only after the restart
//! when the zeroer recorded exactly one call after the stop. An attempt is
//! conclusive when that call returned a count short of the piece: it passes
//! when the count is at a batch boundary, with the batches below it zeroed
//! and the rest intact.
//!
//! An attempt is inconclusive, and made again, up to [`ATTEMPT_LIMIT`]
//! attempts, when the stop marked the zeroer during its call's last batch, so
//! the call ended whole, or found it in user mode and a tick took it off its
//! CPU before its next call stored a batch. The first is one batch of the
//! call's 512. The second needs the stop to land in the pattern writes, which
//! store two words of each batch where the call stores all of its 64 KiB, and
//! a tick to follow it there. A slower accelerator or a loaded host stretches
//! the loop as a whole, or holds a vCPU at a point of it that its share of the
//! loop's time chooses, so neither share depends on the cell that runs the
//! case (TCG, KVM, and KVM on CET shadow stacks; both architectures): most
//! attempts are conclusive, and [`ATTEMPT_LIMIT`] inconclusive attempts in a
//! row do not happen while the kernel is right. A kernel that runs the call to
//! its end whatever stops its caller returns the whole piece every time, and
//! one whose return from a store that ended for the stop does not deschedule
//! the caller lets the zeroer record that call, and run on, in user mode
//! before the stop completes, so no attempt is conclusive and the case fails.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_info, mem_map, mem_unmap_reclaim,
    memory_merge, memory_split, notification_send, notification_wait_timeout, system_info,
    thread_exit, thread_start, thread_stop,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE, RIGHTS_MEM_MAP_RW, RIGHTS_THREAD_CONTROL,
    SystemInfoType,
};

use crate::zero_loop::{BATCH_PAGES, PIECE_PAGES, ZeroLoop};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Level of the stopper: an RT level above [`ZEROER_PRIORITY`] and below the
/// harness's `INIT_PRIORITY` (30).
const STOPPER_PRIORITY: u8 = 26;
/// Level of the zeroer, an RT level.
const ZEROER_PRIORITY: u8 = 22;
/// The CPU of the zeroer.
const TARGET_CPU: u32 = 1;
/// The CPU of the stopper.
const STOP_CPU: u32 = 0;
/// The scratch VA the piece is mapped at (crate docs § Scratch VAs).
const PIECE_VA: u64 = 0x1_7800_0000;
/// Attempts made at most before the case fails for want of a conclusive one.
const ATTEMPT_LIMIT: u32 = 16;
/// The stopper's wait for a call after the loop's first to be under way
/// (ms), applied through [`crate::scaled_bound`]: far past two calls of the
/// whole piece.
const UNDER_WAY_TIMEOUT_MS: u64 = 10_000;
/// 5 s windows the harness waits, at most, for a report.
const REPORT_WINDOWS: u32 = 12;

/// `done` bits.
const ZEROER_DONE: u64 = 1 << 0;
/// The stop returned, and [`STOP_CALLS`] holds the calls recorded then.
const STOPPED: u64 = 1 << 1;
/// The stop was refused.
const STOP_REFUSED: u64 = 1 << 2;
/// No call after the loop's first was under way in time.
const STOP_TIMED_OUT: u64 = 1 << 3;
const STOP_BITS: u64 = STOPPED | STOP_REFUSED | STOP_TIMED_OUT;

/// The zeroer's loop over the piece.
static LOOP: ZeroLoop = ZeroLoop::new(PIECE_VA);
/// The calls of [`LOOP`] recorded once the stop returned.
static STOP_CALLS: AtomicU64 = AtomicU64::new(0);

/// The caps a child holds, in its own `CSpace`, and its deadline.
#[derive(Clone, Copy)]
struct Args
{
    /// The piece (the zeroer), or the zeroer's thread (the stopper).
    cap: u64,
    /// `done` (notify).
    done: u64,
    /// The stopper's wait for a call after the loop's first (ms).
    timeout_ms: u64,
}

const NO_ARGS: Args = Args {
    cap: 0,
    done: 0,
    timeout_ms: 0,
};

/// One entry per child: the zeroer, the stopper.
static ARGS: spawn::ArgBlock<Args, 2> = spawn::ArgBlock::new(NO_ARGS);

/// Stacks, indexed as [`ARGS`].
static mut STACKS: [ChildStack; 2] = [const { ChildStack::ZERO }; 2];

/// Stopper: wait for a call after the loop's first to be under way, stop the
/// zeroer, and record the calls recorded once the stop has returned.
extern "C" fn stopper(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    let deadline = crate::elapsed_us().saturating_add(a.timeout_ms.saturating_mul(1000));
    let mut patterned = false;
    let outcome = loop
    {
        // SAFETY: the piece is mapped at PIECE_VA for the attempt, and no
        // reference covers it.
        if unsafe { LOOP.later_call_under_way(&mut patterned) }
        {
            break if thread_stop(a.cap).is_ok()
            {
                // The stop has returned, so the zeroer is off its CPU and
                // records nothing until its restart.
                STOP_CALLS.store(LOOP.calls(), Ordering::Relaxed);
                STOPPED
            }
            else
            {
                STOP_REFUSED
            };
        }
        if crate::elapsed_us() > deadline
        {
            break STOP_TIMED_OUT;
        }
        core::hint::spin_loop();
    };
    notification_send(a.done, outcome).ok();
    thread_exit();
}

/// Zeroer: run the zeroing loop until the harness ends it, then report.
extern "C" fn zeroer(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    // SAFETY: the piece's only mapping is the scratch one at PIECE_VA, which
    // no reference covers, and only the zeroer writes it while it runs.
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
        .map_err(|_| "memory_zero_stop: spawn::new_child_at failed")?;
    let cap = cap_copy(cap, child.cs, rights).map_err(|_| "memory_zero_stop: cap_copy failed")?;
    let done = cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "memory_zero_stop: cap_copy (done) failed")?;
    // SAFETY: index < 2, and no child reads the entry: each runs once, after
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
        .map_err(|_| "memory_zero_stop: configure_and_start_pinned failed")?;
    Ok(child)
}

/// Wait on `done` until a bit of `group` is among the bits seen, at most
/// [`REPORT_WINDOWS`] 5 s windows; the bits seen.
fn await_group(done: u64, mut seen: u64, group: u64) -> u64
{
    for _ in 0..REPORT_WINDOWS
    {
        if seen & group != 0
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
    /// The stop ended the call at a batch and the zeroer left in the call.
    Passed,
    /// The attempt tells nothing about the kernel: try again.
    Inconclusive,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("ktest: memory_zero_stop SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "memory_zero_stop: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("ktest: memory_zero_stop SKIP (needs 2 CPUs)");
        return Ok(());
    }

    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "memory_zero_stop: cap_info(memory_base, SIZE) failed")?;
    let keep = size
        .checked_sub(PIECE_PAGES * PAGE_SIZE)
        .ok_or("memory_zero_stop: memory_base is smaller than the piece")?;
    let piece = memory_split(ctx.memory_base, keep)
        .map_err(|_| "memory_zero_stop: split the piece off memory_base failed")?;
    let outcome = with_piece(ctx, piece);
    memory_merge(ctx.memory_base, piece)
        .map_err(|_| "memory_zero_stop: merge the piece back failed")?;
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
    .map_err(|_| "memory_zero_stop: map the piece failed")?;
    let outcome = attempts(ctx, piece);
    // The reclaiming unmap returns the page tables the map drew from ktest's
    // page pool, which later tests' maps draw on.
    // SAFETY: the span is the scratch mapping above; every child that read it
    // has been reaped.
    unsafe { mem_unmap_reclaim(ctx.aspace_cap, PIECE_VA, PIECE_PAGES) }
        .map_err(|_| "memory_zero_stop: unmap the piece failed")?;
    outcome
}

/// Make attempts until one is conclusive, at most [`ATTEMPT_LIMIT`].
fn attempts(ctx: &TestContext, piece: u64) -> TestResult
{
    for _ in 0..ATTEMPT_LIMIT
    {
        if let Attempt::Passed = attempt(ctx, piece)?
        {
            return Ok(());
        }
        crate::log("ktest: memory_zero_stop attempt inconclusive");
    }
    Err("memory_zero_stop: no attempt of ATTEMPT_LIMIT was conclusive")
}

/// One attempt: start the children, let the stop report, end the zeroer's
/// loop, restart it, and judge.
fn attempt(ctx: &TestContext, piece: u64) -> Result<Attempt, &'static str>
{
    LOOP.reset();
    STOP_CALLS.store(0, Ordering::Relaxed);
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "memory_zero_stop: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let zeroer = start_child(
            ctx,
            0,
            ZEROER_PRIORITY,
            zeroer,
            (piece, RIGHTS_MEM_MAP_RW),
            done,
            TARGET_CPU,
        )?;
        let stopper = start_child(
            ctx,
            1,
            STOPPER_PRIORITY,
            stopper,
            (zeroer.th, RIGHTS_THREAD_CONTROL),
            done,
            STOP_CPU,
        )?;
        let mut bits = await_group(done, 0, STOP_BITS);
        // The zeroer ends its loop at its next test of it: a zeroer the stop
        // holds once restarted, one the stop missed at once.
        LOOP.quit();
        // A zeroer the stop held goes on to its report; one that was not
        // stopped refuses the start.
        thread_start(zeroer.th).ok();
        bits = await_group(done, bits, ZEROER_DONE);
        drop(stopper);
        drop(zeroer);
        judge(bits)
    })();
    cap_delete(done).ok();
    outcome
}

/// Judge an attempt from its children's `bits`, the calls recorded, the
/// zeroer's last count and the piece's batches.
fn judge(bits: u64) -> Result<Attempt, &'static str>
{
    if bits & ZEROER_DONE == 0 || bits & STOP_BITS == 0
    {
        crate::log_u64("memory_zero_stop: bits=", bits);
        return Err("memory_zero_stop: the children did not report");
    }
    if bits & STOP_TIMED_OUT != 0
    {
        return Err("memory_zero_stop: no second call of the zeroer got under way");
    }
    if bits & STOP_REFUSED != 0
    {
        return Err("memory_zero_stop: the stop of the running zeroer was refused");
    }
    let count = LOOP.count();
    if count == u64::MAX || count == 0
    {
        return Err("memory_zero_stop: the zeroer's call failed");
    }
    let calls = LOOP.calls();
    let stop_calls = STOP_CALLS.load(Ordering::Relaxed);
    // The stop took the zeroer off its CPU in user mode, and once restarted
    // it ended its loop before another call.
    if calls == stop_calls
    {
        return Ok(Attempt::Inconclusive);
    }
    if calls != stop_calls.saturating_add(1)
    {
        crate::log_u64(
            "memory_zero_stop: calls after the stop=",
            calls.saturating_sub(stop_calls),
        );
        return Err("memory_zero_stop: the zeroer made calls while stopped");
    }
    // The stop marked the zeroer during its call's last batch, which ends the
    // call whole, or took it off its CPU in user mode between that call's
    // return and its record.
    if count >= PIECE_PAGES
    {
        return Ok(Attempt::Inconclusive);
    }
    crate::log_u64("memory_zero_stop: count=", count);
    if !count.is_multiple_of(BATCH_PAGES)
    {
        return Err("memory_zero_stop: the call stopped inside a batch");
    }
    // SAFETY: the piece is mapped at PIECE_VA, which no reference covers, and
    // every child has been reaped.
    if let Err(batch) = unsafe { LOOP.check_prefix(count) }
    {
        crate::log_u64("memory_zero_stop: batch=", batch);
        return Err("memory_zero_stop: the batches zeroed are not the count's prefix");
    }
    Ok(Attempt::Passed)
}
