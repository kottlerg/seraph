// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/memory_zero_stop.rs

//! Integration: a `SYS_THREAD_STOP` of a thread inside a long
//! `SYS_MEMORY_ZERO` ends the call at the next batch, returning the pages
//! zeroed so far, and the call's return deschedules the stopped thread before
//! it runs in user mode again (core/kernel/docs/syscalls.md
//! § `SYS_MEMORY_ZERO` (79), § `SYS_THREAD_STOP` (20)).
//!
//! A zeroer pinned to [`TARGET_CPU`] zeroes all [`PIECE_PAGES`] pages of a
//! piece in one call, which it starts once the stopper runs. A stopper pinned
//! to [`STOP_CPU`] spins until the piece's first page reads zero, so the call
//! is under way, reads the first page of the second-last batch, and stops the
//! zeroer. `SYS_THREAD_STOP` returns once the zeroer has left its CPU; the
//! stopper then records whether the zeroer's call had returned to user mode.
//! The harness restarts the zeroer, which records its count and exits.
//!
//! An attempt is conclusive when the late page still held the pattern, so the
//! stop was issued with at least two batches left, and the stop completed
//! with the zeroer's call not yet back in user mode. A conclusive attempt
//! passes when the call returned a count short of the piece, at a batch
//! boundary, with exactly that prefix zeroed and the rest intact. A kernel
//! that runs the call to its end whatever stops its caller returns the whole
//! piece and fails. An attempt in which the stop came too late, or the call
//! was back in user mode first, is inconclusive and is made again, up to
//! [`ATTEMPT_LIMIT`] attempts: a call can end for another reason (a
//! preemption) just before the stop reaches it, and a thread the stop finds
//! in user mode runs on until its next tick. A kernel whose return from a
//! store that ended for the stop does not deschedule the caller lets every
//! zeroer back into user mode first, so no attempt is conclusive and the case
//! fails.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_info, mem_map, mem_unmap_reclaim,
    memory_merge, memory_split, memory_zero, notification_send, notification_wait_timeout,
    system_info, thread_exit, thread_start, thread_stop,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE, RIGHTS_MEM_MAP_RW, RIGHTS_THREAD_CONTROL,
    SystemInfoType,
};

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
/// Pages of the piece the zeroer zeroes: 32 MiB, 512 batches of 16 pages.
const PIECE_PAGES: u64 = 8192;
/// Pages of one batch of `SYS_MEMORY_ZERO` (core/kernel/docs/syscalls.md).
const BATCH_PAGES: u64 = 16;
/// The page the stopper reads before its stop: the first of the second-last
/// batch.
const LATE_PAGE: u64 = PIECE_PAGES - 2 * BATCH_PAGES;
/// The scratch VA the piece is mapped at (crate docs § Scratch VAs).
const PIECE_VA: u64 = 0x1_7800_0000;
/// The word the first and last word of every page hold before a zero.
const PATTERN: u64 = 0x5A5A_A5A5_3C3C_C3C3;
/// Attempts made at most before the case fails for want of a conclusive one.
const ATTEMPT_LIMIT: u32 = 16;
/// The stopper's wait for the first page to read zero (ms), applied through
/// [`crate::scaled_bound`]: far past the first batch of a call that started.
const FIRST_PAGE_TIMEOUT_MS: u64 = 10_000;
/// 5 s windows the harness waits, at most, for a report.
const REPORT_WINDOWS: u32 = 12;

/// `done` bits.
const ZEROER_DONE: u64 = 1 << 0;
/// The stop returned with the zeroer's call not yet back in user mode.
const STOPPED_IN_CALL: u64 = 1 << 1;
/// The stop returned after the zeroer's call had returned to user mode.
const STOPPED_AFTER_RETURN: u64 = 1 << 2;
/// The stop was issued with fewer than two batches left, or after the call
/// had returned, or the stop was refused.
const STOP_INCONCLUSIVE: u64 = 1 << 3;
/// The first page never read zero.
const STOP_TIMED_OUT: u64 = 1 << 4;
const STOP_BITS: u64 = STOPPED_IN_CALL | STOPPED_AFTER_RETURN | STOP_INCONCLUSIVE | STOP_TIMED_OUT;

/// Set by the stopper once it runs: the zeroer starts its call only then, so
/// the stopper watches the call from its first batch.
static GO: AtomicU32 = AtomicU32::new(0);
/// Set by the zeroer once its call has returned.
static RETURNED: AtomicU32 = AtomicU32::new(0);
/// The zeroer's count, or `u64::MAX` on an error.
static COUNT: AtomicU64 = AtomicU64::new(0);

/// The caps a child holds, in its own `CSpace`, and its deadline.
#[derive(Clone, Copy)]
struct Args
{
    /// The piece (the zeroer), or the zeroer's thread (the stopper).
    cap: u64,
    /// `done` (notify).
    done: u64,
    /// The stopper's wait for the first page (ms).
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

/// The first word of page `page` of the piece's mapping.
fn first_word(page: u64) -> *mut u64
{
    // Bounded: `page` < PIECE_PAGES, so the address lies in the mapping.
    PIECE_VA.wrapping_add(page.wrapping_mul(PAGE_SIZE)) as *mut u64
}

/// The last word of page `page` of the piece's mapping.
fn last_word(page: u64) -> *mut u64
{
    // Bounded: `page` < PIECE_PAGES, so the address lies in the mapping.
    PIECE_VA
        .wrapping_add(page.wrapping_mul(PAGE_SIZE))
        .wrapping_add(PAGE_SIZE - 8) as *mut u64
}

/// Stopper: wait for the first page to read zero, stop the zeroer, and report
/// whether its call had returned to user mode when the stop completed.
extern "C" fn stopper(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    GO.store(1, Ordering::Release);
    let deadline = crate::elapsed_us().saturating_add(a.timeout_ms.saturating_mul(1000));
    let outcome = loop
    {
        // SAFETY: the piece is mapped at PIECE_VA for the attempt, and no
        // reference covers it. A word the zero is writing may read torn,
        // which is neither zero nor the pattern.
        let first = unsafe { first_word(0).read_volatile() };
        if first == 0
        {
            // SAFETY: as above.
            let late = unsafe { first_word(LATE_PAGE).read_volatile() };
            let returned = RETURNED.load(Ordering::Acquire) != 0;
            let stopped = thread_stop(a.cap).is_ok();
            break if late != PATTERN || returned || !stopped
            {
                STOP_INCONCLUSIVE
            }
            else if RETURNED.load(Ordering::Acquire) == 0
            {
                STOPPED_IN_CALL
            }
            else
            {
                STOPPED_AFTER_RETURN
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

/// Zeroer: once the stopper runs, zero the whole piece in one call, record
/// the count, report.
extern "C" fn zeroer(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    // Alone on its CPU, the zeroer waits for the stopper by spinning.
    while GO.load(Ordering::Acquire) == 0
    {
        core::hint::spin_loop();
    }
    // SAFETY: the piece's only mapping is the scratch one at PIECE_VA, which
    // no reference covers; the stopper's are volatile reads.
    let count = unsafe { memory_zero(a.cap, 0, PIECE_PAGES) }.unwrap_or(u64::MAX);
    COUNT.store(count, Ordering::Relaxed);
    RETURNED.store(1, Ordering::Release);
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
                timeout_ms: crate::scaled_bound(FIRST_PAGE_TIMEOUT_MS),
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

/// One attempt on a freshly patterned piece.
fn attempt(ctx: &TestContext, piece: u64) -> Result<Attempt, &'static str>
{
    for page in 0..PIECE_PAGES
    {
        // SAFETY: the piece is mapped at PIECE_VA, which no reference covers.
        unsafe { first_word(page).write_volatile(PATTERN) };
        // SAFETY: as above.
        unsafe { last_word(page).write_volatile(PATTERN) };
    }
    GO.store(0, Ordering::Relaxed);
    RETURNED.store(0, Ordering::Relaxed);
    COUNT.store(0, Ordering::Relaxed);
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

/// Judge an attempt from its children's `bits`, the zeroer's count and the
/// piece's pages.
fn judge(bits: u64) -> Result<Attempt, &'static str>
{
    if bits & ZEROER_DONE == 0 || bits & STOP_BITS == 0
    {
        crate::log_u64("memory_zero_stop: bits=", bits);
        return Err("memory_zero_stop: the children did not report");
    }
    let count = COUNT.load(Ordering::Relaxed);
    if count == u64::MAX || count == 0
    {
        return Err("memory_zero_stop: the zeroer's call failed");
    }
    if bits & STOP_TIMED_OUT != 0
    {
        return Err("memory_zero_stop: the piece's first page never read zero");
    }
    // A call that returned to user mode before the stop completed ended for
    // another reason (a preemption, say) before the stop reached it, and its
    // caller ran on until its next tick, as a thread the stop found in user
    // mode does.
    if bits & (STOP_INCONCLUSIVE | STOPPED_AFTER_RETURN) != 0
    {
        return Ok(Attempt::Inconclusive);
    }
    crate::log_u64("memory_zero_stop: count=", count);
    if count >= PIECE_PAGES
    {
        return Err("memory_zero_stop: the call ran to its end past a stop of its caller");
    }
    if !count.is_multiple_of(BATCH_PAGES)
    {
        return Err("memory_zero_stop: the call stopped inside a batch");
    }
    for page in 0..PIECE_PAGES
    {
        let want = if page < count { 0 } else { PATTERN };
        // SAFETY: the piece is mapped at PIECE_VA, which no reference covers,
        // and every child has been reaped.
        let first = unsafe { first_word(page).read_volatile() };
        // SAFETY: as above.
        let last = unsafe { last_word(page).read_volatile() };
        if first != want || last != want
        {
            crate::log_u64("memory_zero_stop: page=", page);
            return Err("memory_zero_stop: the pages zeroed are not the count's prefix");
        }
    }
    Ok(Attempt::Passed)
}
