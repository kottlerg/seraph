// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mem_unmap_preempt.rs

//! Integration: a `SYS_MEM_UNMAP` of a long span is cut at a 2 MiB piece
//! boundary for return work that may not wait, ends as a continuation, and
//! the call goes on when its thread runs again (core/kernel/docs/syscalls.md
//! § Continued Syscalls, § `SYS_MEM_UNMAP` (17);
//! core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points).
//!
//! The case unmaps an aliased span ([`crate::alias_span`]) of an address
//! space no thread runs in, from an unmapper pinned to [`TARGET_CPU`] at
//! [`UNMAPPER_PRIORITY`], an RT level, whose slice is 10 ticks of 1 ms.
//! Every page of the span is a 4 KiB leaf the unmap clears, so the call runs
//! far past a slice. The unmapper stores `STARTED` just before the call and
//! records its result and the time it returned just after.
//!
//! A peer pinned to the unmapper's CPU at the unmapper's own level, started
//! first, blocks on `wake`. A signaller pinned to [`SIGNAL_CPU`] above both
//! waits for `STARTED` and signals `wake`. The peer does not outrank the
//! unmapper, so it runs only when the unmapper's slice expires, at most one
//! slice later; the expiry lands inside the call almost always, where it cannot
//! switch, and owes the CPU to the peer, so the call ends as a continuation at
//! its next piece and its return links the unmapper behind the peer. The peer
//! records the time it ran and reads the span's state through a thread of the
//! space that never runs ([`SpaceView`]): the call clears the span's pages in
//! order, and the unmapper, pinned to the peer's CPU, cannot run while the peer
//! reads, so the span's first and last pages place the peer's run in the call.
//! An attempt passes when the peer ran mid-call (the first page cleared, the
//! last still mapped) within [`PEER_BOUND_MS`] of the signal (four slices and a
//! margin, through [`crate::scaled_bound`]), and fails when the peer ran
//! mid-call past the bound, or after the call had cleared the span and more
//! than the bound after the signal, since the peer then waited past the bound
//! for the call's end. It is inconclusive when the peer ran before the call
//! cleared any page, or after the span was clear but within the bound: the call
//! ended inside the bound, so a peer that ran at its end tells nothing.
//!
//! An inconclusive attempt is made again with the span doubled, from
//! [`FIRST_SPAN_PAGES`] up to [`MOST_SPAN_PAGES`], and the case fails for want
//! of a conclusive attempt past that. After every attempt the span must be
//! wholly unmapped ([`AliasSpan::all_unmapped`]): the continued call re-executed
//! the rest of the span.
//!
//! Defect caught: a kernel that runs the unmap to its end with interrupts
//! masked, or without ending the call at the owed slice, runs the peer only at
//! the call's end, when the span is clear; so no attempt finds the call
//! mid-span, and the case fails, at the first attempt whose call outlasts the
//! bound or for want of a conclusive attempt; and a continuation that does not
//! re-execute the rest of the span leaves it mapped. That the call also ends at
//! a hold of its thread is `integration::memory_zero_held`'s, whose call reads
//! the same test between its batches.
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise).

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, mem_unmap, notification_send, notification_wait,
    notification_wait_timeout, system_info, thread_exit,
};
use syscall_abi::{
    PAGE_SIZE, RIGHTS_ALL, RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT, RIGHTS_THREAD_CONTROL,
    SystemInfoType,
};

use crate::alias_span::{AliasSpan, FIRST_SPAN_PAGES, MOST_SPAN_PAGES, SPAN_VA};
use crate::page_view::{self, SpaceView};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Level of the signaller: an RT level above [`UNMAPPER_PRIORITY`] and below
/// the harness's `INIT_PRIORITY` (30).
const SIGNAL_PRIORITY: u8 = 26;
/// Level of the unmapper and the peer, an RT level.
const UNMAPPER_PRIORITY: u8 = 22;
/// The CPU of the unmapper and the peer.
const TARGET_CPU: u32 = 1;
/// The CPU of the signaller.
const SIGNAL_CPU: u32 = 0;
/// The most ms the peer waits to run after the signal, applied through
/// [`crate::scaled_bound`]: four RT slices of 10 ms and a margin.
const PEER_BOUND_MS: u64 = 60;
/// The signaller's wait for the unmapper to start (ms),
/// applied through [`crate::scaled_bound`].
const STARTED_TIMEOUT_MS: u64 = 10_000;
/// 5 s windows the harness waits, at most, for an attempt's children.
const REPORT_WINDOWS: u32 = 12;

/// Entry of the peer in [`ARGS`] and [`STACKS`].
const PEER: usize = 0;
/// Entry of the signaller.
const SIGNALLER: usize = 1;
/// Entry of the unmapper.
const UNMAPPER: usize = 2;

/// `done` bits.
const UNMAPPER_DONE: u64 = 1 << 0;
/// The peer ran, and [`RUN_US`] and [`SPAN_STATE`] are set.
const PEER_RAN: u64 = 1 << 1;
/// The signaller signalled `wake`.
const SIGNALLED: u64 = 1 << 2;
/// The unmapper did not start in time.
const SIGNAL_TIMED_OUT: u64 = 1 << 3;
const SIGNAL_BITS: u64 = SIGNALLED | SIGNAL_TIMED_OUT;

/// The unmapper is about to make its call.
static STARTED: AtomicU64 = AtomicU64::new(0);
/// [`crate::elapsed_us`] just after the unmapper's call returned.
static RETURNED_US: AtomicU64 = AtomicU64::new(0);
/// The call's result: [`RESULT_OK`] or [`RESULT_ERR`], 0 until it returns.
static UNMAP_RESULT: AtomicU64 = AtomicU64::new(0);
/// [`crate::elapsed_us`] just before the signaller signalled.
static SIGNAL_US: AtomicU64 = AtomicU64::new(0);
/// [`crate::elapsed_us`] when the peer ran.
static RUN_US: AtomicU64 = AtomicU64::new(0);
/// The span's state when the peer ran: [`FIRST_MAPPED`] and [`LAST_MAPPED`].
static SPAN_STATE: AtomicU64 = AtomicU64::new(0);

/// [`SPAN_STATE`]: the span's first page was still mapped.
const FIRST_MAPPED: u64 = 1 << 0;
/// [`SPAN_STATE`]: the span's last page was still mapped.
const LAST_MAPPED: u64 = 1 << 1;
/// [`SPAN_STATE`]: a read of the span failed.
const UNREAD: u64 = 1 << 2;

/// [`UNMAP_RESULT`] of a call that returned `Ok`.
const RESULT_OK: u64 = 1;
/// [`UNMAP_RESULT`] of a call that returned an error.
const RESULT_ERR: u64 = 2;

/// The caps a child holds, in its own `CSpace`, and its parameters.
#[derive(Clone, Copy)]
struct Args
{
    /// The aspace (the unmapper), or `wake` (the peer and the signaller).
    cap: u64,
    /// The thread whose space's span the peer reads (the peer's only).
    view: u64,
    /// `done` (notify).
    done: u64,
    /// The unmapper's span (pages).
    pages: u64,
    /// The signaller's wait for `STARTED` (ms).
    timeout_ms: u64,
}

const NO_ARGS: Args = Args {
    cap: 0,
    view: 0,
    done: 0,
    pages: 0,
    timeout_ms: 0,
};

/// One entry per child: the peer, the signaller, the unmapper.
static ARGS: spawn::ArgBlock<Args, 3> = spawn::ArgBlock::new(NO_ARGS);

/// Stacks, indexed as [`ARGS`].
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];

/// Peer: block on `wake`, record the time, and whether the span's first and
/// last pages were still mapped.
extern "C" fn peer(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    notification_wait(a.cap).ok();
    RUN_US.store(crate::elapsed_us(), Ordering::Relaxed);
    let last = SPAN_VA.saturating_add(a.pages.saturating_sub(1).saturating_mul(PAGE_SIZE));
    let mut state = 0;
    for (va, mapped) in [(SPAN_VA, FIRST_MAPPED), (last, LAST_MAPPED)]
    {
        state |= match page_view::is_mapped(a.view, va)
        {
            Ok(true) => mapped,
            Ok(false) => 0,
            Err(_) => UNREAD,
        };
    }
    SPAN_STATE.store(state, Ordering::Relaxed);
    notification_send(a.done, PEER_RAN).ok();
    thread_exit();
}

/// Signaller: wait for the unmapper to start, record the time, and signal
/// `wake`.
extern "C" fn signaller(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    let outcome = if await_started(a.timeout_ms)
    {
        SIGNAL_US.store(crate::elapsed_us(), Ordering::Relaxed);
        notification_send(a.cap, 1).ok();
        SIGNALLED
    }
    else
    {
        SIGNAL_TIMED_OUT
    };
    notification_send(a.done, outcome).ok();
    thread_exit();
}

/// Spin until the unmapper has stored `STARTED`, at most `timeout_ms`.
fn await_started(timeout_ms: u64) -> bool
{
    let deadline = crate::elapsed_us().saturating_add(timeout_ms.saturating_mul(1000));
    while STARTED.load(Ordering::Acquire) == 0
    {
        if crate::elapsed_us() > deadline
        {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Unmapper: unmap the span, record the result and the time, and report.
extern "C" fn unmapper(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    STARTED.store(1, Ordering::Release);
    // SAFETY: the span lies in the case's own address space, which no thread
    // runs in, so no mapping of ktest's own changes.
    let result = unsafe { mem_unmap(a.cap, SPAN_VA, a.pages) };
    RETURNED_US.store(crate::elapsed_us(), Ordering::Relaxed);
    UNMAP_RESULT.store(
        if result.is_ok()
        {
            RESULT_OK
        }
        else
        {
            RESULT_ERR
        },
        Ordering::Relaxed,
    );
    notification_send(a.done, UNMAPPER_DONE).ok();
    thread_exit();
}

/// Where a child runs: its entry in [`ARGS`] and [`STACKS`], its level, its
/// code and its CPU.
#[derive(Clone, Copy)]
struct Placement
{
    index: usize,
    priority: u8,
    entry: extern "C" fn(u64) -> !,
    cpu: u32,
}

/// Spawn a child as `at` places it, holding `cap` with `rights`, `done`, and
/// `view`, a thread whose space it reads, when given; publish its arguments
/// and start it.
fn start_child(
    ctx: &TestContext,
    at: Placement,
    (cap, rights): (u64, u64),
    (done, pages): (u64, u64),
    view: Option<u64>,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let child = spawn::new_child_at(ctx, ctx.sched_control_cap, at.priority, 0)
        .map_err(|_| "mem_unmap_preempt: spawn::new_child_at failed")?;
    let cap = cap_copy(cap, child.cs, rights).map_err(|_| "mem_unmap_preempt: cap_copy failed")?;
    let done = cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "mem_unmap_preempt: cap_copy (done) failed")?;
    let view = match view
    {
        Some(thread) => cap_copy(thread, child.cs, RIGHTS_THREAD_CONTROL)
            .map_err(|_| "mem_unmap_preempt: cap_copy (view) failed")?,
        None => 0,
    };
    // SAFETY: index < 3, and no child reads the entry: each runs once, after
    // its publish, and is reaped before the next attempt publishes again.
    let arg = unsafe {
        ARGS.publish(
            at.index,
            Args {
                cap,
                view,
                done,
                pages,
                timeout_ms: crate::scaled_bound(STARTED_TIMEOUT_MS),
            },
        )
    };
    // SAFETY: `STACKS` is a static array of stacks, reached only through
    // `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), at.index) }?;
    // SAFETY: the stack is this child's own `ChildStack`, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(&child, at.entry, stack, arg, at.cpu) }
        .map_err(|_| "mem_unmap_preempt: configure_and_start_pinned failed")?;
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

/// Clear the statics for an attempt, before its children start.
fn reset()
{
    for word in [
        &STARTED,
        &RETURNED_US,
        &UNMAP_RESULT,
        &SIGNAL_US,
        &RUN_US,
        &SPAN_STATE,
    ]
    {
        word.store(0, Ordering::Relaxed);
    }
}

/// What one attempt showed.
enum Attempt
{
    /// The attempt was conclusive and the kernel did what the case requires.
    Passed,
    /// The attempt tells nothing about the kernel: try again with a longer span.
    Inconclusive,
}

/// Make attempts on fresh spans, doubling the span after each inconclusive
/// one, until one is conclusive; at most up to [`MOST_SPAN_PAGES`].
pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("mem_unmap_preempt SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "mem_unmap_preempt: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("mem_unmap_preempt SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let mut pages = FIRST_SPAN_PAGES;
    loop
    {
        let span = AliasSpan::new(ctx, pages)?;
        let verdict = attempt(ctx, &span);
        drop(span);
        if let Attempt::Passed = verdict?
        {
            return Ok(());
        }
        crate::log_u64("mem_unmap_preempt attempt inconclusive, span pages=", pages);
        pages = pages
            .checked_mul(2)
            .filter(|&grown| grown <= MOST_SPAN_PAGES)
            .ok_or("mem_unmap_preempt: no attempt up to the largest span was conclusive")?;
    }
}

/// Fail unless the call unmapped the whole span.
fn check_unmapped(span: &AliasSpan<'_>) -> TestResult
{
    if span.all_unmapped()?
    {
        Ok(())
    }
    else
    {
        Err("mem_unmap_preempt: the continued unmap left part of the span mapped")
    }
}

/// One attempt on `span`: start the children, wait for their reports, and
/// judge.
fn attempt(ctx: &TestContext, span: &AliasSpan<'_>) -> Result<Attempt, &'static str>
{
    reset();
    let view = SpaceView::new(ctx, span.aspace())?;
    let wake = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mem_unmap_preempt: cap_create_notification (wake) failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mem_unmap_preempt: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let wait = (wake, RIGHTS_NTF_WAIT);
        let notify = (wake, RIGHTS_NTF_NOTIFY);
        // Started first on the unmapper's CPU, at the unmapper's level, the
        // peer blocks on `wake` before the unmapper runs.
        let peer = start_child(
            ctx,
            Placement {
                index: PEER,
                priority: UNMAPPER_PRIORITY,
                entry: peer,
                cpu: TARGET_CPU,
            },
            wait,
            (done, span.pages()),
            Some(view.thread()),
        )?;
        let signaller = start_child(
            ctx,
            Placement {
                index: SIGNALLER,
                priority: SIGNAL_PRIORITY,
                entry: signaller,
                cpu: SIGNAL_CPU,
            },
            notify,
            (done, 0),
            None,
        )?;
        let unmapper = start_child(
            ctx,
            Placement {
                index: UNMAPPER,
                priority: UNMAPPER_PRIORITY,
                entry: unmapper,
                cpu: TARGET_CPU,
            },
            (span.aspace(), RIGHTS_ALL),
            (done, span.pages()),
            None,
        )?;
        let mut bits = await_groups(done, 0, &[SIGNAL_BITS]);
        if bits & SIGNALLED == 0
        {
            // A signaller that timed out never woke the peer.
            notification_send(wake, 1).ok();
        }
        bits = await_groups(done, bits, &[SIGNAL_BITS, PEER_RAN, UNMAPPER_DONE]);
        drop(unmapper);
        drop(signaller);
        drop(peer);
        judge(bits)
    })();
    cap_delete(wake).ok();
    cap_delete(done).ok();
    let verdict = outcome?;
    check_unmapped(span)?;
    Ok(verdict)
}

/// Judge an attempt from its children's `bits` and the recorded times.
fn judge(bits: u64) -> Result<Attempt, &'static str>
{
    if bits & UNMAPPER_DONE == 0 || bits & SIGNAL_BITS == 0 || bits & PEER_RAN == 0
    {
        crate::log_u64("mem_unmap_preempt: bits=", bits);
        return Err("mem_unmap_preempt: the children did not report");
    }
    if bits & SIGNAL_TIMED_OUT != 0
    {
        return Err("mem_unmap_preempt: the unmapper did not start");
    }
    if UNMAP_RESULT.load(Ordering::Relaxed) != RESULT_OK
    {
        return Err("mem_unmap_preempt: the unmap failed");
    }
    let bound_us = crate::scaled_bound(PEER_BOUND_MS).saturating_mul(1000);
    let signal = SIGNAL_US.load(Ordering::Relaxed);
    let waited = RUN_US.load(Ordering::Relaxed).saturating_sub(signal);
    let state = SPAN_STATE.load(Ordering::Relaxed);
    if state & UNREAD != 0
    {
        return Err("mem_unmap_preempt: the peer could not read the span");
    }
    let log_times = || {
        crate::log_u64(
            "mem_unmap_preempt: us from the signal to the peer's run=",
            waited,
        );
        crate::log_u64(
            "mem_unmap_preempt: us from the signal to the call's return=",
            RETURNED_US.load(Ordering::Relaxed).saturating_sub(signal),
        );
    };
    // The peer ran before the call cleared a page: its run tells nothing
    // about the call.
    if state & FIRST_MAPPED != 0
    {
        log_times();
        return Ok(Attempt::Inconclusive);
    }
    // The peer ran mid-call: the call was cut at a piece, not run to its end.
    let mid_call = state & LAST_MAPPED != 0;
    if waited > bound_us
    {
        log_times();
        return Err(
            if mid_call
            {
                "mem_unmap_preempt: the peer did not run within the bound while the unmap ran"
            }
            else
            {
                "mem_unmap_preempt: the peer waited past the bound for the unmap's end"
            },
        );
    }
    // The span was clear and the peer ran inside the bound: the call ended
    // inside it, so a peer that ran at its end would have run within the bound
    // on any kernel.
    if !mid_call
    {
        log_times();
        return Ok(Attempt::Inconclusive);
    }
    Ok(Attempt::Passed)
}
