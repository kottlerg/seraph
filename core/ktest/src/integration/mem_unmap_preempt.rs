// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mem_unmap_preempt.rs

//! Integration: a `SYS_MEM_UNMAP` of a long span is cut at a 2 MiB piece
//! boundary for return work that may not wait, ends as a continuation, and
//! the call goes on when its thread runs again (core/kernel/docs/syscalls.md
//! § Continued Syscalls, § `SYS_MEM_UNMAP` (17);
//! core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points).
//!
//! Both cases unmap an aliased span ([`crate::alias_span`]) of an address
//! space no thread runs in, from an unmapper pinned to [`TARGET_CPU`] at
//! [`UNMAPPER_PRIORITY`], an RT level, whose slice is 10 ticks of 1 ms.
//! Every page of the span is a 4 KiB leaf the unmap clears, so the call runs
//! far past a slice. The unmapper stores `STARTED` just before the call and
//! records its result and the time it returned just after.
//!
//! 1. **Peer** ([`run`]). A peer pinned to the unmapper's CPU at the unmapper's
//!    own level, started first, blocks on `wake`. A signaller pinned to
//!    [`SIGNAL_CPU`] above both waits for `STARTED` and signals `wake`. The peer
//!    does not outrank the unmapper, so it runs only when the unmapper's slice
//!    expires, at most one slice later; the expiry lands inside the call
//!    almost always, where it cannot switch, and owes the CPU to the peer, so
//!    the call ends as a continuation at its next piece and its return links
//!    the unmapper behind the peer. The peer records the time it ran and reads
//!    the span's state (`SYS_ASPACE_QUERY`): the call clears the span's pages
//!    in order, and the unmapper, pinned to the peer's CPU, cannot run while
//!    the peer reads, so the span's first and last pages place the peer's run
//!    in the call. An attempt passes when the peer ran mid-call (the first
//!    page cleared, the last still mapped) within [`PEER_BOUND_MS`] of the
//!    signal (four slices and a margin, through [`crate::scaled_bound`]), and
//!    fails when the peer ran mid-call past the bound, or after the call had
//!    cleared the span and more than the bound after the signal, since the peer
//!    then waited past the bound for the call's end. It is inconclusive when
//!    the peer ran before the call cleared any page, or after the span was
//!    clear but within the bound: the call ended inside the bound, so a peer
//!    that ran at its end tells nothing.
//! 2. **Stop** ([`run_stop`]). A stopper pinned to [`SIGNAL_CPU`] above the
//!    unmapper waits for `STARTED`, calls `SYS_THREAD_STOP` on it, and records
//!    the time the stop took. The harness reads the stopped unmapper's
//!    registers (`SYS_THREAD_READ_REGS`). An attempt is conclusive when they
//!    are a continuation's, the rest of the span past a 2 MiB boundary
//!    ([`AliasSpan::is_continuation`]): it passes when the stop returned
//!    within [`PEER_BOUND_MS`] of its start. The harness then starts the
//!    unmapper again, which finishes the call and reports.
//!
//! An inconclusive attempt (the peer case's peer ran before the call's work
//! or at a call's end inside the bound, or the stop held the unmapper outside
//! its call, so it tells nothing about the kernel) is made again with the span
//! doubled, from [`FIRST_SPAN_PAGES`] up to [`MOST_SPAN_PAGES`], and fails
//! for want of a conclusive attempt past that. After every attempt the span
//! must be wholly unmapped ([`AliasSpan::all_unmapped`]): the continued call
//! re-executed the rest of the span.
//!
//! Defect caught: a kernel that runs the unmap to its end with interrupts
//! masked, or without ending the call at the owed slice or at the stop, runs
//! the peer only at the call's end, when the span is clear; so no attempt of
//! the peer case finds the call mid-span, and the case fails, at the first
//! attempt whose call outlasts the bound or for want of a conclusive attempt,
//! and holds a stopped unmapper only at the call's end, never at a
//! continuation, so no attempt of the stop case is conclusive and it fails;
//! and a continuation that does not re-execute the rest of the span leaves it
//! mapped.
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise).

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    aspace_query, cap_copy, cap_create_notification, cap_delete, mem_unmap, notification_send,
    notification_wait, notification_wait_timeout, system_info, thread_exit, thread_read_regs,
    thread_start, thread_stop,
};
use syscall_abi::{
    PAGE_SIZE, RIGHTS_ALL, RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT, RIGHTS_THREAD_CONTROL,
    SystemInfoType,
};

use crate::alias_span::{AliasSpan, FIRST_SPAN_PAGES, MOST_SPAN_PAGES, SPAN_VA};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Level of the signaller and the stopper: an RT level above
/// [`UNMAPPER_PRIORITY`] and below the harness's `INIT_PRIORITY` (30).
const SIGNAL_PRIORITY: u8 = 26;
/// Level of the unmapper and the peer, an RT level.
const UNMAPPER_PRIORITY: u8 = 22;
/// The CPU of the unmapper and the peer.
const TARGET_CPU: u32 = 1;
/// The CPU of the signaller and the stopper.
const SIGNAL_CPU: u32 = 0;
/// The most ms the peer waits to run after the signal, and the stop to
/// return, applied through [`crate::scaled_bound`]: four RT slices of 10 ms
/// and a margin.
const PEER_BOUND_MS: u64 = 60;
/// The signaller's and the stopper's wait for the unmapper to start (ms),
/// applied through [`crate::scaled_bound`].
const STARTED_TIMEOUT_MS: u64 = 10_000;
/// 5 s windows the harness waits, at most, for an attempt's children.
const REPORT_WINDOWS: u32 = 12;
/// Register-file buffer size; holds the arch `TrapFrame`.
const BUF: usize = 512;
const _: () = assert!(BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// Entry of the peer in [`ARGS`] and [`STACKS`].
const PEER: usize = 0;
/// Entry of the signaller, or of the stopper.
const ACTOR: usize = 1;
/// Entry of the unmapper.
const UNMAPPER: usize = 2;
/// Where the unmapper runs, in both cases.
const UNMAPPER_AT: Placement = Placement {
    index: UNMAPPER,
    priority: UNMAPPER_PRIORITY,
    entry: unmapper,
    cpu: TARGET_CPU,
};

/// `done` bits.
const UNMAPPER_DONE: u64 = 1 << 0;
/// The peer ran, and [`RUN_US`] and [`SPAN_STATE`] are set.
const PEER_RAN: u64 = 1 << 1;
/// The signaller signalled `wake`.
const SIGNALLED: u64 = 1 << 2;
/// The unmapper did not start in time (the signaller's).
const SIGNAL_TIMED_OUT: u64 = 1 << 3;
const SIGNAL_BITS: u64 = SIGNALLED | SIGNAL_TIMED_OUT;
/// The stop returned.
const STOPPED: u64 = 1 << 4;
/// The stop was refused.
const STOP_REFUSED: u64 = 1 << 5;
/// The unmapper did not start in time (the stopper's).
const STOP_TIMED_OUT: u64 = 1 << 6;
const STOP_BITS: u64 = STOPPED | STOP_REFUSED | STOP_TIMED_OUT;
/// The stopped unmapper's registers are a continuation's (the harness's own
/// bit, never sent on `done`).
const CONTINUED: u64 = 1 << 7;

/// The unmapper is about to make its call.
static STARTED: AtomicU64 = AtomicU64::new(0);
/// The unmapper's call returned, and [`RETURNED_US`] and [`UNMAP_RESULT`] are
/// set.
static RETURNED: AtomicU64 = AtomicU64::new(0);
/// [`crate::elapsed_us`] just after the unmapper's call returned.
static RETURNED_US: AtomicU64 = AtomicU64::new(0);
/// The call's result: [`RESULT_OK`] or [`RESULT_ERR`], 0 until it returns.
static UNMAP_RESULT: AtomicU64 = AtomicU64::new(0);
/// [`crate::elapsed_us`] just before the signaller signalled, or the stopper
/// stopped.
static SIGNAL_US: AtomicU64 = AtomicU64::new(0);
/// [`crate::elapsed_us`] when the peer ran, or the stop returned.
static RUN_US: AtomicU64 = AtomicU64::new(0);
/// Nonzero when the unmapper's call had not returned when the stop returned.
static BEFORE_RETURN: AtomicU64 = AtomicU64::new(0);
/// The span's state when the peer ran: [`FIRST_MAPPED`] and [`LAST_MAPPED`].
static SPAN_STATE: AtomicU64 = AtomicU64::new(0);

/// [`SPAN_STATE`]: the span's first page was still mapped.
const FIRST_MAPPED: u64 = 1 << 0;
/// [`SPAN_STATE`]: the span's last page was still mapped.
const LAST_MAPPED: u64 = 1 << 1;

/// [`UNMAP_RESULT`] of a call that returned `Ok`.
const RESULT_OK: u64 = 1;
/// [`UNMAP_RESULT`] of a call that returned an error.
const RESULT_ERR: u64 = 2;

/// The caps a child holds, in its own `CSpace`, and its parameters.
#[derive(Clone, Copy)]
struct Args
{
    /// The aspace (the unmapper), `wake` (the peer and the signaller), or the
    /// unmapper's thread (the stopper).
    cap: u64,
    /// The aspace, with `READ`, whose span the peer reads (the peer's only).
    query: u64,
    /// `done` (notify).
    done: u64,
    /// The unmapper's span (pages).
    pages: u64,
    /// The signaller's and the stopper's wait for `STARTED` (ms).
    timeout_ms: u64,
}

const NO_ARGS: Args = Args {
    cap: 0,
    query: 0,
    done: 0,
    pages: 0,
    timeout_ms: 0,
};

/// One entry per child: the peer, the signaller or stopper, the unmapper.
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
    if aspace_query(a.query, SPAN_VA).is_ok()
    {
        state |= FIRST_MAPPED;
    }
    if aspace_query(a.query, last).is_ok()
    {
        state |= LAST_MAPPED;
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

/// Stopper: wait for the unmapper to start, stop it, and record the time the
/// stop took and whether the call had returned when it did.
extern "C" fn stopper(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    let outcome = if await_started(a.timeout_ms)
    {
        SIGNAL_US.store(crate::elapsed_us(), Ordering::Relaxed);
        let stopped = thread_stop(a.cap).is_ok();
        RUN_US.store(crate::elapsed_us(), Ordering::Relaxed);
        BEFORE_RETURN.store(
            u64::from(RETURNED.load(Ordering::Acquire) == 0),
            Ordering::Relaxed,
        );
        if stopped { STOPPED } else { STOP_REFUSED }
    }
    else
    {
        STOP_TIMED_OUT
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
    RETURNED.store(1, Ordering::Release);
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

/// Spawn a child as `at` places it, holding `cap` with `rights`, `done`,
/// and `query`, an aspace it reads, when given; publish its arguments and
/// start it; the child and the slot of `cap` in its `CSpace`.
fn start_child(
    ctx: &TestContext,
    at: Placement,
    (cap, rights): (u64, u64),
    (done, pages): (u64, u64),
    query: Option<u64>,
) -> Result<(spawn::SpawnedChild, u64), &'static str>
{
    let child = spawn::new_child_at(ctx, ctx.sched_control_cap, at.priority)
        .map_err(|_| "mem_unmap_preempt: spawn::new_child_at failed")?;
    let cap = cap_copy(cap, child.cs, rights).map_err(|_| "mem_unmap_preempt: cap_copy failed")?;
    let done = cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "mem_unmap_preempt: cap_copy (done) failed")?;
    let query = match query
    {
        Some(aspace) => cap_copy(aspace, child.cs, RIGHTS_ALL)
            .map_err(|_| "mem_unmap_preempt: cap_copy (query) failed")?,
        None => 0,
    };
    // SAFETY: index < 3, and no child reads the entry: each runs once, after
    // its publish, and is reaped before the next attempt publishes again.
    let arg = unsafe {
        ARGS.publish(
            at.index,
            Args {
                cap,
                query,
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
    Ok((child, cap))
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
        &RETURNED,
        &RETURNED_US,
        &UNMAP_RESULT,
        &SIGNAL_US,
        &RUN_US,
        &BEFORE_RETURN,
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

/// Whether the case can run: the `SchedControl` cap and 2 CPUs are present.
/// Logs a skip, and returns `false`, otherwise.
fn can_run(name: &str, ctx: &TestContext) -> Result<bool, &'static str>
{
    if ctx.sched_control_cap == 0
    {
        crate::log_args(format_args!(
            "{name} SKIP (no SchedControl cap in initial cap set)"
        ));
        return Ok(false);
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "mem_unmap_preempt: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log_args(format_args!("{name} SKIP (needs 2 CPUs)"));
        return Ok(false);
    }
    Ok(true)
}

/// The peer case: an equal-priority peer runs while the unmapper unmaps.
pub fn run(ctx: &TestContext) -> TestResult
{
    if !can_run("mem_unmap_preempt", ctx)?
    {
        return Ok(());
    }
    attempts(ctx, attempt_peer)
}

/// The stop case: a stop of the unmapper ends its call within the bound, and a
/// restart completes it.
pub fn run_stop(ctx: &TestContext) -> TestResult
{
    if !can_run("mem_unmap_stop", ctx)?
    {
        return Ok(());
    }
    attempts(ctx, attempt_stop)
}

/// Make attempts with `one` on a fresh span, doubling the span after each
/// inconclusive one, until one is conclusive; at most up to
/// [`MOST_SPAN_PAGES`].
fn attempts(
    ctx: &TestContext,
    one: fn(&TestContext, &AliasSpan<'_>) -> Result<Attempt, &'static str>,
) -> TestResult
{
    let mut pages = FIRST_SPAN_PAGES;
    loop
    {
        let span = AliasSpan::new(ctx, pages)?;
        let attempt = one(ctx, &span);
        drop(span);
        if let Attempt::Passed = attempt?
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

/// One attempt of the peer case on `span`: start the children, wait for their
/// reports, and judge.
fn attempt_peer(ctx: &TestContext, span: &AliasSpan<'_>) -> Result<Attempt, &'static str>
{
    reset();
    let wake = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mem_unmap_preempt: cap_create_notification (wake) failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mem_unmap_preempt: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let wait = (wake, RIGHTS_NTF_WAIT);
        let notify = (wake, RIGHTS_NTF_NOTIFY);
        // Started first on the unmapper's CPU, at the unmapper's level, the
        // peer blocks on `wake` before the unmapper runs.
        let (peer, _) = start_child(
            ctx,
            Placement {
                index: PEER,
                priority: UNMAPPER_PRIORITY,
                entry: peer,
                cpu: TARGET_CPU,
            },
            wait,
            (done, span.pages()),
            Some(span.aspace()),
        )?;
        let (signaller, _) = start_child(
            ctx,
            Placement {
                index: ACTOR,
                priority: SIGNAL_PRIORITY,
                entry: signaller,
                cpu: SIGNAL_CPU,
            },
            notify,
            (done, 0),
            None,
        )?;
        let (unmapper, _) = start_child(
            ctx,
            UNMAPPER_AT,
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
        judge_peer(bits)
    })();
    cap_delete(wake).ok();
    cap_delete(done).ok();
    let verdict = outcome?;
    check_unmapped(span)?;
    Ok(verdict)
}

/// Judge the peer case from its children's `bits` and the recorded times.
fn judge_peer(bits: u64) -> Result<Attempt, &'static str>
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

/// One attempt of the stop case on `span`: start the unmapper and the stopper,
/// restart the unmapper once the stop reported, and judge.
fn attempt_stop(ctx: &TestContext, span: &AliasSpan<'_>) -> Result<Attempt, &'static str>
{
    reset();
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mem_unmap_preempt: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let (unmapper, aspace) = start_child(
            ctx,
            UNMAPPER_AT,
            (span.aspace(), RIGHTS_ALL),
            (done, span.pages()),
            None,
        )?;
        let (stopper, _) = start_child(
            ctx,
            Placement {
                index: ACTOR,
                priority: SIGNAL_PRIORITY,
                entry: stopper,
                cpu: SIGNAL_CPU,
            },
            (unmapper.th, RIGHTS_THREAD_CONTROL),
            (done, 0),
            None,
        )?;
        let mut bits = await_groups(done, 0, &[STOP_BITS]);
        if bits & STOPPED != 0
        {
            let mut regs = [0u8; BUF];
            thread_read_regs(unmapper.th, &mut regs)
                .map_err(|_| "mem_unmap_preempt: thread_read_regs (stopped unmapper) failed")?;
            if span.is_continuation(aspace, &regs)
            {
                bits |= CONTINUED;
            }
        }
        // An unmapper the stop held goes on to finish its call and report; one
        // that was not stopped refuses the start.
        thread_start(unmapper.th).ok();
        bits = await_groups(done, bits, &[STOP_BITS, UNMAPPER_DONE]);
        drop(stopper);
        drop(unmapper);
        judge_stop(bits)
    })();
    cap_delete(done).ok();
    let verdict = outcome?;
    check_unmapped(span)?;
    Ok(verdict)
}

/// Judge the stop case from its children's `bits`, with [`CONTINUED`] when
/// the stopped unmapper was held at a continuation, and the recorded times.
fn judge_stop(bits: u64) -> Result<Attempt, &'static str>
{
    if bits & UNMAPPER_DONE == 0 || bits & STOP_BITS == 0
    {
        crate::log_u64("mem_unmap_preempt: bits=", bits);
        return Err("mem_unmap_preempt: the children did not report");
    }
    if bits & STOP_TIMED_OUT != 0
    {
        return Err("mem_unmap_preempt: the unmapper did not start");
    }
    if UNMAP_RESULT.load(Ordering::Relaxed) != RESULT_OK
    {
        return Err("mem_unmap_preempt: the unmap failed");
    }
    if bits & STOP_REFUSED != 0
    {
        // The unmapper had finished and exited before the stop landed.
        if BEFORE_RETURN.load(Ordering::Relaxed) == 0
        {
            return Ok(Attempt::Inconclusive);
        }
        return Err("mem_unmap_preempt: the stop of the running unmapper was refused");
    }
    // The stop held the unmapper outside its call: at the call's end, or in
    // user mode after it. It tells nothing about the call.
    if bits & CONTINUED == 0
    {
        return Ok(Attempt::Inconclusive);
    }
    let bound_us = crate::scaled_bound(PEER_BOUND_MS).saturating_mul(1000);
    let took = RUN_US
        .load(Ordering::Relaxed)
        .saturating_sub(SIGNAL_US.load(Ordering::Relaxed));
    if took > bound_us
    {
        crate::log_u64("mem_unmap_preempt: us the stop took=", took);
        return Err("mem_unmap_preempt: the stop did not end the call within the bound");
    }
    Ok(Attempt::Passed)
}
