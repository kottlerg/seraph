// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mapping_call_delivery.rs

//! Integration: a handler that resumes a thread held at a continued mapping
//! call resumes its call.
//!
//! A `SYS_MEM_UNMAP` of a long span ends as a continuation when return work
//! that may not wait is pending between two 2 MiB pieces: the kernel writes
//! the rest of the call into the argument registers (the aspace cap
//! unchanged, the VA advanced and the page count reduced by the pages done),
//! leaves the instruction pointer at the syscall instruction, and returns to
//! user mode through the return path, which delivers an upcall or a run-limit
//! fault there (core/kernel/docs/syscalls.md § Continued Syscalls,
//! § `SYS_MEM_UNMAP` (17); docs/fault-handling.md § Delivery points,
//! § Run-Limit Faults). The handler reads the held thread's registers
//! (`SYS_THREAD_READ_REGS`) and replies `FAULT_REPLY_RESUME`; the thread
//! executes the syscall instruction again and the call goes on.
//!
//! An unmapper pinned to [`TARGET_CPU`] at [`UNMAPPER_PRIORITY`] unmaps an
//! aliased span ([`crate::alias_span`]) of an address space no thread runs
//! in, every page of which is a 4 KiB leaf the call must clear. The harness
//! is the handler. Each case counts the deliveries it saw, the ones whose
//! register file is a continuation ([`AliasSpan::is_continuation`]), and the
//! ones among those whose instruction pointer is not at the syscall
//! instruction ([`ip_at_syscall`]), the first of which it logs with its
//! instruction pointer and arguments:
//!
//! 1. **Run limit** ([`run_limit`]). The unmapper has a run limit of
//!    [`LIMIT_TICKS`] ticks and an exception handler bound before it starts;
//!    each `FAULT_EXC_RUN_LIMIT` the harness receives is read and resumed
//!    until the unmapper reports.
//! 2. **Upcall** ([`upcall`]). The unmapper has a syscall-point upcall
//!    handler bound; once it has started the harness posts one upcall, and
//!    reads and resumes the `FAULT_KIND_UPCALL` delivery.
//!
//! An attempt passes when the unmap returned `Ok`, the whole span is
//! unmapped ([`AliasSpan::all_unmapped`]), and a delivery was at a
//! continuation, with every such delivery's instruction pointer at the syscall
//! instruction. An attempt with no delivery at a continuation (the call ended
//! before the first fault, the upcall was delivered at the call's final
//! return, or the unmapper had exited before the post) tells nothing about the
//! kernel: the case makes it again with the
//! span doubled, from [`FIRST_SPAN_PAGES`] up to [`MOST_SPAN_PAGES`], and
//! fails for want of a conclusive attempt past that.
//!
//! Defect caught: a kernel that delivers at a continuation with the frame not
//! rewound, or with the arguments not advanced, either skips the rest of the
//! call (the span stays mapped) or repeats it from the start; and one that
//! re-posts the work instead of delivering never delivers mid-call, so no
//! attempt is conclusive.
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise).

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, mem_unmap,
    notification_send, notification_try_wait, notification_wait_timeout, system_info, thread_exit,
    thread_post_upcall, thread_read_regs, thread_set_run_limit,
};
use syscall_abi::{
    FAULT_CLASS_ALL, FAULT_CLASS_UPCALL, FAULT_EXC_RUN_LIMIT, FAULT_KIND_EXCEPTION,
    FAULT_KIND_UPCALL, FAULT_LABEL, FAULT_REPLY_RESUME, RIGHTS_ALL, RIGHTS_NTF_NOTIFY,
    SyscallError, SystemInfoType, UPCALL_POINT_SYSCALL,
};

use crate::alias_span::{
    ARG2_OFFSET, AliasSpan, FIRST_SPAN_PAGES, MOST_SPAN_PAGES, SPAN_VA, ip_at_syscall,
};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Level of the unmapper, an RT level below the harness's `INIT_PRIORITY`
/// (30).
const UNMAPPER_PRIORITY: u8 = 22;
/// The CPU of the unmapper.
const TARGET_CPU: u32 = 1;
/// Run limit of the unmapper of the run-limit case, in ticks (1 ms each).
const LIMIT_TICKS: u32 = 2;
/// Badge bound with the handler and delivered in the fault message.
const HANDLER_BADGE: u64 = 0x4D43_4401;
/// The cookie of the upcall the harness posts.
const COOKIE: u64 = 0x4D43_4402;
/// The harness's wait for one delivery (ms), applied through
/// [`crate::scaled_bound`]: in the run-limit case, how long without a fault
/// it takes to look at the unmapper's report; in the upcall case, how long
/// the upcall may take.
const DELIVERY_POLL_MS: u64 = 20;
/// The upcall case's wait for the delivery (ms), applied through
/// [`crate::scaled_bound`].
const UPCALL_WAIT_MS: u64 = 2_000;
/// The harness's wait for the unmapper to start (ms), applied through
/// [`crate::scaled_bound`].
const STARTED_TIMEOUT_MS: u64 = 10_000;
/// The run-limit case's deadline for the unmapper's report (ms), applied
/// through [`crate::scaled_bound`].
const RUN_LIMIT_DEADLINE_MS: u64 = 60_000;
/// 5 s windows the harness waits, at most, for the unmapper's report.
const REPORT_WINDOWS: u32 = 12;

/// Register-file buffer size; holds the arch `TrapFrame`.
const BUF: usize = 512;
const _: () = assert!(BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// `done` bit: the unmapper returned from its call and recorded it.
const UNMAPPER_DONE: u64 = 1 << 0;

/// The unmapper is about to make its call.
static STARTED: AtomicU64 = AtomicU64::new(0);
/// The call's result: [`RESULT_OK`] or [`RESULT_ERR`], 0 until it returns.
static UNMAP_RESULT: AtomicU64 = AtomicU64::new(0);

/// [`UNMAP_RESULT`] of a call that returned `Ok`.
const RESULT_OK: u64 = 1;
/// [`UNMAP_RESULT`] of a call that returned an error.
const RESULT_ERR: u64 = 2;

/// The caps the unmapper holds, in its own `CSpace`, and its span.
#[derive(Clone, Copy)]
struct Args
{
    /// The aspace.
    cap: u64,
    /// `done` (notify).
    done: u64,
    /// The span (pages).
    pages: u64,
}

const NO_ARGS: Args = Args {
    cap: 0,
    done: 0,
    pages: 0,
};

/// The unmapper's entry.
static ARGS: spawn::ArgBlock<Args, 1> = spawn::ArgBlock::new(NO_ARGS);

/// The unmapper's stack.
static mut STACKS: [ChildStack; 1] = [const { ChildStack::ZERO }; 1];

/// Unmapper: unmap the span, record the result, and report.
extern "C" fn unmapper(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    STARTED.store(1, Ordering::Release);
    // SAFETY: the span lies in the case's own address space, which no thread
    // runs in, so no mapping of ktest's own changes.
    let result = unsafe { mem_unmap(a.cap, SPAN_VA, a.pages) };
    UNMAP_RESULT.store(
        if result.is_ok()
        {
            RESULT_OK
        }
        else
        {
            RESULT_ERR
        },
        Ordering::Release,
    );
    notification_send(a.done, UNMAPPER_DONE).ok();
    thread_exit();
}

/// What the harness saw delivered to the unmapper.
#[derive(Default)]
struct Tally
{
    /// Deliveries received.
    deliveries: u64,
    /// Deliveries whose register file is a continuation.
    continuations: u64,
    /// Continuations whose instruction pointer is not at the syscall
    /// instruction.
    bad_ip: u64,
    /// The instruction pointer, VA argument and page-count argument of the
    /// first of those.
    first_bad: (u64, u64, u64),
}

/// What one attempt showed.
enum Attempt
{
    /// The attempt was conclusive and the kernel did what the case requires.
    Passed,
    /// No delivery was at a continuation: try again with a longer span.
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
        .map_err(|_| "mapping_call_delivery: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log_args(format_args!("{name} SKIP (needs 2 CPUs)"));
        return Ok(false);
    }
    Ok(true)
}

/// The run-limit case.
pub fn run_limit(ctx: &TestContext) -> TestResult
{
    if !can_run("mapping_call_delivery_run_limit", ctx)?
    {
        return Ok(());
    }
    attempts(ctx, attempt_run_limit)
}

/// The upcall case.
pub fn upcall(ctx: &TestContext) -> TestResult
{
    if !can_run("mapping_call_delivery_upcall", ctx)?
    {
        return Ok(());
    }
    attempts(ctx, attempt_upcall)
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
        crate::log_u64(
            "mapping_call_delivery attempt inconclusive, span pages=",
            pages,
        );
        pages = pages
            .checked_mul(2)
            .filter(|&grown| grown <= MOST_SPAN_PAGES)
            .ok_or("mapping_call_delivery: no attempt up to the largest span was conclusive")?;
    }
}

/// Create the unmapper over `span`, with its handler bound to `ep` for
/// `classes` and its run limit set when `limit` is nonzero, and start it on
/// [`TARGET_CPU`]; the child and the slot of the aspace cap in its `CSpace`.
fn start_unmapper(
    ctx: &TestContext,
    span: &AliasSpan<'_>,
    (ep, classes): (u64, u64),
    done: u64,
    limit: u32,
) -> Result<(spawn::SpawnedChild, u64), &'static str>
{
    STARTED.store(0, Ordering::Relaxed);
    UNMAP_RESULT.store(0, Ordering::Relaxed);
    let child = spawn::new_child_at(ctx, ctx.sched_control_cap, UNMAPPER_PRIORITY)
        .map_err(|_| "mapping_call_delivery: spawn::new_child_at failed")?;
    let aspace = cap_copy(span.aspace(), child.cs, RIGHTS_ALL)
        .map_err(|_| "mapping_call_delivery: cap_copy (aspace) failed")?;
    let done = cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "mapping_call_delivery: cap_copy (done) failed")?;
    crate::bind_fault_handler_classes(child.th, ep, HANDLER_BADGE, classes)
        .map_err(|_| "mapping_call_delivery: binding the handler failed")?;
    if limit != 0
    {
        thread_set_run_limit(child.th, ctx.sched_control_cap, limit)
            .map_err(|_| "mapping_call_delivery: thread_set_run_limit failed")?;
    }
    // SAFETY: index 0 < 1, and no child reads the entry: the unmapper runs
    // once, after its publish, and is reaped before the next attempt
    // publishes again.
    let arg = unsafe {
        ARGS.publish(
            0,
            Args {
                cap: aspace,
                done,
                pages: span.pages(),
            },
        )
    };
    // SAFETY: `STACKS` is a static array of stacks, reached only through
    // `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), 0) }?;
    // SAFETY: the stack is this child's own `ChildStack`, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(&child, unmapper, stack, arg, TARGET_CPU) }
        .map_err(|_| "mapping_call_delivery: configure_and_start_pinned failed")?;
    Ok((child, aspace))
}

/// Read the registers of the unmapper `th`, held in a delivery, and count the
/// delivery in `tally`; `aspace` is the slot of the unmapper's aspace cap.
fn observe(span: &AliasSpan<'_>, th: u64, aspace: u64, tally: &mut Tally) -> TestResult
{
    let mut regs = [0u8; BUF];
    thread_read_regs(th, &mut regs)
        .map_err(|_| "mapping_call_delivery: thread_read_regs (held unmapper) failed")?;
    tally.deliveries = tally.deliveries.saturating_add(1);
    if span.is_continuation(aspace, &regs)
    {
        tally.continuations = tally.continuations.saturating_add(1);
        if !ip_at_syscall(&regs)
        {
            if tally.bad_ip == 0
            {
                let word = |offset| crate::spawn::reg_word(&regs, offset).unwrap_or(0);
                tally.first_bad = (
                    word(crate::arch::IP_OFFSET),
                    word(crate::arch::ARG1_OFFSET),
                    word(ARG2_OFFSET),
                );
            }
            tally.bad_ip = tally.bad_ip.saturating_add(1);
        }
    }
    Ok(())
}

/// Reply `FAULT_REPLY_RESUME` to the delivery the harness holds.
fn reply_resume(ctx: &TestContext) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ctx.ipc_buf) }
        .map_err(|_| "mapping_call_delivery: reply to the delivery failed")
}

/// Wait on `done` until `UNMAPPER_DONE` is among the bits seen, at most
/// [`REPORT_WINDOWS`] 5 s windows; the bits seen.
fn await_done(done: u64, mut seen: u64) -> u64
{
    for _ in 0..REPORT_WINDOWS
    {
        if seen & UNMAPPER_DONE != 0
        {
            break;
        }
        seen |= notification_wait_timeout(done, 5_000).unwrap_or(0);
    }
    seen
}

/// Judge an attempt: the unmap returned `Ok`, every continuation was held at
/// the syscall instruction, the span is wholly unmapped, and a delivery was at
/// a continuation.
fn judge(span: &AliasSpan<'_>, bits: u64, tally: &Tally) -> Result<Attempt, &'static str>
{
    if bits & UNMAPPER_DONE == 0
    {
        return Err("mapping_call_delivery: the unmapper did not report");
    }
    if UNMAP_RESULT.load(Ordering::Acquire) != RESULT_OK
    {
        return Err("mapping_call_delivery: the unmap failed");
    }
    if tally.bad_ip != 0
    {
        crate::log_u64("mapping_call_delivery: continuations=", tally.continuations);
        crate::log_u64(
            "mapping_call_delivery: at the wrong instruction=",
            tally.bad_ip,
        );
        let (ip, va, pages) = tally.first_bad;
        crate::log_args(format_args!(
            "mapping_call_delivery: first at the wrong instruction \
             ip={ip:#x} va={va:#x} pages={pages}"
        ));
        return Err(
            "mapping_call_delivery: a continuation was not held at the syscall instruction",
        );
    }
    if !span.all_unmapped()?
    {
        return Err("mapping_call_delivery: the resumed call left part of the span mapped");
    }
    if tally.continuations == 0
    {
        return Ok(Attempt::Inconclusive);
    }
    crate::log_u64("mapping_call_delivery: deliveries=", tally.deliveries);
    crate::log_u64("mapping_call_delivery: continuations=", tally.continuations);
    Ok(Attempt::Passed)
}

/// One attempt of the run-limit case on `span`.
fn attempt_run_limit(ctx: &TestContext, span: &AliasSpan<'_>) -> Result<Attempt, &'static str>
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "mapping_call_delivery: cap_create_endpoint failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mapping_call_delivery: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let (unmapper, aspace) =
            start_unmapper(ctx, span, (ep, FAULT_CLASS_ALL), done, LIMIT_TICKS)?;
        let mut tally = Tally::default();
        let bits = serve_run_limit(ctx, span, (ep, done), (unmapper.th, aspace), &mut tally)?;
        let bits = await_done(done, bits);
        drop(unmapper);
        judge(span, bits, &tally)
    })();
    cap_delete(ep).ok();
    cap_delete(done).ok();
    outcome
}

/// Receive each run-limit fault of the unmapper `(th, aspace)`, read its
/// registers, and resume it, until the unmapper reports on `done`; the bits
/// seen.
fn serve_run_limit(
    ctx: &TestContext,
    span: &AliasSpan<'_>,
    (ep, done): (u64, u64),
    (th, aspace): (u64, u64),
    tally: &mut Tally,
) -> Result<u64, &'static str>
{
    let deadline = crate::elapsed_us()
        .saturating_add(crate::scaled_bound(RUN_LIMIT_DEADLINE_MS).saturating_mul(1000));
    let mut bits = 0;
    loop
    {
        // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
        match unsafe {
            ipc::ipc_recv_timeout(ep, ctx.ipc_buf, crate::scaled_bound(DELIVERY_POLL_MS))
        }
        {
            Ok(msg) =>
            {
                if msg.label != FAULT_LABEL
                    || msg.badge != HANDLER_BADGE
                    || msg.word(0) != FAULT_KIND_EXCEPTION
                    || msg.word(1) != FAULT_EXC_RUN_LIMIT
                {
                    return Err("mapping_call_delivery: the fault is not FAULT_EXC_RUN_LIMIT");
                }
                observe(span, th, aspace, tally)?;
                reply_resume(ctx)?;
            }
            Err(e) if e == SyscallError::WouldBlock as i64 =>
            {
                bits |= notification_try_wait(done).unwrap_or(0);
                if bits & UNMAPPER_DONE != 0
                {
                    return Ok(bits);
                }
            }
            Err(_) => return Err("mapping_call_delivery: ipc_recv of the fault failed"),
        }
        if crate::elapsed_us() > deadline
        {
            return Err("mapping_call_delivery: the unmapper did not finish in time");
        }
    }
}

/// One attempt of the upcall case on `span`.
fn attempt_upcall(ctx: &TestContext, span: &AliasSpan<'_>) -> Result<Attempt, &'static str>
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "mapping_call_delivery: cap_create_endpoint failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "mapping_call_delivery: cap_create_notification (done) failed")?;
    let outcome = (|| {
        let (unmapper, aspace) = start_unmapper(ctx, span, (ep, FAULT_CLASS_UPCALL), done, 0)?;
        await_started()?;
        match thread_post_upcall(unmapper.th, COOKIE, 0)
        {
            Ok(()) =>
            {}
            // The unmapper finished its call and exited before the post, as a
            // short span lets it while the harness's CPU is held: no delivery,
            // so the attempt is inconclusive.
            Err(e) if e == SyscallError::InvalidState as i64 =>
            {
                let bits = await_done(done, 0);
                drop(unmapper);
                return judge(span, bits, &Tally::default());
            }
            Err(_) => return Err("mapping_call_delivery: thread_post_upcall failed"),
        }
        let mut tally = Tally::default();
        // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
        let received =
            unsafe { ipc::ipc_recv_timeout(ep, ctx.ipc_buf, crate::scaled_bound(UPCALL_WAIT_MS)) };
        let mut bits = 0;
        match received
        {
            Ok(msg) =>
            {
                if msg.label != FAULT_LABEL
                    || msg.badge != HANDLER_BADGE
                    || msg.word(0) != FAULT_KIND_UPCALL
                    || msg.word(1) != COOKIE
                    || msg.word(2) != UPCALL_POINT_SYSCALL
                {
                    return Err("mapping_call_delivery: unexpected upcall message");
                }
                observe(span, unmapper.th, aspace, &mut tally)?;
                reply_resume(ctx)?;
            }
            // The post found the call over and the thread gone before a
            // syscall's return took it: the upcall was never delivered.
            Err(e) if e == SyscallError::WouldBlock as i64 =>
            {
                bits = await_done(done, 0);
                if bits & UNMAPPER_DONE == 0
                {
                    return Err("mapping_call_delivery: the upcall was never delivered");
                }
            }
            Err(_) => return Err("mapping_call_delivery: ipc_recv of the upcall failed"),
        }
        let bits = await_done(done, bits);
        drop(unmapper);
        judge(span, bits, &tally)
    })();
    cap_delete(ep).ok();
    cap_delete(done).ok();
    outcome
}

/// Spin until the unmapper has stored `STARTED`.
fn await_started() -> TestResult
{
    let deadline = crate::elapsed_us()
        .saturating_add(crate::scaled_bound(STARTED_TIMEOUT_MS).saturating_mul(1000));
    while STARTED.load(Ordering::Acquire) == 0
    {
        if crate::elapsed_us() > deadline
        {
            return Err("mapping_call_delivery: the unmapper did not start");
        }
        core::hint::spin_loop();
    }
    Ok(())
}
