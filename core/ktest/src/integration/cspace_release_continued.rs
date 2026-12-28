// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/cspace_release_continued.rs

//! Integration: the delete of the last capability to a large `CSpace` gives up
//! its CPU between two steps of the teardown, and the teardown ends whatever its
//! thread does meanwhile (core/kernel/docs/capability-internals.md § Teardown;
//! core/kernel/docs/syscalls.md § Continued Syscalls, § `SYS_CAP_DELETE` (31);
//! core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points).
//!
//! Each attempt fills a `CSpace`, retyped from a Memory piece of its own, with a
//! copy of one notification, then many copies of another. The release of the
//! slots visits them in order, so the first notification becomes sole
//! (`CAP_INFO_SOLE_REFERENCE`) at its first step, and the piece's available bytes
//! are whole again at the teardown's last ([`Filled`]). A deleter thread, whose
//! own `CSpace` holds the capability, deletes it.
//!
//! 1. **The bound** ([`gives_way`]). The deleter, a fair thread at
//!    [`DELETER_PRIORITY`], shares CPU [`CPU`] with a peer at [`PEER_PRIORITY`],
//!    a strict-priority level, which sleeps a millisecond at a time and counts
//!    the ticks of the CPU that found a fair thread, the deleter, running during
//!    each sleep (`SYS_SYSTEM_INFO(FairTicks)`). An attempt whose delete took at
//!    least [`CONCLUSIVE`] times the bound tells whether the peer waited for it:
//!    it passes when no sleep under way during the delete took more than
//!    [`PEER_BOUND_TICKS`]. A shorter one is made again with twice the copies.
//!    A CPU the host keeps off takes one tick each time the host runs it again,
//!    so the count holds what the deleter ran and not what the host took, which
//!    the logged times include. A step that spins on a lock whose holder's CPU
//!    the host keeps off does take ticks, so the case fails only when
//!    [`ATTEMPTS`] conclusive attempts in a row pass the bound. A stretch with
//!    interrupts masked takes one tick, however long; `unit::teardown_windows`
//!    judges those.
//! 2. **The thread ends in the middle** ([`thread_ends`]). The deleter runs under
//!    a run limit of [`LIMIT_TICKS`] ticks, whose faults the harness receives. It
//!    resumes the deleter until a fault finds the release under way, and then
//!    deletes the thread: the piece must become whole all the same.
//! 3. **Another delete in between** ([`another_delete`]). The harness instead
//!    writes the handle of a second full `CSpace` into the held thread's
//!    argument register, as an upcall handler that makes a delete of its own
//!    would, so the thread deletes that one while it owes the first. Both calls
//!    must return `Ok`, the first `CSpace`'s memory must be whole once its own
//!    delete, made again, returns, and the second's soon after.
//! 4. **To and fro** ([`woken_at_its_steps`]). A third thread, on another CPU,
//!    keeps waking the peer, now a waiter, on the deleter's CPU, so the deleter
//!    stops after few steps each time and the reaper takes the teardown on
//!    meanwhile, elsewhere where it can. In each of [`CYCLES`] rounds the
//!    memory must be whole when the delete returns, whoever made the last step.
//!
//! Defects caught: a kernel that runs the teardown to its end within the call
//! makes the peer wait for all of it, so every conclusive attempt passes the
//! bound; one that keeps the teardown on the thread that began it loses the
//! `CSpace`'s memory with the thread; one whose thread has room for one owed
//! delete, and does not say so to a second, goes on with the wrong teardown or
//! returns before the memory is back; one that returns from a continued delete
//! before the end leaves the piece short at the deleter's report; and one that
//! lets the deleter and the reaper take the same teardown, or frees its
//! page under either, faults, hangs or loses memory in the last case.
//!
//! Needs the `SchedControl` cap (skips otherwise), and one CPU, two for the last
//! case.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_cspace, cap_create_endpoint, cap_create_notification, cap_delete,
    cap_info, cap_move, notification_send, notification_try_wait, notification_wait,
    notification_wait_timeout, system_info, thread_exit, thread_read_regs, thread_set_run_limit,
    thread_sleep, thread_write_regs,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_SOLE_REFERENCE, CSPACE_IPC_RECV_RESERVE, FAULT_CLASS_ALL,
    FAULT_EXC_RUN_LIMIT, FAULT_KIND_EXCEPTION, FAULT_LABEL, FAULT_REPLY_RESUME, RIGHTS_ALL,
    RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT, SyscallError, SystemInfoType,
};

use crate::alias_span::{ARG0_OFFSET, ip_at_syscall};
use crate::unit::teardown_windows::{Owned, Piece};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Level of the deleter: the highest fair one, at which procmgr releases a
/// process.
const DELETER_PRIORITY: u8 = 20;
/// Level of the peer: a strict-priority one, below the harness's.
const PEER_PRIORITY: u8 = 22;
/// The CPU of the deleter and the peer.
const CPU: u32 = 0;
/// The most ticks that find the deleter running during a sleep of the peer of
/// one millisecond: the sleep, the ticks its ends round to, a step of the
/// teardown, and a margin. No wall-clock bound, so it does not grow with the
/// width of an oversubscribed boot.
const PEER_BOUND_TICKS: u64 = 5;
/// How many times the bound a delete takes at least to tell anything.
const CONCLUSIVE: u64 = 2;
/// The conclusive attempts of [`gives_way`].
const ATTEMPTS: u32 = 5;
/// Copies in the `CSpace` of the first attempt.
const FIRST_COPIES: u64 = 32_768;
/// The most copies a later attempt makes (37 MiB of slots).
const MOST_COPIES: u64 = 16 * FIRST_COPIES;
/// Run limit of a deleter the harness holds, in ticks (1 ms each).
const LIMIT_TICKS: u32 = 1;
/// Badge bound with the harness as fault handler.
const HANDLER_BADGE: u64 = 0x4353_5201;
/// The harness's wait for one fault (ms) before it looks at the deleter's
/// report, applied through [`crate::scaled_bound`].
const FAULT_POLL_MS: u64 = 20;
/// The deadline for the deleter's report beside its faults (ms), applied through
/// [`crate::scaled_bound`].
const REPORT_DEADLINE_MS: u64 = 60_000;
/// 5 s windows the harness waits, at most, for a report.
const REPORT_WINDOWS: u32 = 12;
/// 1 ms polls the memory of a `CSpace` left to the reaper takes at most.
const RECLAIM_POLLS: u32 = 20_000;

/// Rounds of [`woken_at_its_steps`].
const CYCLES: u32 = 32;
/// Copies in each round's `CSpace`.
const CYCLE_COPIES: u64 = 4096;
/// The waker's pause between two wakes, in microseconds, at the start of a round.
/// It grows by one with every [`WAKES_PER_US`] wakes, so that the deleter gets
/// its CPU however slow the machine is.
const WAKE_PAUSE_US: u64 = 20;
const WAKES_PER_US: u64 = 4;
/// The waker's CPU.
const WAKER_CPU: u32 = 1;

/// Register-file buffer size; holds the arch `TrapFrame`.
const BUF: usize = 512;
const _: () = assert!(BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// `done` bit: the deleter's calls returned.
const DELETER_DONE: u64 = 1 << 0;
/// `done` bit: the peer has stopped.
const PEER_DONE: u64 = 1 << 1;
/// `done` bit: the waker has stopped.
const WAKER_DONE: u64 = 1 << 2;

/// The deleter is in its first call.
static DELETING: AtomicBool = AtomicBool::new(false);
/// The deleter's calls have returned.
static OVER: AtomicBool = AtomicBool::new(false);
/// Microseconds the deleter's first call took.
static CALL_US: AtomicU64 = AtomicU64::new(0);
/// The deleter's calls that failed.
static FAILED: AtomicU64 = AtomicU64::new(0);
/// Whether the first `CSpace`'s memory was whole when the deleter's last call
/// returned: the piece's available bytes.
static LEFT_AT_RETURN: AtomicU64 = AtomicU64::new(0);
/// The longest sleep of the peer that ended while the delete ran, in
/// microseconds.
static LONGEST_US: AtomicU64 = AtomicU64::new(0);
/// The most ticks that found the deleter running during one of those sleeps.
static MOST_TICKS: AtomicU64 = AtomicU64::new(0);
/// The ticks of all of them.
static TICKS: AtomicU64 = AtomicU64::new(0);
/// The peer's sleeps, or wakes, that ended while the delete ran.
static SLEEPS: AtomicU64 = AtomicU64::new(0);

/// What a child is given.
#[derive(Clone, Copy)]
struct Args
{
    /// The capability the deleter deletes, in its own `CSpace`.
    target: u64,
    /// The piece the target's `CSpace` was retyped from, there too.
    piece: u64,
    /// How often the deleter makes its call.
    calls: u32,
    /// `done` (notify).
    done: u64,
    /// What the peer of [`woken_at_its_steps`] waits on (wait), and its waker
    /// sends to (notify).
    ping: u64,
}

const NO_ARGS: Args = Args {
    target: 0,
    piece: 0,
    calls: 0,
    done: 0,
    ping: 0,
};

/// Entry of the deleter in [`ARGS`] and [`STACKS`].
const DELETER: usize = 0;
/// Entry of the peer.
const PEER: usize = 1;
/// Entry of the waker.
const WAKER: usize = 2;

static ARGS: spawn::ArgBlock<Args, 3> = spawn::ArgBlock::new(NO_ARGS);
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];

/// Deleter: make the call as often as asked, record what it found, and report.
extern "C" fn deleter(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    let start = crate::elapsed_us();
    DELETING.store(true, Ordering::Release);
    for _ in 0..a.calls
    {
        if cap_delete(a.target).is_err()
        {
            FAILED.fetch_add(1, Ordering::Relaxed);
        }
    }
    DELETING.store(false, Ordering::Release);
    CALL_US.store(crate::elapsed_us().saturating_sub(start), Ordering::Relaxed);
    LEFT_AT_RETURN.store(
        cap_info(a.piece, CAP_INFO_MEMORY_AVAILABLE).unwrap_or(0),
        Ordering::Relaxed,
    );
    OVER.store(true, Ordering::Release);
    notification_send(a.done, DELETER_DONE).ok();
    thread_exit();
}

/// Peer: sleep a millisecond at a time until the delete is over, and keep how
/// long the sleeps that ended during it took, in time and in the CPU's ticks
/// that found a fair thread running. The peer itself is none.
extern "C" fn peer(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    // The ticks since the previous call; the first one only marks the CPU, to
    // which the peer is pinned.
    let fair_ticks = || system_info(SystemInfoType::FairTicks as u64).unwrap_or(0);
    fair_ticks();
    while !OVER.load(Ordering::Acquire)
    {
        let before = crate::elapsed_us();
        thread_sleep(1).ok();
        let took = crate::elapsed_us().saturating_sub(before);
        let ticks = fair_ticks();
        if DELETING.load(Ordering::Acquire)
        {
            LONGEST_US.fetch_max(took, Ordering::Relaxed);
            MOST_TICKS.fetch_max(ticks, Ordering::Relaxed);
            TICKS.fetch_add(ticks, Ordering::Relaxed);
            SLEEPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    notification_send(a.done, PEER_DONE).ok();
    thread_exit();
}

/// Peer of [`woken_at_its_steps`]: wait for one wake after another until the
/// delete is over.
extern "C" fn waiter(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    while !OVER.load(Ordering::Acquire)
    {
        notification_wait(a.ping).ok();
        if DELETING.load(Ordering::Acquire)
        {
            SLEEPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    notification_send(a.done, PEER_DONE).ok();
    thread_exit();
}

/// Waker: wake the peer again and again until the delete is over, and once
/// after it.
extern "C" fn waker(arg: u64) -> !
{
    // SAFETY: arg is this child's ARGS entry, published before its start.
    let a: Args = unsafe { spawn::child_args(arg) };
    let mut wakes = 0u64;
    while !OVER.load(Ordering::Acquire)
    {
        notification_send(a.ping, 1).ok();
        wakes = wakes.saturating_add(1);
        let resume = crate::elapsed_us()
            .saturating_add(WAKE_PAUSE_US)
            .saturating_add(wakes / WAKES_PER_US);
        while crate::elapsed_us() < resume
        {
            core::hint::spin_loop();
        }
    }
    notification_send(a.ping, 1).ok();
    notification_send(a.done, WAKER_DONE).ok();
    thread_exit();
}

/// A `CSpace` retyped from a Memory piece of its own, full of copies.
struct Filled<'a>
{
    /// The capability to the `CSpace`, until the deleter gets it. Declared
    /// before the piece, which merges back only once the `CSpace` is gone.
    space: Owned,
    /// The notification a copy of which is in the first slot: sole once the
    /// release of the slots has begun.
    first: Owned,
    bulk: Owned,
    piece: Piece<'a>,
    /// The piece's available bytes without the `CSpace`.
    whole: u64,
}

impl<'a> Filled<'a>
{
    fn new(ctx: &'a TestContext, copies: u64) -> Result<Self, &'static str>
    {
        // The copies, the one of `first`, and the slots a general insert leaves
        // free; page 0 of the donation is the wrapper.
        let slots = copies
            .saturating_add(1)
            .saturating_add(CSPACE_IPC_RECV_RESERVE);
        let pages = crate::cspace_geometry::pages_to_cover(slots).saturating_add(1);
        let piece = Piece::split(ctx, pages)?;
        let whole = available(piece.cap)?;
        let filled = Self {
            space: Owned(
                cap_create_cspace(piece.cap, pages)
                    .map_err(|_| "cspace_release: create the CSpace failed")?,
            ),
            first: notification(ctx)?,
            bulk: notification(ctx)?,
            piece,
            whole,
        };
        cap_copy(filled.first.0, filled.space.0, RIGHTS_ALL)
            .map_err(|_| "cspace_release: copy the first capability failed")?;
        for _ in 0..copies
        {
            cap_copy(filled.bulk.0, filled.space.0, RIGHTS_ALL)
                .map_err(|_| "cspace_release: copy a capability failed")?;
        }
        Ok(filled)
    }

    /// Whether the release of the slots has begun and the teardown is not over.
    fn under_way(&self) -> Result<bool, &'static str>
    {
        let begun = cap_info(self.first.0, CAP_INFO_SOLE_REFERENCE)
            .map_err(|_| "cspace_release: cap_info(SOLE_REFERENCE) failed")?
            == 1;
        Ok(begun && available(self.piece.cap)? != self.whole)
    }

    /// Wait until the `CSpace`'s memory is back.
    fn wait_whole(&self) -> TestResult
    {
        spawn::wait_memory_baseline(
            self.piece.cap,
            self.whole,
            crate::scaled_polls(RECLAIM_POLLS),
        )
        .map_err(|_| "cspace_release: the CSpace's memory did not come back")
    }
}

fn available(memory: u64) -> Result<u64, &'static str>
{
    cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "cspace_release: cap_info(MEMORY_AVAILABLE) failed")
}

/// Create the deleter, not started, and move the capability to `filled`'s
/// `CSpace` into its own; the child and its arguments.
fn new_deleter(
    ctx: &TestContext,
    filled: &mut Filled<'_>,
    (calls, done): (u32, u64),
) -> Result<(spawn::SpawnedChild, Args), &'static str>
{
    let child = spawn::new_child_at(ctx, ctx.sched_control_cap, DELETER_PRIORITY, 0)?;
    let args = Args {
        target: give(&mut filled.space, &child)?,
        piece: cap_copy(filled.piece.cap, child.cs, RIGHTS_ALL)
            .map_err(|_| "cspace_release: copy the piece failed")?,
        calls,
        done: cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
            .map_err(|_| "cspace_release: copy done failed")?,
        ..NO_ARGS
    };
    Ok((child, args))
}

/// Move `cap` into the `CSpace` of `child`; its handle there.
fn give(cap: &mut Owned, child: &spawn::SpawnedChild) -> Result<u64, &'static str>
{
    let handle = cap_move(cap.0, child.cs)
        .map_err(|_| "cspace_release: move the CSpace to the deleter failed")?;
    cap.take();
    Ok(handle)
}

/// Start `child` as entry `index` of [`ARGS`] and [`STACKS`] on `cpu`.
fn start(
    child: &spawn::SpawnedChild,
    index: usize,
    entry: extern "C" fn(u64) -> !,
    args: Args,
    cpu: u32,
) -> TestResult
{
    // SAFETY: index < 3, and no child reads the entry: each runs once, after its
    // publish, and is reaped before the next attempt publishes again.
    let arg = unsafe { ARGS.publish(index, args) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through
    // `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), index) }?;
    // SAFETY: the stack is this child's own `ChildStack`, on which no other live
    // thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
}

/// Clear the statics for an attempt, before its children start.
fn reset()
{
    DELETING.store(false, Ordering::Relaxed);
    OVER.store(false, Ordering::Relaxed);
    for word in [
        &CALL_US,
        &FAILED,
        &LEFT_AT_RETURN,
        &LONGEST_US,
        &MOST_TICKS,
        &TICKS,
        &SLEEPS,
    ]
    {
        word.store(0, Ordering::Relaxed);
    }
}

/// Wait on `done` until every bit of `bits` was seen.
fn await_bits(done: u64, bits: u64) -> TestResult
{
    let mut seen = 0;
    for _ in 0..REPORT_WINDOWS
    {
        seen |= notification_wait_timeout(done, 5_000).unwrap_or(0);
        if seen & bits == bits
        {
            return Ok(());
        }
    }
    crate::log_u64("cspace_release: bits=", seen);
    Err("cspace_release: the children did not report")
}

/// Fail unless the deleter's calls returned `Ok` with the memory of `filled`
/// back.
fn check_deleted(filled: &Filled<'_>) -> TestResult
{
    if FAILED.load(Ordering::Relaxed) != 0
    {
        return Err("cspace_release: the delete failed");
    }
    if LEFT_AT_RETURN.load(Ordering::Relaxed) != filled.whole
    {
        return Err("cspace_release: the delete returned before the CSpace's memory was back");
    }
    Ok(())
}

/// Whether the case can run; logs a skip otherwise.
fn can_run(ctx: &TestContext) -> bool
{
    if ctx.sched_control_cap == 0
    {
        crate::log("cspace_release_continued SKIP (no SchedControl cap in initial cap set)");
        return false;
    }
    true
}

/// Twice the copies, up to [`MOST_COPIES`].
fn grown(copies: u64) -> Result<u64, &'static str>
{
    copies
        .checked_mul(2)
        .filter(|&grown| grown <= MOST_COPIES)
        .ok_or("cspace_release: no attempt up to the largest CSpace was conclusive")
}

/// The bound: a thread that outranks the deleter runs while the delete does.
pub fn gives_way(ctx: &TestContext) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let mut copies = FIRST_COPIES;
    let mut left = ATTEMPTS;
    while left != 0
    {
        release_beside_a_peer(ctx, copies)?;
        let call = TICKS.load(Ordering::Relaxed);
        let longest = MOST_TICKS.load(Ordering::Relaxed);
        crate::log_args(format_args!(
            "cspace_release: copies={copies} call_ticks={call} longest_sleep_ticks={longest} \
             sleeps={} call_us={} longest_sleep_us={}",
            SLEEPS.load(Ordering::Relaxed),
            CALL_US.load(Ordering::Relaxed),
            LONGEST_US.load(Ordering::Relaxed)
        ));
        if call < PEER_BOUND_TICKS.saturating_mul(CONCLUSIVE)
        {
            copies = grown(copies)?;
            continue;
        }
        if longest <= PEER_BOUND_TICKS
        {
            return Ok(());
        }
        left = left.saturating_sub(1);
    }
    Err("cspace_release: a thread that outranks the deleter waited past the bound")
}

/// One attempt of [`gives_way`].
fn release_beside_a_peer(ctx: &TestContext, copies: u64) -> TestResult
{
    reset();
    let mut filled = Filled::new(ctx, copies)?;
    let done = notification(ctx)?;
    let (deleter_child, args) = new_deleter(ctx, &mut filled, (1, done.0))?;
    let peer_child = spawn::new_child_at(ctx, ctx.sched_control_cap, PEER_PRIORITY, 0)?;
    let peer_done = cap_copy(done.0, peer_child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "cspace_release: copy done failed")?;
    start(
        &peer_child,
        PEER,
        peer,
        Args {
            done: peer_done,
            ..NO_ARGS
        },
        CPU,
    )?;
    start(&deleter_child, DELETER, deleter, args, CPU)?;
    await_bits(done.0, DELETER_DONE | PEER_DONE)?;
    check_deleted(&filled)
}

/// What a deleter under a run limit came to.
enum Held
{
    /// It is held in a fault with the release of its `CSpace` under way.
    UnderWay,
    /// Its calls returned first.
    Over,
}

/// Receive and resume the run-limit faults of the deleter until one finds the
/// release of `filled` under way, which leaves the deleter held, or the deleter
/// reports on `done`.
fn hold_under_way(
    ctx: &TestContext,
    filled: &Filled<'_>,
    (ep, done): (u64, u64),
) -> Result<Held, &'static str>
{
    let deadline = crate::elapsed_us()
        .saturating_add(crate::scaled_bound(REPORT_DEADLINE_MS).saturating_mul(1000));
    while crate::elapsed_us() < deadline
    {
        // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
        match unsafe { ipc::ipc_recv_timeout(ep, ctx.ipc_buf, crate::scaled_bound(FAULT_POLL_MS)) }
        {
            Ok(msg) =>
            {
                if msg.label != FAULT_LABEL
                    || msg.badge != HANDLER_BADGE
                    || msg.word(0) != FAULT_KIND_EXCEPTION
                    || msg.word(1) != FAULT_EXC_RUN_LIMIT
                {
                    return Err("cspace_release: the fault is not FAULT_EXC_RUN_LIMIT");
                }
                if filled.under_way()?
                {
                    return Ok(Held::UnderWay);
                }
                resume(ctx)?;
            }
            Err(e) if e == SyscallError::WouldBlock as i64 =>
            {
                if notification_try_wait(done).unwrap_or(0) & DELETER_DONE != 0
                {
                    return Ok(Held::Over);
                }
            }
            Err(_) => return Err("cspace_release: ipc_recv of a fault failed"),
        }
    }
    Err("cspace_release: the deleter did not finish in time")
}

/// Resume the thread the harness holds in a fault.
fn resume(ctx: &TestContext) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ctx.ipc_buf) }
        .map_err(|_| "cspace_release: the resume reply failed")
}

/// Start a deleter under a run limit whose faults come to `ep`.
fn start_limited(
    ctx: &TestContext,
    filled: &mut Filled<'_>,
    (calls, done): (u32, u64),
    ep: u64,
) -> Result<(spawn::SpawnedChild, Args), &'static str>
{
    let (child, args) = new_deleter(ctx, filled, (calls, done))?;
    crate::bind_fault_handler_classes(child.th, ep, HANDLER_BADGE, FAULT_CLASS_ALL)
        .map_err(|_| "cspace_release: binding the handler failed")?;
    thread_set_run_limit(child.th, ctx.sched_control_cap, LIMIT_TICKS)
        .map_err(|_| "cspace_release: thread_set_run_limit failed")?;
    Ok((child, args))
}

/// The deleter's thread is deleted in the middle of its call.
pub fn thread_ends(ctx: &TestContext) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let mut copies = FIRST_COPIES;
    loop
    {
        reset();
        let mut filled = Filled::new(ctx, copies)?;
        let (ep, done) = fault_caps(ctx)?;
        let (mut child, args) = start_limited(ctx, &mut filled, (1, done.0), ep.0)?;
        start(&child, DELETER, deleter, args, CPU)?;
        let held = hold_under_way(ctx, &filled, (ep.0, done.0))?;
        child
            .delete_thread()
            .map_err(|_| "cspace_release: delete the deleter failed")?;
        filled.wait_whole()?;
        if let Held::UnderWay = held
        {
            return Ok(());
        }
        copies = grown(copies)?;
    }
}

/// The endpoint a deleter's faults come to, and the notification it reports on.
fn fault_caps(ctx: &TestContext) -> Result<(Owned, Owned), &'static str>
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "cspace_release: create the fault endpoint failed")?;
    let ep = Owned(ep);
    Ok((ep, notification(ctx)?))
}

/// The deleter makes a delete of another `CSpace` between two entries of its
/// first.
pub fn another_delete(ctx: &TestContext) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let mut copies = FIRST_COPIES;
    loop
    {
        reset();
        let mut filled = Filled::new(ctx, copies)?;
        let mut second = Filled::new(ctx, copies)?;
        let (ep, done) = fault_caps(ctx)?;
        // The second call is the first one, made again.
        let (child, args) = start_limited(ctx, &mut filled, (2, done.0), ep.0)?;
        let other = give(&mut second.space, &child)?;
        start(&child, DELETER, deleter, args, CPU)?;
        let held = hold_under_way(ctx, &filled, (ep.0, done.0))?;
        if let Held::UnderWay = held
        {
            retarget(child.th, args.target, other)?;
            thread_set_run_limit(child.th, ctx.sched_control_cap, 0)
                .map_err(|_| "cspace_release: clearing the run limit failed")?;
            resume(ctx)?;
            await_bits(done.0, DELETER_DONE)?;
            check_deleted(&filled)?;
        }
        // The child's CSpace holds the second one until the retargeted call.
        drop(child);
        filled.wait_whole()?;
        second.wait_whole()?;
        if let Held::UnderWay = held
        {
            return Ok(());
        }
        copies = grown(copies)?;
    }
}

/// The deleter is stopped at many of its steps, and the reaper goes on.
pub fn woken_at_its_steps(ctx: &TestContext) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "cspace_release: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("cspace_release_continued::woken_at_its_steps SKIP (need 2+ CPUs)");
        return Ok(());
    }
    let mut wakes = 0u64;
    for _ in 0..CYCLES
    {
        release_woken(ctx)?;
        wakes = wakes.saturating_add(SLEEPS.load(Ordering::Relaxed));
    }
    crate::log_u64("cspace_release: wakes during the deletes=", wakes);
    Ok(())
}

/// One round of [`woken_at_its_steps`].
fn release_woken(ctx: &TestContext) -> TestResult
{
    reset();
    let mut filled = Filled::new(ctx, CYCLE_COPIES)?;
    let (ping, done) = (notification(ctx)?, notification(ctx)?);
    let (deleter_child, args) = new_deleter(ctx, &mut filled, (1, done.0))?;
    let peer = |priority, rights| {
        let child = spawn::new_child_at(ctx, ctx.sched_control_cap, priority, 0)?;
        let copy = |cap, rights| {
            cap_copy(cap, child.cs, rights)
                .map_err(|_| "cspace_release: copy a notification failed")
        };
        let args = Args {
            done: copy(done.0, RIGHTS_NTF_NOTIFY)?,
            ping: copy(ping.0, rights)?,
            ..NO_ARGS
        };
        Ok::<_, &'static str>((child, args))
    };
    let (waiter_child, waiter_args) = peer(PEER_PRIORITY, RIGHTS_NTF_WAIT)?;
    let (waker_child, waker_args) = peer(DELETER_PRIORITY, RIGHTS_NTF_NOTIFY)?;
    start(&waiter_child, PEER, waiter, waiter_args, CPU)?;
    start(&waker_child, WAKER, waker, waker_args, WAKER_CPU)?;
    start(&deleter_child, DELETER, deleter, args, CPU)?;
    await_bits(done.0, DELETER_DONE | PEER_DONE | WAKER_DONE)?;
    check_deleted(&filled)
}

/// A notification of the harness's.
fn notification(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "cspace_release: create a notification failed")
}

/// Make the held thread `th`, at a delete of `from`, delete `to`.
fn retarget(th: u64, from: u64, to: u64) -> TestResult
{
    let mut regs = [0u8; BUF];
    thread_read_regs(th, 0, &mut regs).map_err(|_| "cspace_release: thread_read_regs failed")?;
    if !ip_at_syscall(&regs) || spawn::reg_word(&regs, ARG0_OFFSET)? != from
    {
        return Err("cspace_release: the deleter is not held at its delete");
    }
    spawn::set_reg_word(&mut regs, ARG0_OFFSET, to)?;
    // SAFETY: the file was read from the thread and is changed only in the
    // argument of the call the thread makes next, which touches no memory of
    // ktest's.
    unsafe { thread_write_regs(th, &regs) }.map_err(|_| "cspace_release: thread_write_regs failed")
}
