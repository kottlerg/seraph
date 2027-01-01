// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/delete_continued.rs

//! Integration: the delete of the last capability to an object whose teardown is
//! long gives up its CPU between two steps of the teardown, and the teardown ends
//! whatever its thread does meanwhile (core/kernel/docs/capability-internals.md
//! § Teardown; core/kernel/docs/syscalls.md § Continued Syscalls,
//! § `SYS_CAP_DELETE` (31); core/kernel/docs/scheduler.md § Kernel-Mode Preemption
//! Points).
//!
//! The object is of one of two kinds ([`Kind`]), since the state of a teardown
//! lies in the page of a dying space, and of every other object in the deleting
//! thread. Each attempt makes one from a Memory piece of its own ([`Large`]), with
//! a `first` object that becomes sole (`CAP_INFO_SOLE_REFERENCE`) at the
//! teardown's first step, and the piece's available bytes are whole again at its
//! last:
//!
//! - [`CSPACE`]: a `CSpace` filled with a copy of one notification, then many
//!   copies of another. The release of the slots visits them in order.
//! - [`THREAD`]: a thread with many death observers of one event queue, then one
//!   of another, which the release visits newest first. The bindings hold the
//!   first queue's last references, so its storage, of up to 40 MiB, is cleared by
//!   the same teardown.
//!
//! A deleter thread, whose own `CSpace` holds the capability, deletes it.
//!
//! 1. **The bound** ([`gives_way`]). The deleter, a fair thread at
//!    [`DELETER_PRIORITY`], shares CPU [`CPU`] with a peer at [`PEER_PRIORITY`],
//!    a strict-priority level, which sleeps a millisecond at a time and counts
//!    the ticks of the CPU that found a fair thread, the deleter, running during
//!    each sleep (`SYS_SYSTEM_INFO(FairTicks)`). An attempt whose delete took at
//!    least [`CONCLUSIVE`] times the bound tells whether the peer waited for it:
//!    it passes when no sleep under way during the delete took more than
//!    [`PEER_BOUND_TICKS`]. A shorter one is inconclusive and made again
//!    ([`Sizes`]), with twice the size up to the largest, and there up to
//!    [`LARGEST_ATTEMPTS`] times.
//!    A CPU the host keeps off takes one tick each time the host runs it again,
//!    so the count holds what the deleter ran and not what the host took, which
//!    the logged times include, and a host that takes much of a delete leaves
//!    it inconclusive at any size. When the attempts run out and none was
//!    conclusive, the bound is not judged, and the case logs so: it passes when
//!    the peer ended [`MID_DELETE_SLEEPS`] sleeps during one delete, which takes
//!    no tick to show that the deleter gave way in the middle of it, and fails
//!    otherwise.
//!    A step that spins on a lock whose holder's CPU the host keeps off does take
//!    ticks, so one attempt past the bound is followed by others: the case fails
//!    by the bound when [`ATTEMPTS`] conclusive attempts pass it, or the attempts
//!    run out after one did, and none keeps it. A stretch with interrupts masked
//!    takes one tick, however long; `unit::teardown_windows` judges those.
//! 2. **The thread ends in the middle** ([`thread_ends`]). The deleter runs under
//!    a run limit of [`LIMIT_TICKS`] ticks, whose faults the harness receives. It
//!    resumes the deleter until a fault finds the teardown under way, and then
//!    deletes the thread: the piece must become whole all the same. An attempt
//!    whose delete ends before such a fault is inconclusive and made again, as in
//!    the first case; here, and in the third, the case fails when none finds one.
//! 3. **Another delete in between** ([`another_delete`]). The harness instead
//!    writes the handle of a second large object into the held thread's
//!    argument register, as an upcall handler that makes a delete of its own
//!    would, so the thread deletes that one while it owes the first. Both calls
//!    must return `Ok`, the first object's memory must be whole once its own
//!    delete, made again, returns, and the second's soon after.
//! 4. **To and fro** ([`woken_at_its_steps`]). A third thread, on another CPU,
//!    keeps waking the peer, now a waiter, on the deleter's CPU, so the deleter
//!    stops after few steps each time and the reaper takes the teardown on
//!    meanwhile, elsewhere where it can. In each of [`CYCLES`] rounds the
//!    memory must be whole when the delete returns, whoever made the last step.
//! 5. **Callers released on the way** ([`callers_end`]). As the fourth, of an
//!    endpoint whose last capability that can receive the deleter deletes while
//!    [`CALLERS`] threads wait in a call on it, more than a step releases. Every
//!    call must return `NoReceiver`.
//!
//! Defects caught: a kernel that runs the teardown to its end within the call
//! makes the peer wait for all of it, so every conclusive attempt passes the
//! bound, and no inconclusive one shows the peer running in the middle; one that
//! keeps the teardown on the thread that began it loses the object's memory with
//! the thread; one whose thread has room for one owed delete, and does not say so
//! to a second, goes on with the wrong teardown or returns before the memory is
//! back; one that returns from a continued delete before the end leaves the piece
//! short at the deleter's report; one that lets the deleter and the reaper take
//! the same teardown, or frees what holds its state under either, faults, hangs
//! or loses memory in the fourth case; and one that forgets how far the release
//! of the callers came leaves one waiting.
//!
//! Needs the `SchedControl` cap (skips otherwise), and one CPU, two for the last
//! two cases.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    MsgRegs, cap_bind_death, cap_copy, cap_create_cspace, cap_create_endpoint,
    cap_create_notification, cap_create_thread, cap_delete, cap_info, cap_move,
    event_queue_create_observed, notification_send, notification_try_wait, notification_wait,
    notification_wait_timeout, raw_ipc_call, system_info, thread_exit, thread_read_regs,
    thread_set_run_limit, thread_sleep, thread_write_regs,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_SOLE_REFERENCE, CSPACE_IPC_RECV_RESERVE,
    EVENT_QUEUE_MAX_CAPACITY, FAULT_CLASS_ALL, FAULT_EXC_RUN_LIMIT, FAULT_KIND_EXCEPTION,
    FAULT_LABEL, FAULT_REPLY_RESUME, PAGE_SIZE, RIGHTS_ALL, RIGHTS_EP_SEND, RIGHTS_NTF_NOTIFY,
    RIGHTS_NTF_WAIT, SYS_IPC_CALL, SyscallError, SystemInfoType, event_queue_retype_bytes,
};

use crate::alias_span::{ARG0_OFFSET, ip_at_syscall};
use crate::unit::teardown_windows::{Owned, Piece};
use crate::{ChildStack, GuardedStack, TestContext, TestResult, spawn};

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
/// The inconclusive attempts at the largest size of a kind ([`Sizes`]).
const LARGEST_ATTEMPTS: u32 = 16;
/// The sleeps of the peer ended during one delete that show the deleter giving
/// way in the middle of it. Under a kernel that runs the delete to its end
/// within the call, one sleep ends at the call's return, and one may end between
/// the deleter's mark and its call; the rest is margin for a host that stops the
/// CPU at the marks.
const MID_DELETE_SLEEPS: u64 = 4;

/// A kind of object whose teardown is long.
#[derive(Clone, Copy)]
pub struct Kind
{
    name: &'static str,
    /// The size of the object of the first attempt.
    first: u64,
    /// The largest size a later attempt takes.
    most: u64,
    /// The size of the object of each round of [`woken_at_its_steps`].
    cycle: u64,
    make: for<'a> fn(&'a TestContext, u64) -> Result<Large<'a>, &'static str>,
}

/// A `CSpace`, by its copies: at most 37 MiB of slots.
pub const CSPACE: Kind = Kind {
    name: "cspace",
    first: 32_768,
    most: 16 * 32_768,
    cycle: 4096,
    make: large_cspace,
};
/// A thread, by its death observers: at most as many as one queue has nodes.
pub const THREAD: Kind = Kind {
    name: "thread",
    first: 131_072,
    most: EVENT_QUEUE_MAX_CAPACITY as u64,
    cycle: 16_384,
    make: large_thread,
};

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
/// 1 ms polls the memory of an object left to the reaper takes at most.
const RECLAIM_POLLS: u32 = 20_000;

/// Rounds of [`woken_at_its_steps`].
const CYCLES: u32 = 32;
/// The callers of [`callers_end`]: the kernel releases 16 in a step.
const CALLERS: usize = 48;
/// Rounds of [`callers_end`].
const CALLER_ROUNDS: u32 = 8;
/// 1 ms polls a caller takes at most to wait in its call, and to exit after it.
const CALLER_POLLS: u32 = 5000;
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
/// Whether the first object's memory was whole when the deleter's last call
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
    /// The piece the target was retyped from, there too; 0 for none.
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

/// A caller's stack: it makes one call.
type CallerStack = GuardedStack<1>;
static mut CALLER_STACKS: [CallerStack; CALLERS] = [const { CallerStack::ZERO }; CALLERS];
/// The callers whose call returned `NoReceiver`.
static RELEASED: AtomicU64 = AtomicU64::new(0);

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

/// Caller of [`callers_end`]: call `ep` once.
extern "C" fn caller(ep: u64) -> !
{
    let ended = raw_ipc_call(ep, 0, 0, 0, &MsgRegs::default());
    if matches!(ended, Err(e) if e == SyscallError::NoReceiver as i64)
    {
        RELEASED.fetch_add(1, Ordering::Relaxed);
    }
    thread_exit();
}

/// An object whose teardown is long, retyped from a Memory piece of its own.
struct Large<'a>
{
    /// The capability to the object, until the deleter gets it. Declared before
    /// the piece, which merges back only once the object is gone.
    object: Owned,
    /// What the teardown releases first: sole once it has begun.
    first: Owned,
    piece: Piece<'a>,
    /// The piece's available bytes without the object.
    whole: u64,
}

impl Large<'_>
{
    /// Whether the teardown has begun and is not over.
    fn under_way(&self) -> Result<bool, &'static str>
    {
        let begun = cap_info(self.first.0, CAP_INFO_SOLE_REFERENCE)
            .map_err(|_| "delete_continued: cap_info(SOLE_REFERENCE) failed")?
            == 1;
        Ok(begun && available(self.piece.cap)? != self.whole)
    }

    /// Wait until the object's memory is back.
    fn wait_whole(&self) -> TestResult
    {
        spawn::wait_memory_baseline(
            self.piece.cap,
            self.whole,
            crate::scaled_polls(RECLAIM_POLLS),
        )
        .map_err(|_| "delete_continued: the object's memory did not come back")
    }
}

/// A `CSpace` with `copies` copies, and one of `first` before them.
fn large_cspace(ctx: &TestContext, copies: u64) -> Result<Large<'_>, &'static str>
{
    // The copies, the one of `first`, and the slots a general insert leaves
    // free; page 0 of the donation is the wrapper.
    let slots = copies
        .saturating_add(1)
        .saturating_add(CSPACE_IPC_RECV_RESERVE);
    let pages = crate::cspace_geometry::pages_to_cover(slots).saturating_add(1);
    let piece = Piece::split(ctx, pages)?;
    let whole = available(piece.cap)?;
    let large = Large {
        object: Owned(
            cap_create_cspace(piece.cap, pages)
                .map_err(|_| "delete_continued: create the CSpace failed")?,
        ),
        first: notification(ctx)?,
        piece,
        whole,
    };
    cap_copy(large.first.0, large.object.0, RIGHTS_ALL)
        .map_err(|_| "delete_continued: copy the first capability failed")?;
    let bulk = notification(ctx)?;
    for _ in 0..copies
    {
        cap_copy(bulk.0, large.object.0, RIGHTS_ALL)
            .map_err(|_| "delete_continued: copy a capability failed")?;
    }
    Ok(large)
}

/// A thread, never started, with `observers` death observers of a queue in the
/// piece that only they hold, and then one of `first`.
fn large_thread(ctx: &TestContext, observers: u64) -> Result<Large<'_>, &'static str>
{
    let nodes =
        u32::try_from(observers).map_err(|_| "delete_continued: observer count out of range")?;
    let thread_bytes = system_info(SystemInfoType::ThreadRetypeBytes as u64)
        .map_err(|_| "delete_continued: system_info(ThreadRetypeBytes) failed")?;
    let pages = event_queue_retype_bytes(1, observers)
        .div_ceil(PAGE_SIZE)
        .saturating_add(thread_bytes.div_ceil(PAGE_SIZE));
    let piece = Piece::split(ctx, pages)?;
    let whole = available(piece.cap)?;
    let queue = |memory, nodes| {
        event_queue_create_observed(memory, 1, nodes)
            .map(Owned)
            .map_err(|_| "delete_continued: create a queue failed")
    };
    // Declared after the piece, so dropped before it on a failure below.
    let bulk = queue(piece.cap, nodes)?;
    let object = cap_create_thread(piece.cap, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map(Owned)
        .map_err(|_| "delete_continued: create the thread failed")?;
    let bind = |queue: &Owned, correlator| {
        cap_bind_death(object.0, queue.0, correlator)
            .map_err(|_| "delete_continued: bind an observer failed")
    };
    for correlator in 0..observers
    {
        bind(&bulk, correlator)?;
    }
    let first = queue(ctx.memory_base, 1)?;
    bind(&first, 0)?;
    Ok(Large {
        object,
        first,
        piece,
        whole,
    })
}

fn available(memory: u64) -> Result<u64, &'static str>
{
    cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "delete_continued: cap_info(MEMORY_AVAILABLE) failed")
}

/// Create the deleter, not started, and move the capability to `large`'s object
/// into its `CSpace`; the child and its arguments.
fn new_deleter(
    ctx: &TestContext,
    large: &mut Large<'_>,
    (calls, done): (u32, u64),
) -> Result<(spawn::SpawnedChild, Args), &'static str>
{
    let (child, args) = new_deleter_of(ctx, &mut large.object, (calls, done))?;
    let piece = cap_copy(large.piece.cap, child.cs, RIGHTS_ALL)
        .map_err(|_| "delete_continued: copy the piece failed")?;
    Ok((child, Args { piece, ..args }))
}

/// [`new_deleter`], of the capability `target`, with no piece to read.
fn new_deleter_of(
    ctx: &TestContext,
    target: &mut Owned,
    (calls, done): (u32, u64),
) -> Result<(spawn::SpawnedChild, Args), &'static str>
{
    let child = spawn::new_child_at(ctx, ctx.sched_control_cap, DELETER_PRIORITY, 0)?;
    let args = Args {
        target: give(target, &child)?,
        calls,
        done: cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
            .map_err(|_| "delete_continued: copy done failed")?,
        ..NO_ARGS
    };
    Ok((child, args))
}

/// Move `cap` into the `CSpace` of `child`; its handle there.
fn give(cap: &mut Owned, child: &spawn::SpawnedChild) -> Result<u64, &'static str>
{
    let handle = cap_move(cap.0, child.cs)
        .map_err(|_| "delete_continued: move the capability to the deleter failed")?;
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
    crate::log_u64("delete_continued: bits=", seen);
    Err("delete_continued: the children did not report")
}

/// Fail unless the deleter's calls returned `Ok` with the memory of `large`
/// back.
fn check_deleted(large: &Large<'_>) -> TestResult
{
    if FAILED.load(Ordering::Relaxed) != 0
    {
        return Err("delete_continued: the delete failed");
    }
    if LEFT_AT_RETURN.load(Ordering::Relaxed) != large.whole
    {
        return Err("delete_continued: the delete returned before the object's memory was back");
    }
    Ok(())
}

/// Whether the case can run; logs a skip otherwise.
fn can_run(ctx: &TestContext) -> bool
{
    if ctx.sched_control_cap == 0
    {
        crate::log("delete_continued SKIP (no SchedControl cap in initial cap set)");
        return false;
    }
    true
}

/// The sizes of a case's attempts: twice as large after each inconclusive one, up
/// to the largest of the kind, which is then tried [`LARGEST_ATTEMPTS`] times,
/// since a host that takes time from the guest can spoil any one of them.
struct Sizes
{
    /// The size of the next attempt.
    size: u64,
    most: u64,
    /// The attempts left at the largest size.
    left: u32,
}

impl Sizes
{
    fn new(kind: &Kind) -> Self
    {
        Self {
            size: kind.first,
            most: kind.most,
            left: LARGEST_ATTEMPTS,
        }
    }

    /// Go on after an inconclusive attempt; `false` when no attempt is left.
    fn advance(&mut self) -> bool
    {
        if let Some(grown) = self.size.checked_mul(2).filter(|&grown| grown <= self.most)
        {
            self.size = grown;
            return true;
        }
        self.left = self.left.saturating_sub(1);
        self.left != 0
    }

    /// [`Sizes::advance`], for a case that fails when no attempt is left.
    fn advance_or_fail(&mut self) -> TestResult
    {
        if self.advance()
        {
            Ok(())
        }
        else
        {
            Err("delete_continued: no attempt up to the largest object was conclusive")
        }
    }
}

/// The bound: a thread that outranks the deleter runs while the delete does.
pub fn gives_way(ctx: &TestContext, kind: Kind) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let mut sizes = Sizes::new(&kind);
    let mut left = ATTEMPTS;
    // The most sleeps of the peer that ended during one inconclusive delete.
    let mut most_sleeps = 0;
    while left != 0
    {
        release_beside_a_peer(ctx, &kind, sizes.size)?;
        let call = TICKS.load(Ordering::Relaxed);
        let longest = MOST_TICKS.load(Ordering::Relaxed);
        let sleeps = SLEEPS.load(Ordering::Relaxed);
        crate::log_args(format_args!(
            "delete_continued: {} size={} call_ticks={call} longest_sleep_ticks={longest} \
             sleeps={sleeps} call_us={} longest_sleep_us={}",
            kind.name,
            sizes.size,
            CALL_US.load(Ordering::Relaxed),
            LONGEST_US.load(Ordering::Relaxed)
        ));
        if call < PEER_BOUND_TICKS.saturating_mul(CONCLUSIVE)
        {
            most_sleeps = most_sleeps.max(sleeps);
            if sizes.advance()
            {
                continue;
            }
            if left == ATTEMPTS
            {
                return judge_unmeasured(&kind, most_sleeps);
            }
            // The bound was measured, and passed each time.
            break;
        }
        if longest <= PEER_BOUND_TICKS
        {
            return Ok(());
        }
        left = left.saturating_sub(1);
    }
    Err("delete_continued: a thread that outranks the deleter waited past the bound")
}

/// The verdict of [`gives_way`] when no attempt is left and none measured the
/// bound: whether the peer ran in the middle of a delete, in the one during which
/// most of its sleeps ended, `sleeps`.
fn judge_unmeasured(kind: &Kind, sleeps: u64) -> TestResult
{
    crate::log_args(format_args!(
        "delete_continued: {} bound not measured, the deletes took too few ticks; most sleeps \
         during one={sleeps}",
        kind.name
    ));
    if sleeps >= MID_DELETE_SLEEPS
    {
        Ok(())
    }
    else
    {
        Err("delete_continued: no delete was seen to give way to a thread that outranks it")
    }
}

/// One attempt of [`gives_way`].
fn release_beside_a_peer(ctx: &TestContext, kind: &Kind, size: u64) -> TestResult
{
    reset();
    let mut large = (kind.make)(ctx, size)?;
    let done = notification(ctx)?;
    let (deleter_child, args) = new_deleter(ctx, &mut large, (1, done.0))?;
    let peer_child = spawn::new_child_at(ctx, ctx.sched_control_cap, PEER_PRIORITY, 0)?;
    let peer_done = cap_copy(done.0, peer_child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "delete_continued: copy done failed")?;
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
    check_deleted(&large)
}

/// What a deleter under a run limit came to.
enum Limited
{
    /// It is held in a fault.
    Held,
    /// Its calls returned first.
    Over,
}

/// Receive and resume the run-limit faults of the deleter until `holds` says so
/// of one, which leaves the deleter held, or the deleter reports on `done`.
fn resume_until(
    ctx: &TestContext,
    (ep, done): (u64, u64),
    holds: impl Fn() -> Result<bool, &'static str>,
) -> Result<Limited, &'static str>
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
                    return Err("delete_continued: the fault is not FAULT_EXC_RUN_LIMIT");
                }
                if holds()?
                {
                    return Ok(Limited::Held);
                }
                resume(ctx)?;
            }
            Err(e) if e == SyscallError::WouldBlock as i64 =>
            {
                if notification_try_wait(done).unwrap_or(0) & DELETER_DONE != 0
                {
                    return Ok(Limited::Over);
                }
            }
            Err(_) => return Err("delete_continued: ipc_recv of a fault failed"),
        }
    }
    Err("delete_continued: the deleter did not finish in time")
}

/// Resume the thread the harness holds in a fault.
fn resume(ctx: &TestContext) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ctx.ipc_buf) }
        .map_err(|_| "delete_continued: the resume reply failed")
}

/// Start a deleter under a run limit whose faults come to `ep`.
fn start_limited(
    ctx: &TestContext,
    large: &mut Large<'_>,
    (calls, done): (u32, u64),
    ep: u64,
) -> Result<(spawn::SpawnedChild, Args), &'static str>
{
    let (child, args) = new_deleter(ctx, large, (calls, done))?;
    crate::bind_fault_handler_classes(child.th, ep, HANDLER_BADGE, FAULT_CLASS_ALL)
        .map_err(|_| "delete_continued: binding the handler failed")?;
    thread_set_run_limit(child.th, ctx.sched_control_cap, LIMIT_TICKS)
        .map_err(|_| "delete_continued: thread_set_run_limit failed")?;
    Ok((child, args))
}

/// The deleter's thread is deleted in the middle of its call.
pub fn thread_ends(ctx: &TestContext, kind: Kind) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let mut sizes = Sizes::new(&kind);
    loop
    {
        reset();
        let mut large = (kind.make)(ctx, sizes.size)?;
        let (ep, done) = fault_caps(ctx)?;
        let (mut child, args) = start_limited(ctx, &mut large, (1, done.0), ep.0)?;
        start(&child, DELETER, deleter, args, CPU)?;
        let held = resume_until(ctx, (ep.0, done.0), || large.under_way())?;
        child
            .delete_thread()
            .map_err(|_| "delete_continued: delete the deleter failed")?;
        large.wait_whole()?;
        if let Limited::Held = held
        {
            return Ok(());
        }
        sizes.advance_or_fail()?;
    }
}

/// The endpoint a deleter's faults come to, and the notification it reports on.
fn fault_caps(ctx: &TestContext) -> Result<(Owned, Owned), &'static str>
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "delete_continued: create the fault endpoint failed")?;
    let ep = Owned(ep);
    Ok((ep, notification(ctx)?))
}

/// The deleter makes a delete of a second object, of kind `second`, between two
/// entries of its first.
pub fn another_delete(ctx: &TestContext, kind: Kind, second: Kind) -> TestResult
{
    if !can_run(ctx)
    {
        return Ok(());
    }
    let mut sizes = Sizes::new(&kind);
    loop
    {
        reset();
        let mut large = (kind.make)(ctx, sizes.size)?;
        let mut other = (second.make)(ctx, second.first)?;
        let (ep, done) = fault_caps(ctx)?;
        // The second call is the first one, made again.
        let (child, args) = start_limited(ctx, &mut large, (2, done.0), ep.0)?;
        let handle = give(&mut other.object, &child)?;
        start(&child, DELETER, deleter, args, CPU)?;
        let held = resume_until(ctx, (ep.0, done.0), || large.under_way())?;
        if let Limited::Held = held
        {
            retarget(child.th, args.target, handle)?;
            resume(ctx)?;
            // The limit goes on, so the second delete stops at a step too, and
            // finds the thread's room taken by the first.
            resume_until(ctx, (ep.0, done.0), || Ok(false))?;
            check_deleted(&large)?;
        }
        // The child's CSpace holds the second one until the retargeted call.
        drop(child);
        large.wait_whole()?;
        other.wait_whole()?;
        if let Limited::Held = held
        {
            return Ok(());
        }
        sizes.advance_or_fail()?;
    }
}

/// Whether a case that wakes the peer from a second CPU can run; logs a skip
/// otherwise.
fn can_wake(ctx: &TestContext, case: &str) -> Result<bool, &'static str>
{
    if !can_run(ctx)
    {
        return Ok(false);
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "delete_continued: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log_args(format_args!("delete_continued::{case} SKIP (need 2+ CPUs)"));
        return Ok(false);
    }
    Ok(true)
}

/// The deleter is stopped at many of its steps, and the reaper goes on.
pub fn woken_at_its_steps(ctx: &TestContext, kind: Kind) -> TestResult
{
    if !can_wake(ctx, "woken_at_its_steps")?
    {
        return Ok(());
    }
    let mut wakes = 0u64;
    for _ in 0..CYCLES
    {
        reset();
        let mut large = (kind.make)(ctx, kind.cycle)?;
        let done = notification(ctx)?;
        let deleter = new_deleter(ctx, &mut large, (1, done.0))?;
        delete_woken(ctx, deleter, done.0)?;
        check_deleted(&large)?;
        wakes = wakes.saturating_add(SLEEPS.load(Ordering::Relaxed));
    }
    crate::log_args(format_args!(
        "delete_continued: {} wakes during the deletes={wakes}",
        kind.name
    ));
    Ok(())
}

/// Run the deleter `child`, which reports on `done`, while the waker keeps the
/// peer waking on its CPU, until all three are done.
fn delete_woken(
    ctx: &TestContext,
    (deleter_child, args): (spawn::SpawnedChild, Args),
    done: u64,
) -> TestResult
{
    let ping = notification(ctx)?;
    let peer = |priority, rights| {
        let child = spawn::new_child_at(ctx, ctx.sched_control_cap, priority, 0)?;
        let copy = |cap, rights| {
            cap_copy(cap, child.cs, rights)
                .map_err(|_| "delete_continued: copy a notification failed")
        };
        let args = Args {
            done: copy(done, RIGHTS_NTF_NOTIFY)?,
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
    await_bits(done, DELETER_DONE | PEER_DONE | WAKER_DONE)
}

/// The delete of an endpoint's last capability that can receive releases every
/// caller, whoever makes its steps.
pub fn callers_end(ctx: &TestContext) -> TestResult
{
    if !can_wake(ctx, "callers_end")?
    {
        return Ok(());
    }
    for _ in 0..CALLER_ROUNDS
    {
        callers_end_once(ctx)?;
    }
    Ok(())
}

/// One round of [`callers_end`].
fn callers_end_once(ctx: &TestContext) -> TestResult
{
    reset();
    RELEASED.store(0, Ordering::Relaxed);
    let mut ep = Owned(
        cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "delete_continued: create the endpoint failed")?,
    );
    let mut callers = [const { spawn::SpawnedChild::EMPTY }; CALLERS];
    for (index, child) in callers.iter_mut().enumerate()
    {
        *child = spawn::new_child(ctx)?;
        let send = cap_copy(ep.0, child.cs, RIGHTS_EP_SEND)
            .map_err(|_| "delete_continued: copy the endpoint failed")?;
        // SAFETY: `CALLER_STACKS` is a static array of stacks, reached only
        // through `addr_of!`.
        let stack = unsafe { CallerStack::top_at(core::ptr::addr_of!(CALLER_STACKS), index) }?;
        // SAFETY: the stack is this child's own, on which no other live thread
        // runs: the round before reaped its children.
        unsafe { spawn::configure_and_start(child, caller, stack, send) }?;
        spawn::wait_until_in_syscall(child.th, SYS_IPC_CALL, crate::scaled_polls(CALLER_POLLS))?;
    }
    let done = notification(ctx)?;
    let deleter = new_deleter_of(ctx, &mut ep, (1, done.0))?;
    delete_woken(ctx, deleter, done.0)?;
    if FAILED.load(Ordering::Relaxed) != 0
    {
        return Err("delete_continued: the delete failed");
    }
    for child in &callers
    {
        spawn::wait_until_exited(child.th, crate::scaled_polls(CALLER_POLLS))
            .map_err(|_| "delete_continued: a caller still waits")?;
    }
    if RELEASED.load(Ordering::Relaxed) != CALLERS as u64
    {
        return Err("delete_continued: a call did not return NoReceiver");
    }
    Ok(())
}

/// A notification of the harness's.
fn notification(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "delete_continued: create a notification failed")
}

/// Make the held thread `th`, at a delete of `from`, delete `to`.
fn retarget(th: u64, from: u64, to: u64) -> TestResult
{
    let mut regs = [0u8; BUF];
    thread_read_regs(th, 0, &mut regs).map_err(|_| "delete_continued: thread_read_regs failed")?;
    if !ip_at_syscall(&regs) || spawn::reg_word(&regs, ARG0_OFFSET)? != from
    {
        return Err("delete_continued: the deleter is not held at its delete");
    }
    spawn::set_reg_word(&mut regs, ARG0_OFFSET, to)?;
    // SAFETY: the file was read from the thread and is changed only in the
    // argument of the call the thread makes next, which touches no memory of
    // ktest's.
    unsafe { thread_write_regs(th, &regs) }
        .map_err(|_| "delete_continued: thread_write_regs failed")
}
