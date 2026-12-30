// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/receive_wakes.rs

//! Integration: a revoke, a move and a call that end receives wake one batch of
//! the receivers themselves, however many wait, and lose none of the others
//! (core/kernel/docs/syscalls.md § Continued Syscalls;
//! core/kernel/docs/ipc-internals.md § Wait Queues, Interrupt drain).
//!
//! [`RECEIVERS`] receivers wait through the capabilities the call ends the
//! receives of ([`Way`]). They are pinned to CPU [`CPU`], at [`RECEIVER_PRIORITY`],
//! a strict-priority level, and so is the caller, a fair thread. None of them can
//! run before the caller's call leaves the CPU, and from then until the last of
//! those woken by it has run no fair thread runs there. The first to run yields
//! until no more of them do and then counts those that have: the receivers the call
//! woke in one go. The reaper, a fair thread too, wakes the others, and is kept off
//! the other CPUs by hogs until the count is taken.
//!
//! The count passes when it is no more than a batch ([`BATCH`]) and one receiver an
//! endpoint, the one that waits in the CPU's slot for it and whose receive the cut
//! ends. No time is measured, so neither the machine's speed nor a host that keeps
//! a CPU off changes it. On a boot with more CPUs than hogs the reaper can wake
//! others meanwhile, so there the count is only logged.
//!
//! Every receive must return `Interrupted` in the end. The revoke is of a subtree
//! larger than one call frees and is called once until then, so it also shows that
//! the receivers of a revoke whose caller never goes on are woken.
//!
//! Defects caught: a call that wakes every receiver counts them all; one that wakes
//! a batch for each endpoint counts as many batches in the call that sends
//! capabilities on several; and one that leaves the rest to nobody leaves
//! receivers waiting.
//!
//! Needs the `SchedControl` cap (skips otherwise). Runs on a single CPU.

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_create_endpoint, cap_create_notification, cap_create_thread, cap_derive, cap_move,
    cap_revoke, cap_revoke_all, notification_send, notification_wait_timeout, raw_ipc_recv,
    system_info, thread_exit, thread_yield,
};
use syscall_abi::{
    MSG_CAP_SLOTS_MAX, RIGHTS_EP_RECEIVE, SYS_IPC_RECV, SyscallError, SystemInfoType,
};

use crate::unit::reaper::{HOGS, Hogs};
use crate::unit::teardown_windows::Owned;
use crate::{ChildStack, GuardedStack, IpcPage, TestContext, TestResult, spawn};

/// How the caller ends the receives.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Way
{
    /// `cap_revoke` of the capability theirs is derived from.
    Revoke,
    /// `cap_move` of theirs.
    Move,
    /// An IPC call that carries theirs, on as many endpoints as a message can.
    Call,
}

impl Way
{
    fn name(self) -> &'static str
    {
        match self
        {
            Self::Revoke => "revoke",
            Self::Move => "move",
            Self::Call => "call",
        }
    }

    /// The endpoints the receivers wait on, in equal parts.
    fn endpoints(self) -> usize
    {
        match self
        {
            Self::Revoke | Self::Move => 1,
            Self::Call => MSG_CAP_SLOTS_MAX,
        }
    }
}

/// The receivers: more than a batch on one endpoint, and more than one on all but
/// one.
const RECEIVERS: usize = 48;
/// The receivers the kernel wakes in a batch (its `DRAIN_BATCH_WAITERS`).
const BATCH: u64 = 16;
/// Capabilities the revoke frees beside the receivers', after theirs: with it, more
/// than one call frees (the kernel's `MAX_REVOKE_EDITS`, 256).
const OTHERS: usize = 300;
/// Level of the caller: the highest fair one.
const CALLER_PRIORITY: u8 = 20;
/// Level of the receivers: a strict-priority one, below the harness's.
const RECEIVER_PRIORITY: u8 = 22;
/// The CPU of the caller and the receivers, which has no hog.
const CPU: u32 = 0;
/// 1 ms polls a receiver takes at most to wait, and to exit once woken.
const POLLS: u32 = 5000;
/// The harness's wait for a report or for the call (ms), before
/// [`crate::scaled_bound`].
const REPORT_MS: u64 = 10_000;

/// `done` bit: the first receiver has counted.
const COUNTED: u64 = 1 << 0;
/// `done` bit: the caller's call has returned.
const RETURNED: u64 = 1 << 1;

/// A receiver's stack: it makes one call.
type ReceiverStack = GuardedStack<1>;
static mut RECEIVER_STACKS: [ReceiverStack; RECEIVERS] = [const { ReceiverStack::ZERO }; RECEIVERS];
static mut CALLER_STACK: ChildStack = ChildStack::ZERO;
static mut CALLER_PAGE: IpcPage = IpcPage::ZERO;

/// Receivers whose receive has returned.
static WOKEN: AtomicU64 = AtomicU64::new(0);
/// Those whose receive returned anything but `Interrupted`.
static WRONG: AtomicU64 = AtomicU64::new(0);
/// The receivers that had run when no more did.
static FIRST_RUN: AtomicU64 = AtomicU64::new(0);
/// The notification the children report on. They run in ktest's own `CSpace`.
static DONE: AtomicU64 = AtomicU64::new(0);
/// 0 when the caller's call returned what it should, else what it returned.
static RESULT: AtomicU64 = AtomicU64::new(0);

/// What the caller is given.
#[derive(Clone, Copy)]
struct Call
{
    way: Way,
    /// The capabilities the receivers wait through.
    theirs: [u64; MSG_CAP_SLOTS_MAX],
    /// [`Way::Revoke`]: the capability to revoke. [`Way::Move`]: the `CSpace` to
    /// move to. [`Way::Call`]: the endpoint to call.
    to: u64,
}

static CALL: spawn::ArgBlock<Call, 1> = spawn::ArgBlock::new(Call {
    way: Way::Revoke,
    theirs: [0; MSG_CAP_SLOTS_MAX],
    to: 0,
});

/// Receiver: wait on `ep` once. The first that is woken counts those that ran
/// before the CPU went to another level.
extern "C" fn receiver(ep: u64) -> !
{
    let ended = raw_ipc_recv(ep);
    if !matches!(ended, Err(e) if e == SyscallError::Interrupted as i64)
    {
        WRONG.fetch_add(1, Ordering::Relaxed);
    }
    if WOKEN.fetch_add(1, Ordering::AcqRel) == 0
    {
        let mut seen = 0;
        while seen != WOKEN.load(Ordering::Acquire)
        {
            seen = WOKEN.load(Ordering::Acquire);
            thread_yield().ok();
        }
        FIRST_RUN.store(seen, Ordering::Release);
        notification_send(DONE.load(Ordering::Relaxed), COUNTED).ok();
    }
    thread_exit();
}

/// Caller: end the receives once.
extern "C" fn caller(arg: u64) -> !
{
    // SAFETY: arg is this child's CALL entry, published before its start.
    let call: Call = unsafe { spawn::child_args(arg) };
    let ended = match call.way
    {
        // It has more to free, and is not called again here.
        Way::Revoke => match cap_revoke(call.to)
        {
            Err(e) if e == SyscallError::Interrupted as i64 => Ok(()),
            Err(e) => Err(e),
            Ok(()) => Err(i64::MIN),
        },
        Way::Move => cap_move(call.theirs[0], call.to).map(drop),
        Way::Call =>
        {
            let message = call
                .theirs
                .iter()
                .fold(IpcMessage::builder(0), |message, &cap| message.cap(cap))
                .build();
            let page = IpcPage::addr(core::ptr::addr_of_mut!(CALLER_PAGE)) as *mut u64;
            // SAFETY: the page is the IPC buffer this thread was created with.
            unsafe { ipc::ipc_call(call.to, &message, page) }.map(drop)
        }
    };
    RESULT.store(ended.err().unwrap_or(0).cast_unsigned(), Ordering::Relaxed);
    notification_send(DONE.load(Ordering::Relaxed), RETURNED).ok();
    thread_exit();
}

/// One call by `way`, beside receivers that outrank the caller.
pub fn run(ctx: &TestContext, way: Way) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("receive_wakes SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    for word in [&WOKEN, &WRONG, &FIRST_RUN, &RESULT]
    {
        word.store(0, Ordering::Relaxed);
    }
    let done = Owned(
        cap_create_notification(ctx.memory_base)
            .map_err(|_| "receive_wakes: create the notification failed")?,
    );
    DONE.store(done.0, Ordering::Relaxed);

    // `theirs` are derived from `parents`, whose revoke reaches them wherever they
    // go, and leaves an endpoint its first capability with the Receive right.
    let mut endpoints = [const { Owned(0) }; MSG_CAP_SLOTS_MAX];
    let mut parents = [const { Owned(0) }; MSG_CAP_SLOTS_MAX];
    let mut theirs = [0; MSG_CAP_SLOTS_MAX];
    for ((ep, parent), cap) in endpoints
        .iter_mut()
        .zip(&mut parents)
        .zip(&mut theirs)
        .take(way.endpoints())
    {
        *ep = endpoint(ctx)?;
        *parent = Owned(derive(ep.0)?);
        if way == Way::Revoke
        {
            // A revoke frees the newest first.
            for _ in 0..OTHERS
            {
                derive(parent.0)?;
            }
        }
        *cap = derive(parent.0)?;
    }
    let called = endpoint(ctx)?;
    let to = match way
    {
        Way::Revoke => parents[0].0,
        Way::Move => ctx.cspace_cap,
        Way::Call => called.0,
    };
    let ended = end_beside_receivers(ctx, Call { way, theirs, to }, (called.0, done.0));
    for parent in parents.iter().take(way.endpoints())
    {
        cap_revoke_all(parent.0).map_err(|_| "receive_wakes: the last revoke failed")?;
    }
    ended
}

/// Start the receivers, let the caller make its `call`, and check who ran.
fn end_beside_receivers(ctx: &TestContext, call: Call, waits: (u64, u64)) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "receive_wakes: system_info(CpuCount) failed")?;
    let mut receivers = [const { spawn::SpawnedChild::EMPTY }; RECEIVERS];
    start_receivers(ctx, &mut receivers, &call)?;
    make_call(ctx, call, waits, u32::try_from(cpus).unwrap_or(u32::MAX))?;
    for receiver in &receivers
    {
        spawn::wait_until_exited(receiver.th, crate::scaled_polls(POLLS))
            .map_err(|_| "receive_wakes: a receiver still waits")?;
    }
    judge(call.way, cpus)
}

/// Start the receivers, each once the one before waits.
fn start_receivers(
    ctx: &TestContext,
    receivers: &mut [spawn::SpawnedChild; RECEIVERS],
    call: &Call,
) -> TestResult
{
    let theirs = call.theirs.iter().take(call.way.endpoints()).cycle();
    for ((index, child), &ep) in receivers.iter_mut().enumerate().zip(theirs)
    {
        *child = thread(ctx, RECEIVER_PRIORITY, 0)?;
        // SAFETY: `RECEIVER_STACKS` is a static array of stacks, reached only
        // through `addr_of!`.
        let stack = unsafe { ReceiverStack::top_at(core::ptr::addr_of!(RECEIVER_STACKS), index) }?;
        // SAFETY: the stack is this child's own, on which no other live thread
        // runs: the case before reaped its children.
        unsafe { spawn::configure_and_start_pinned(child, receiver, stack, ep, CPU) }?;
        spawn::wait_until_in_syscall(child.th, SYS_IPC_RECV, crate::scaled_polls(POLLS))?;
    }
    Ok(())
}

/// Let the caller make its `call` on a machine of `cpus`, with the reaper kept out
/// until the first receiver has counted. `called` is the endpoint of
/// [`Way::Call`], `done` the children's notification.
fn make_call(ctx: &TestContext, call: Call, (called, done): (u64, u64), cpus: u32) -> TestResult
{
    let hogs = Hogs::new(ctx, cpus)?;
    hogs.start()?;
    hogs.await_running()?;
    let page = IpcPage::addr(core::ptr::addr_of_mut!(CALLER_PAGE));
    let child = thread(ctx, CALLER_PRIORITY, page)?;
    // SAFETY: no child reads the entry: the case before reaped its caller.
    let arg = unsafe { CALL.publish(0, call) };
    // SAFETY: `CALLER_STACK` is a static stack, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top(core::ptr::addr_of!(CALLER_STACK)) };
    // SAFETY: the stack is this child's own `ChildStack`, on which no other live
    // thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(&child, caller, stack, arg, CPU) }?;
    if call.way == Way::Call
    {
        serve(ctx, called)?;
    }
    let mut seen = 0;
    await_bits(done, &mut seen, COUNTED)?;
    // The reaper can have a CPU.
    drop(hogs);
    if call.way == Way::Call
    {
        // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
        unsafe { ipc::ipc_reply(&IpcMessage::new(0), ctx.ipc_buf) }
            .map_err(|_| "receive_wakes: the reply failed")?;
    }
    await_bits(done, &mut seen, RETURNED)
}

/// Check what the children found on a machine of `cpus`.
fn judge(way: Way, cpus: u64) -> TestResult
{
    // Else the reaper had a CPU while the first receiver counted.
    let counted = cpus.saturating_sub(1) <= HOGS as u64;
    let result = RESULT.load(Ordering::Relaxed);
    let first = FIRST_RUN.load(Ordering::Relaxed);
    crate::log_args(format_args!(
        "receive_wakes: {} receivers={RECEIVERS} first_run={first} counted={counted}",
        way.name()
    ));
    if result != 0
    {
        crate::log_u64("receive_wakes: result=", result);
        return Err("receive_wakes: the call that ends the receives failed");
    }
    if WRONG.load(Ordering::Relaxed) != 0
    {
        return Err("receive_wakes: a receive did not return Interrupted");
    }
    if counted && first > BATCH.saturating_add(way.endpoints() as u64)
    {
        return Err("receive_wakes: one call woke more than a batch of receivers");
    }
    Ok(())
}

/// Take the call that carries the receivers' capabilities; the caller of this
/// replies.
fn serve(ctx: &TestContext, ep: u64) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let message = unsafe { ipc::ipc_recv_timeout(ep, ctx.ipc_buf, crate::scaled_bound(REPORT_MS)) }
        .map_err(|_| "receive_wakes: no call came")?;
    if message.caps().len() == MSG_CAP_SLOTS_MAX
    {
        Ok(())
    }
    else
    {
        Err("receive_wakes: the call did not carry the capabilities")
    }
}

/// Wait on `done` until `seen` has `bit`.
fn await_bits(done: u64, seen: &mut u64, bit: u64) -> TestResult
{
    while *seen & bit == 0
    {
        let new = notification_wait_timeout(done, crate::scaled_bound(REPORT_MS))
            .map_err(|_| "receive_wakes: notification_wait_timeout failed")?;
        if new == 0
        {
            crate::log_u64("receive_wakes: bits=", *seen);
            return Err("receive_wakes: the children did not report");
        }
        *seen |= new;
    }
    Ok(())
}

/// A thread in ktest's own `CSpace` at `priority`, with its IPC buffer at `page`.
fn thread(ctx: &TestContext, priority: u8, page: u64) -> Result<spawn::SpawnedChild, &'static str>
{
    cap_create_thread(
        ctx.memory_base,
        ctx.aspace_cap,
        ctx.cspace_cap,
        ctx.sched_control_cap,
        priority,
        page,
    )
    .map(|th| spawn::SpawnedChild { th, cs: 0 })
    .map_err(|_| "receive_wakes: create a thread failed")
}

fn endpoint(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_endpoint(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "receive_wakes: create an endpoint failed")
}

/// A capability with the Receive right derived from `cap`.
fn derive(cap: u64) -> Result<u64, &'static str>
{
    cap_derive(cap, RIGHTS_EP_RECEIVE).map_err(|_| "receive_wakes: derive failed")
}
