// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/timed_out_waiters_passed.rs

//! Stress: an event at an object, and the object's end, reach the one live
//! waiter behind more timed-out waiters than one hold of the object's lock
//! goes past.
//!
//! The timer ends a timed wait by the thread's own word and leaves the thread
//! on the object's queue until it runs (core/kernel/docs/wait-protocol.md). An
//! event that comes first goes past such threads, a bounded number for each
//! hold of the lock, and takes the lock again for the rest. One that stopped at
//! the bound, gave its delivery to a thread it went past, or lost its place
//! between two holds would leave the live waiter waiting or wake the wrong
//! thread.
//!
//! For each kind of wait the cell queues [`STALE`] timed waiters and then one
//! untimed waiter, all on CPU 0 with the controller, which outranks them. Once
//! all are blocked the controller spins past the timeouts, so the timer ends
//! the timed waits and none of the threads can run and leave the queue. The
//! controller then either delivers once (a notification's bits, an event, a
//! wait-set member's readiness, a call, a receive) or deletes the object. The
//! live waiter must have the delivery, or the result of the object's end, and
//! every timed waiter its timeout.
//!
//! A round in which a timed waiter ran after its timeout before the action
//! tests nothing and is run again with twice the timeout, at most
//! [`RETRIES`] times. Runs at any CPU count.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    MsgRegs, cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete,
    event_post, event_queue_create, event_recv, event_recv_timeout, notification_send,
    notification_wait, notification_wait_timeout, raw_ipc_call_timeout, raw_ipc_recv_timeout,
    raw_ipc_reply, thread_exit, thread_set_affinity, wait_set_add, wait_set_create, wait_set_wait,
    wait_set_wait_timeout,
};
use syscall_abi::{
    SYS_EVENT_RECV, SYS_IPC_CALL, SYS_IPC_RECV, SYS_NOTIFICATION_WAIT, SYS_WAIT_SET_WAIT,
    SyscallError, WAIT_TRY_ONCE,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Timed waiters queued ahead of the live one: one more than three holds of an
/// object's lock go past (`PAST_PER_HOLD`, docs/limits.md, 16 for each).
const STALE: usize = 3 * 16 + 1;

/// Every waiter, the live one last.
const WAITERS: usize = STALE + 1;

/// The affinity of a thread that may run on any CPU.
const AFFINITY_ANY: u32 = u32::MAX;

const _: () = assert!(WAITERS <= super::MAX_STRESS_THREADS);

/// Timeout of the timed waits in the first try of a round, in milliseconds:
/// time for every waiter to start and block. Applied through
/// [`crate::scaled_bound`].
const TIMEOUT_MS: u64 = 100;

/// How far past the last timeout the controller spins, in milliseconds: room
/// for the timer ticks that end the waits.
const SPIN_PAST_MS: u64 = 20;

/// Tries of a round after the first.
const RETRIES: u32 = 4;

/// Bound on the controller's waits for the waiters, in milliseconds, applied
/// through [`crate::scaled_bound`].
const REPORT_MS: u64 = 5_000;

/// What the controller delivers: the bits, the payload, the member's badge, or
/// the label of the call and of its reply.
const EVENT: u64 = 0x5A;

/// Label of the live waiter's call.
const LIVE_CALL: u64 = 0x11;

/// Label of a timed waiter's call.
const STALE_CALL: u64 = 0x22;

/// Timed waits that returned their timeout.
static STALE_GOOD: AtomicU32 = AtomicU32::new(0);
/// Timed waits that returned anything else.
static STALE_BAD: AtomicU32 = AtomicU32::new(0);
/// 1 once the live wait has returned what it must.
static LIVE_GOOD: AtomicU32 = AtomicU32::new(0);
/// 1 once the live wait has returned anything else.
static LIVE_BAD: AtomicU32 = AtomicU32::new(0);

/// What the waiters wait at.
#[derive(Clone, Copy)]
enum Kind
{
    Notification,
    EventQueue,
    WaitSet,
    Receive,
    Call,
}

/// What the controller does once every timed wait has timed out.
#[derive(Clone, Copy)]
enum Action
{
    Deliver,
    Delete,
}

/// How a wait returned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome
{
    Delivered,
    TimedOut,
    Interrupted,
    NoReceiver,
    Other,
}

/// A waiter's argument; a `timeout_ms` of 0 waits untimed.
#[derive(Clone, Copy)]
struct Args
{
    kind: Kind,
    object: u64,
    timeout_ms: u32,
    label: u64,
    expect: Outcome,
    good: &'static AtomicU32,
    bad: &'static AtomicU32,
}

/// The timed waiters' argument, and the live one's.
static ARGS: spawn::ArgBlock<Args, 2> = spawn::ArgBlock::new(Args {
    kind: Kind::Notification,
    object: 0,
    timeout_ms: 0,
    label: 0,
    expect: Outcome::Other,
    good: &STALE_GOOD,
    bad: &STALE_BAD,
});

/// Whether a try of a round tested what it exists to test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Try
{
    Done,
    /// A timed waiter ran after its timeout before the controller acted.
    TooSlow,
}

/// Run a round for every kind and action, with the controller on CPU 0.
pub fn run(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "stress::timed_out_waiters_passed: pin the controller failed")?;
    let result = rounds(ctx);
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY)
        .map_err(|_| "stress::timed_out_waiters_passed: unpin the controller failed");
    result.and(restored)
}

fn rounds(ctx: &TestContext) -> TestResult
{
    let kinds = [
        (Kind::Notification, "notification"),
        (Kind::EventQueue, "event queue"),
        (Kind::WaitSet, "wait set"),
        (Kind::Receive, "endpoint receive"),
        (Kind::Call, "endpoint call"),
    ];
    let actions = [(Action::Deliver, "delivery"), (Action::Delete, "delete")];
    for (kind, kind_name) in kinds
    {
        for (action, action_name) in actions
        {
            round(ctx, kind, action).inspect_err(|_| {
                crate::log("stress::timed_out_waiters_passed failing round:");
                crate::log(kind_name);
                crate::log(action_name);
            })?;
        }
    }
    Ok(())
}

/// One kind and action, tried again with twice the timeout while a try is too
/// slow.
fn round(ctx: &TestContext, kind: Kind, action: Action) -> TestResult
{
    let mut timeout_ms = crate::scaled_bound(TIMEOUT_MS);
    for _ in 0..=RETRIES
    {
        if attempt(ctx, kind, action, timeout_ms)? == Try::Done
        {
            return Ok(());
        }
        timeout_ms = timeout_ms.saturating_mul(2);
    }
    Err("stress::timed_out_waiters_passed: a timed waiter ran before the action in every try")
}

/// One try on a fresh object, torn down whatever it returned.
fn attempt(
    ctx: &TestContext,
    kind: Kind,
    action: Action,
    timeout_ms: u64,
) -> Result<Try, &'static str>
{
    for counter in [&STALE_GOOD, &STALE_BAD, &LIVE_GOOD, &LIVE_BAD]
    {
        counter.store(0, Ordering::Release);
    }
    let mut object = Object::new(ctx, kind)?;
    let mut waiters = [0u64; WAITERS];
    let result = queue_waiters(ctx, &object, action, timeout_ms, &mut waiters).and_then(|ready| {
        if ready == Try::Done
        {
            object.act(action)?;
            check_waiters()?;
        }
        Ok(ready)
    });
    // The object goes first: its end releases a waiter still blocked there.
    let mut teardown = object.delete();
    for waiter in waiters.into_iter().filter(|&waiter| waiter != 0)
    {
        teardown = teardown.and(
            cap_delete(waiter)
                .map_err(|_| "stress::timed_out_waiters_passed: delete waiter failed"),
        );
    }
    let ready = result?;
    teardown.map(|()| ready)
}

/// Block every waiter on `object`, the live one last, and spin until the timed
/// waits have timed out.
fn queue_waiters(
    ctx: &TestContext,
    object: &Object,
    action: Action,
    timeout_ms: u64,
    waiters: &mut [u64; WAITERS],
) -> Result<Try, &'static str>
{
    let stale = Args {
        kind: object.kind,
        object: object.cap,
        timeout_ms: u32::try_from(timeout_ms).unwrap_or(u32::MAX),
        label: STALE_CALL,
        expect: Outcome::TimedOut,
        good: &STALE_GOOD,
        bad: &STALE_BAD,
    };
    let live = Args {
        timeout_ms: 0,
        label: LIVE_CALL,
        expect: match (action, object.kind)
        {
            (Action::Deliver, _) => Outcome::Delivered,
            (Action::Delete, Kind::Receive | Kind::Call) => Outcome::NoReceiver,
            (Action::Delete, Kind::Notification | Kind::EventQueue | Kind::WaitSet) =>
            {
                Outcome::Interrupted
            }
        },
        good: &LIVE_GOOD,
        bad: &LIVE_BAD,
        ..stale
    };
    // SAFETY: no waiter runs: those of the attempt before were deleted.
    let stale_arg = unsafe { ARGS.publish(0, stale) };
    // SAFETY: as above.
    let live_arg = unsafe { ARGS.publish(1, live) };

    let (timed, last) = waiters.split_at_mut(STALE);
    for (index, waiter) in timed.iter_mut().enumerate()
    {
        start_waiter(ctx, index, stale_arg, waiter)?;
    }
    for &waiter in timed.iter()
    {
        if await_blocked(waiter, object.kind)? == Try::TooSlow
        {
            return Ok(Try::TooSlow);
        }
    }
    // The live waiter starts only now, so it queues behind every timed one.
    let timed_blocked_us = super::elapsed_us()?;
    for waiter in last
    {
        start_waiter(ctx, STALE, live_arg, waiter)?;
        if await_blocked(*waiter, object.kind)? == Try::TooSlow
        {
            return Ok(Try::TooSlow);
        }
    }
    // From here the controller never blocks before it acts, so no waiter runs.
    let past_us = timed_blocked_us
        .saturating_add(timeout_ms.saturating_add(SPIN_PAST_MS).saturating_mul(1000));
    while super::elapsed_us()? < past_us
    {
        core::hint::spin_loop();
    }
    if timed_waiter_ran()
    {
        return Ok(Try::TooSlow);
    }
    Ok(Try::Done)
}

/// Create the waiter of stack `index` on CPU 0, store it in `waiter` before
/// anything else can fail, and start it.
fn start_waiter(ctx: &TestContext, index: usize, arg: u64, waiter: &mut u64) -> TestResult
{
    let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map_err(|_| "stress::timed_out_waiters_passed: create waiter failed")?;
    *waiter = th;
    thread_set_affinity(th, 0)
        .map_err(|_| "stress::timed_out_waiters_passed: pin waiter failed")?;
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), index) }?;
    // SAFETY: `top` tops this waiter's own stack, on which no other live
    // thread runs: stress cells run one at a time.
    unsafe { spawn::configure_and_start_thread(th, waiter_entry, top, arg) }
        .map_err(|_| "stress::timed_out_waiters_passed: start waiter failed")
}

/// Whether a timed waiter has returned from its wait.
fn timed_waiter_ran() -> bool
{
    STALE_GOOD.load(Ordering::Acquire) != 0 || STALE_BAD.load(Ordering::Acquire) != 0
}

/// Wait until `waiter` is blocked in its wait, or a timed waiter has returned.
fn await_blocked(waiter: u64, kind: Kind) -> Result<Try, &'static str>
{
    let number = match kind
    {
        Kind::Notification => SYS_NOTIFICATION_WAIT,
        Kind::EventQueue => SYS_EVENT_RECV,
        Kind::WaitSet => SYS_WAIT_SET_WAIT,
        Kind::Receive => SYS_IPC_RECV,
        Kind::Call => SYS_IPC_CALL,
    };
    let start = super::elapsed_us()?;
    let bound = crate::scaled_bound(REPORT_MS).saturating_mul(1000);
    // Each poll that finds the waiter not blocked sleeps 1 ms, which lets it run.
    while spawn::wait_until_in_syscall(waiter, number, 1).is_err()
    {
        if timed_waiter_ran()
        {
            return Ok(Try::TooSlow);
        }
        if super::elapsed_us()?.saturating_sub(start) > bound
        {
            return Err("stress::timed_out_waiters_passed: a waiter never blocked");
        }
    }
    Ok(Try::Done)
}

/// Every wait must return what it expects, within the report bound.
fn check_waiters() -> TestResult
{
    super::require_within(
        crate::scaled_bound(REPORT_MS).saturating_mul(1000),
        "stress::timed_out_waiters_passed: a waiter never returned",
        || {
            let live = LIVE_GOOD
                .load(Ordering::Acquire)
                .saturating_add(LIVE_BAD.load(Ordering::Acquire));
            let timed = STALE_GOOD
                .load(Ordering::Acquire)
                .saturating_add(STALE_BAD.load(Ordering::Acquire));
            live == 1 && timed as usize == STALE
        },
    )?;
    if LIVE_BAD.load(Ordering::Acquire) != 0
    {
        return Err("stress::timed_out_waiters_passed: the live waiter had the wrong result");
    }
    if STALE_BAD.load(Ordering::Acquire) != 0
    {
        return Err("stress::timed_out_waiters_passed: a timed waiter did not have its timeout");
    }
    Ok(())
}

/// The object of one try. A zero capability is one that is gone.
struct Object
{
    kind: Kind,
    cap: u64,
    /// The notification that is the wait set's member, for that kind.
    member: u64,
}

impl Object
{
    fn new(ctx: &TestContext, kind: Kind) -> Result<Self, &'static str>
    {
        let cap = match kind
        {
            Kind::Notification => cap_create_notification(ctx.memory_base),
            Kind::EventQueue => event_queue_create(ctx.memory_base, 1),
            Kind::WaitSet => wait_set_create(ctx.memory_base, 1),
            Kind::Receive | Kind::Call => cap_create_endpoint(ctx.memory_base),
        }
        .map_err(|_| "stress::timed_out_waiters_passed: create object failed")?;
        let mut object = Self {
            kind,
            cap,
            member: 0,
        };
        if matches!(kind, Kind::WaitSet)
        {
            let added = cap_create_notification(ctx.memory_base).and_then(|member| {
                object.member = member;
                wait_set_add(cap, member, EVENT)
            });
            if added.is_err()
            {
                object.delete()?;
                return Err("stress::timed_out_waiters_passed: add the member failed");
            }
        }
        Ok(object)
    }

    /// Deliver once, or delete the object.
    fn act(&mut self, action: Action) -> TestResult
    {
        match action
        {
            Action::Deliver => self.deliver(),
            Action::Delete => self.delete(),
        }
    }

    fn deliver(&self) -> TestResult
    {
        match self.kind
        {
            Kind::Notification => notification_send(self.cap, EVENT),
            Kind::EventQueue => event_post(self.cap, EVENT),
            Kind::WaitSet => notification_send(self.member, 1),
            Kind::Receive => return self.call(),
            Kind::Call => return self.receive(),
        }
        .map_err(|_| "stress::timed_out_waiters_passed: the delivery failed")
    }

    /// Call the endpoint: the live waiter answers.
    fn call(&self) -> TestResult
    {
        let bound = u32::try_from(crate::scaled_bound(REPORT_MS)).unwrap_or(u32::MAX);
        let reply = raw_ipc_call_timeout(self.cap, EVENT, 0, 0, bound, &MsgRegs::default())
            .map_err(|_| "stress::timed_out_waiters_passed: the call was not answered")?;
        if reply.label != EVENT
        {
            return Err("stress::timed_out_waiters_passed: the call had the wrong answer");
        }
        Ok(())
    }

    /// Receive once without waiting, which must find the live waiter's call.
    fn receive(&self) -> TestResult
    {
        let request = raw_ipc_recv_timeout(self.cap, WAIT_TRY_ONCE)
            .map_err(|_| "stress::timed_out_waiters_passed: the receive found no call")?;
        if request.label != LIVE_CALL
        {
            return Err("stress::timed_out_waiters_passed: the receive took a call that is over");
        }
        raw_ipc_reply(EVENT, 0, 0, &MsgRegs::default())
            .map_err(|_| "stress::timed_out_waiters_passed: the reply failed")
    }

    /// Delete the object and its member, each unless it is gone.
    fn delete(&mut self) -> TestResult
    {
        let mut result = Ok(());
        for cap in [&mut self.cap, &mut self.member]
        {
            let gone = core::mem::take(cap);
            if gone != 0 && cap_delete(gone).is_err()
            {
                result = Err("stress::timed_out_waiters_passed: delete object failed");
            }
        }
        result
    }
}

/// Wait once and count whether the wait returned what it must.
extern "C" fn waiter_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `queue_waiters` published before it started
    // this thread.
    let args: Args = unsafe { spawn::child_args(arg) };
    let counter = if wait(&args) == args.expect
    {
        args.good
    }
    else
    {
        args.bad
    };
    counter.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}

/// Make the wait `args` describes. A receive answers the call it takes.
fn wait(args: &Args) -> Outcome
{
    let timeout_ms = u64::from(args.timeout_ms);
    let result = match (args.kind, timeout_ms)
    {
        // A notification wait that times out succeeds with no bits.
        (Kind::Notification, 0) => notification_wait(args.object),
        (Kind::Notification, ms) => match notification_wait_timeout(args.object, ms)
        {
            Ok(0) => return Outcome::TimedOut,
            other => other,
        },
        (Kind::EventQueue, 0) => event_recv(args.object),
        (Kind::EventQueue, ms) => event_recv_timeout(args.object, ms),
        (Kind::WaitSet, 0) => wait_set_wait(args.object),
        (Kind::WaitSet, ms) => wait_set_wait_timeout(args.object, ms),
        (Kind::Receive, ms) => raw_ipc_recv_timeout(args.object, ms).and_then(|request| {
            raw_ipc_reply(EVENT, 0, 0, &MsgRegs::default()).map(|()| request.label)
        }),
        (Kind::Call, _) => raw_ipc_call_timeout(
            args.object,
            args.label,
            0,
            0,
            args.timeout_ms,
            &MsgRegs::default(),
        )
        .map(|reply| reply.label),
    };
    match result
    {
        Ok(EVENT) => Outcome::Delivered,
        Err(e) if e == SyscallError::WouldBlock as i64 => Outcome::TimedOut,
        Err(e) if e == SyscallError::Interrupted as i64 => Outcome::Interrupted,
        Err(e) if e == SyscallError::NoReceiver as i64 => Outcome::NoReceiver,
        Ok(_) | Err(_) => Outcome::Other,
    }
}
