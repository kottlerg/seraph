// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/receive_cap_gone.rs

//! Integration: a parked receive ends when a capability with the Receive
//! right on its endpoint that a receive was made through leaves its slot or is
//! sent in a call, and a capability without the right ends none
//! ([docs/ipc-design.md](../../../../docs/ipc-design.md) § Endpoints).
//!
//! Two receivers park on one endpoint: the first through a capability of its
//! own, the second through the controller's. The controller then takes the
//! first's capability out of its slot, in each of the ways one leaves it
//! ([`Way`]). Both receives return `Interrupted`. The first receives again and
//! is refused, its handle naming nothing, and those two reports are what show
//! that its receive ended. The second receives again and takes the call the
//! controller makes next, which shows only that it receives again: which of
//! several waiting receivers a call takes is not fixed
//! (core/kernel/docs/ipc-internals.md § Wait Queues). Each way runs twice: the receivers unpinned, and
//! both on CPU 0, whose second park on the endpoint takes its receive queue,
//! where the first's holds the CPU's slot for the endpoint.
//!
//! A call that carries the capability ends its receives before the message is
//! queued or handed over, and a receive made through it after that keeps the
//! capability with its caller (core/kernel/docs/syscalls.md § `SYS_IPC_CALL`),
//! so in that way the first receives again only once the call has returned.
//!
//! In another case the controller deletes a capability to the endpoint without
//! the Receive right: the receive stays parked, and takes the next call.
//!
//! In a last one the capability both receivers wait through, the only one with
//! the Receive right, came to the controller in a message. Its delete leaves the
//! other waiters of the endpoint to the reaper, but not these: neither is in its
//! receive any more when the delete returns, and both get `NoReceiver`
//! (core/kernel/docs/syscalls.md § `SYS_CAP_DELETE`). A delete that leaves them
//! to the reaper too fails it where the reaper has not run by then, which is
//! certain on one CPU: the controller outranks it.
//!
//! The race of a receive that has not parked yet is
//! `stress::receive_cap_race`. Runs on a single CPU.

use core::sync::atomic::{AtomicBool, Ordering};

use ipc::IpcMessage;
use syscall::{
    MsgRegs, cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete,
    cap_derive, cap_move, cap_revoke_all, notification_send, notification_wait_timeout,
    raw_ipc_call_timeout, raw_ipc_recv, raw_ipc_reply, thread_exit, thread_yield,
};
use syscall_abi::{RIGHTS_EP_GRANT, RIGHTS_EP_RECEIVE, RIGHTS_EP_SEND, SYS_IPC_RECV, SyscallError};

use crate::{ChildStack, IpcPage, TestContext, TestResult, spawn};

/// How a capability leaves its slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way
{
    /// `cap_delete` of it.
    Delete,
    /// `cap_revoke` of the capability it is derived from.
    Revoke,
    /// `cap_move` of it.
    Move,
    /// An IPC call that carries it to a server.
    Call,
    /// A server's reply that carries it.
    Reply,
}

/// The ways, with the names a failure is logged under.
const WAYS: [(Way, &str); 5] = [
    (Way::Delete, "delete"),
    (Way::Revoke, "revoke"),
    (Way::Move, "move"),
    (Way::Call, "call"),
    (Way::Reply, "reply"),
];

/// The child whose capability goes.
const FIRST: usize = 0;
/// The child that receives through the controller's capability.
const SECOND: usize = 1;
/// The server of the ways [`Way::Call`] and [`Way::Reply`].
const SERVER: usize = 2;
const CHILDREN: usize = 3;

/// A receiver's `done` bits; receiver `i`'s are shifted by `i * CHILD_SHIFT`.
/// Raised for a receive that returned `Interrupted`.
const BIT_ENDED: u64 = 1 << 0;
/// Raised for a receive that took a call.
const BIT_CALLED: u64 = 1 << 1;
/// Raised for a receive refused with `InvalidCapability`; the receiver exits.
const BIT_REFUSED: u64 = 1 << 2;
/// Raised for any other result; the receiver exits.
const BIT_BAD: u64 = 1 << 3;
/// Raised for a receive that returned `NoReceiver`; the receiver exits.
const BIT_NO_RECEIVER: u64 = 1 << 4;
/// The results that fail a wait for others at once.
const UNEXPECTED_BITS: u64 = BIT_BAD | BIT_NO_RECEIVER;
/// The results after which a receiver exits.
const LAST_BITS: u64 = BIT_REFUSED | UNEXPECTED_BITS;
const CHILD_SHIFT: u32 = 5;

/// Bound on each controller wait for a report, and on its call, before
/// `crate::scaled_bound`.
const REPORT_MS: u64 = 1000;

/// How long a receive that must stay parked is watched for a report, before
/// `crate::scaled_bound`.
const STILL_WAITING_MS: u64 = 100;

/// Poll bound for a child to park, before `crate::scaled_polls`.
const MAX_POLLS: u32 = 2000;

/// The label of the controller's calls.
const LABEL: u64 = 0x7186;

static mut CHILD_STACKS: [ChildStack; CHILDREN] = [ChildStack::ZERO; CHILDREN];

/// Set while a receiver whose receive ended may receive again.
static AGAIN: AtomicBool = AtomicBool::new(true);

/// The server's IPC buffer: its messages carry a capability.
static mut SERVER_PAGE: IpcPage = IpcPage::ZERO;

/// A child's argument. Every child runs in ktest's own `CSpace`, so the
/// handles are the controller's.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// The endpoint capability it receives through.
    ep: u64,
    /// The notification it reports on.
    done: u64,
    /// A receiver: the shift of its `done` bits. The server: unused.
    shift: u32,
    /// The server: the capability its reply carries, 0 for none.
    give: u64,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, CHILDREN> = spawn::ArgBlock::new(ChildArgs {
    ep: 0,
    done: 0,
    shift: 0,
    give: 0,
});

pub fn run(ctx: &TestContext) -> TestResult
{
    for (way, name) in WAYS
    {
        for pin in [None, Some(0)]
        {
            taken_out(ctx, way, pin).inspect_err(|_| {
                crate::log("integration::receive_cap_gone failing way:");
                crate::log(name);
                crate::log_u64(
                    "integration::receive_cap_gone pinned=",
                    u64::from(pin.is_some()),
                );
            })?;
        }
    }
    without_receive(ctx)?;
    refused_call(ctx)?;
    last_sent(ctx)
}

/// One capability taken out of its slot by `way` under two parked receives,
/// the receivers on CPU `pin` when it is given.
fn taken_out(ctx: &TestContext, way: Way, pin: Option<u32>) -> TestResult
{
    let (ep, done) = objects(ctx)?;
    // `gone` is derived from `parent`, whose revoke reaches it wherever it
    // has moved and leaves the controller's own capability alone.
    let parent = cap_derive(ep, RIGHTS_EP_RECEIVE)
        .map_err(|_| "integration::receive_cap_gone: derive of the parent failed")?;
    let gone = cap_derive(parent, RIGHTS_EP_RECEIVE)
        .map_err(|_| "integration::receive_cap_gone: derive of the capability failed")?;

    let first = receiver(ctx, FIRST, gone, done, pin)?;
    let second = receiver(ctx, SECOND, ep, done, pin)?;
    take_out(ctx, way, parent, gone)?;

    let mut acc = 0;
    await_bits(
        done,
        &mut acc,
        bits(FIRST, BIT_ENDED | BIT_REFUSED) | bits(SECOND, BIT_ENDED),
        "integration::receive_cap_gone: a receive outlived a capability to its endpoint",
    )?;
    call(ep, SECOND)?;
    await_bits(
        done,
        &mut acc,
        bits(SECOND, BIT_CALLED),
        "integration::receive_cap_gone: the call was not reported",
    )?;
    if acc & bits(FIRST, BIT_CALLED) != 0
    {
        return Err("integration::receive_cap_gone: a call reached a receive with no capability");
    }
    cap_revoke_all(parent)
        .and(cap_delete(parent))
        .map_err(|_| "integration::receive_cap_gone: teardown of the derived caps failed")?;
    // The receivers go before the endpoint: none may see `NoReceiver`.
    drop((first, second));
    release(ep, done)
}

/// Take `gone`, derived from `parent`, out of its slot by `way`.
fn take_out(ctx: &TestContext, way: Way, parent: u64, gone: u64) -> TestResult
{
    match way
    {
        Way::Delete =>
        {
            cap_delete(gone).map_err(|_| "integration::receive_cap_gone: cap_delete failed")
        }
        Way::Revoke =>
        {
            cap_revoke_all(parent).map_err(|_| "integration::receive_cap_gone: cap_revoke failed")
        }
        Way::Move => cap_move(gone, ctx.cspace_cap)
            .map(drop)
            .map_err(|_| "integration::receive_cap_gone: cap_move failed"),
        Way::Call =>
        {
            AGAIN.store(false, Ordering::Release);
            let carried = carry(ctx, gone, 0);
            AGAIN.store(true, Ordering::Release);
            carried.map(drop)
        }
        Way::Reply => carry(ctx, 0, gone).map(drop),
    }
}

/// Call a parked server with `sent` in the call and `given` in its reply,
/// each 0 for none. Returns the capability that came in the reply, 0 for none.
#[expect(
    clippy::large_stack_frames,
    reason = "the call and reply `IpcMessage`s (568 B each), the builder's copies and the `Result` \
              temporaries of its `ipc_call(..)?`; on init's 16 KiB stack"
)]
fn carry(ctx: &TestContext, sent: u64, given: u64) -> Result<u64, &'static str>
{
    let (ep, done) = objects(ctx)?;
    let page = IpcPage::addr(core::ptr::addr_of_mut!(SERVER_PAGE));
    let args = ChildArgs {
        ep,
        done,
        shift: 0,
        give: given,
    };
    let server = start(ctx, SERVER, args, page, None, server_entry)?;
    let msg = if sent == 0
    {
        IpcMessage::new(LABEL)
    }
    else
    {
        IpcMessage::builder(LABEL).cap(sent).build()
    };
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let reply = unsafe { ipc::ipc_call(ep, &msg, ctx.ipc_buf) }
        .map_err(|_| "integration::receive_cap_gone: the call to the server failed")?;
    let carried = if sent == 0
    {
        reply.caps().len() as u64
    }
    else
    {
        reply.word(0)
    };
    if carried != 1
    {
        return Err("integration::receive_cap_gone: the message did not carry the capability");
    }
    drop(server);
    release(ep, done)?;
    Ok(reply.caps().first().copied().unwrap_or(0))
}

/// A capability that came in a message, the endpoint's last with the Receive
/// right, deleted under two receives made through it.
fn last_sent(ctx: &TestContext) -> TestResult
{
    let (ep, done) = objects(ctx)?;
    let sent = carry(ctx, 0, ep)?;
    // The first parks in the CPU's slot, the second on the endpoint's queue.
    let first = receiver(ctx, FIRST, sent, done, Some(0))?;
    let second = receiver(ctx, SECOND, sent, done, Some(0))?;
    cap_delete(sent).map_err(|_| "integration::receive_cap_gone: delete of the sent cap failed")?;
    let waits = spawn::is_in_syscall(first.th, SYS_IPC_RECV)?
        || spawn::is_in_syscall(second.th, SYS_IPC_RECV)?;
    await_bits(
        done,
        &mut 0,
        bits(FIRST, BIT_NO_RECEIVER) | bits(SECOND, BIT_NO_RECEIVER),
        "integration::receive_cap_gone: a receive outlived its endpoint's last receiver",
    )?;
    if waits
    {
        return Err("integration::receive_cap_gone: a delete returned before the receives ended");
    }
    drop((first, second));
    cap_delete(done).map_err(|_| "integration::receive_cap_gone: teardown failed")
}

/// A capability without the Receive right deleted under a parked receive.
fn without_receive(ctx: &TestContext) -> TestResult
{
    let (ep, done) = objects(ctx)?;
    let send = cap_derive(ep, RIGHTS_EP_SEND)
        .map_err(|_| "integration::receive_cap_gone: derive of the Send cap failed")?;
    let receiver = receiver(ctx, FIRST, ep, done, None)?;
    cap_delete(send).map_err(|_| "integration::receive_cap_gone: delete of the Send cap failed")?;
    let early = notification_wait_timeout(done, crate::scaled_bound(STILL_WAITING_MS))
        .map_err(|_| "integration::receive_cap_gone: notification_wait_timeout failed")?;
    if early != 0
    {
        return Err("integration::receive_cap_gone: the delete of a Send cap ended a receive");
    }
    call(ep, FIRST)?;
    drop(receiver);
    release(ep, done)
}

/// A call that carries the capability a receive is parked through, refused
/// because the endpoint it calls has no receiver left.
fn refused_call(ctx: &TestContext) -> TestResult
{
    let (ep, done) = objects(ctx)?;
    let gone = cap_derive(ep, RIGHTS_EP_RECEIVE)
        .map_err(|_| "integration::receive_cap_gone: derive of the capability failed")?;
    let receiver = receiver(ctx, FIRST, gone, done, None)?;

    // An endpoint whose only capability can call and not receive.
    let called = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "integration::receive_cap_gone: create the called ep failed")?;
    let send = cap_derive(called, RIGHTS_EP_SEND | RIGHTS_EP_GRANT)
        .map_err(|_| "integration::receive_cap_gone: derive of the Send cap failed")?;
    cap_delete(called)
        .map_err(|_| "integration::receive_cap_gone: delete of the last Receive cap failed")?;

    let msg = IpcMessage::builder(LABEL).cap(gone).build();
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let refused = unsafe { ipc::ipc_call(send, &msg, ctx.ipc_buf) }.err();
    if refused != Some(SyscallError::NoReceiver as i64)
    {
        return Err("integration::receive_cap_gone: a call without a receiver was not refused");
    }
    let early = notification_wait_timeout(done, crate::scaled_bound(STILL_WAITING_MS))
        .map_err(|_| "integration::receive_cap_gone: notification_wait_timeout failed")?;
    if early != 0
    {
        return Err("integration::receive_cap_gone: a refused call ended a receive");
    }
    call(ep, FIRST)?;
    drop(receiver);
    cap_delete(send)
        .and(cap_delete(gone))
        .map_err(|_| "integration::receive_cap_gone: teardown of the derived caps failed")?;
    release(ep, done)
}

/// A fresh endpoint and the notification its receivers report on.
fn objects(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "integration::receive_cap_gone: create ep failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::receive_cap_gone: create done failed")?;
    Ok((ep, done))
}

/// Delete what [`objects`] created.
fn release(ep: u64, done: u64) -> TestResult
{
    cap_delete(ep)
        .and(cap_delete(done))
        .map_err(|_| "integration::receive_cap_gone: teardown failed")
}

/// Call `ep`, and check that receiver `index` answered.
fn call(ep: u64, index: usize) -> TestResult
{
    let bound = u32::try_from(crate::scaled_bound(REPORT_MS)).unwrap_or(u32::MAX);
    let reply = raw_ipc_call_timeout(ep, LABEL, 0, 0, bound, &MsgRegs::default())
        .map_err(|_| "integration::receive_cap_gone: the call was not answered")?;
    if reply.label == index as u64
    {
        Ok(())
    }
    else
    {
        Err("integration::receive_cap_gone: the call reached the wrong receiver")
    }
}

/// Receiver `index`'s `done` bits `mask`.
fn bits(index: usize, mask: u64) -> u64
{
    mask << shift(index)
}

/// The shift of receiver `index`'s `done` bits.
fn shift(index: usize) -> u32
{
    #[expect(clippy::cast_possible_truncation, reason = "index < CHILDREN")]
    let index = index as u32;
    index.saturating_mul(CHILD_SHIFT)
}

/// Gather `done`'s bits into `acc` until all of `mask` are in, failing with
/// `missing` once a scaled [`REPORT_MS`] wait passes with nothing new, and at
/// once on a receive that returned an unexpected result.
fn await_bits(done: u64, acc: &mut u64, mask: u64, missing: &'static str) -> TestResult
{
    while *acc & mask != mask
    {
        let new = notification_wait_timeout(done, crate::scaled_bound(REPORT_MS))
            .map_err(|_| "integration::receive_cap_gone: notification_wait_timeout failed")?;
        if new == 0
        {
            return Err(missing);
        }
        *acc |= new;
        if *acc & !mask & (bits(FIRST, UNEXPECTED_BITS) | bits(SECOND, UNEXPECTED_BITS)) != 0
        {
            return Err("integration::receive_cap_gone: a receive returned an unexpected result");
        }
    }
    Ok(())
}

/// Start receiver `index` on `ep`, on CPU `pin` when it is given, and wait
/// until it is parked.
fn receiver(
    ctx: &TestContext,
    index: usize,
    ep: u64,
    done: u64,
    pin: Option<u32>,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let args = ChildArgs {
        ep,
        done,
        shift: shift(index),
        give: 0,
    };
    start(ctx, index, args, 0, pin, receiver_entry)
}

/// Start child `index` at `entry` in ktest's own `CSpace`, with its IPC buffer
/// at `page` (0 for none), and wait until it is blocked in its receive.
fn start(
    ctx: &TestContext,
    index: usize,
    args: ChildArgs,
    page: u64,
    pin: Option<u32>,
    entry: extern "C" fn(u64) -> !,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, page)
        .map_err(|_| "integration::receive_cap_gone: create child failed")?;
    let child = spawn::SpawnedChild { th, cs: 0 };
    // SAFETY: entry `index` belongs to this child alone: the one before it at
    // the index was reaped by its guard.
    let arg = unsafe { CHILD_ARGS.publish(index, args) };
    // SAFETY: `CHILD_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(CHILD_STACKS), index) }?;
    let started = if let Some(cpu) = pin
    {
        // SAFETY: the stack is `CHILD_STACKS[index]`, this test's own
        // `ChildStack`, on which no other live thread runs (`ChildStack`'s
        // rule): the child before it at the index was reaped by its guard.
        unsafe { spawn::configure_and_start_pinned(&child, entry, stack, arg, cpu) }
    }
    else
    {
        // SAFETY: as above.
        unsafe { spawn::configure_and_start(&child, entry, stack, arg) }
    };
    started.map_err(|_| "integration::receive_cap_gone: start child failed")?;
    spawn::wait_until_in_syscall(th, SYS_IPC_RECV, crate::scaled_polls(MAX_POLLS))
        .map_err(|_| "integration::receive_cap_gone: a child never parked")?;
    Ok(child)
}

/// Receiver: receive until its capability is gone, reporting each result, and
/// answer each call with its index as the reply's label.
extern "C" fn receiver_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs {
        ep, done, shift, ..
    } = unsafe { spawn::child_args(arg) };
    loop
    {
        let bit = match raw_ipc_recv(ep)
        {
            Ok(_) =>
            {
                let index = u64::from(shift / CHILD_SHIFT);
                raw_ipc_reply(index, 0, 0, &MsgRegs::default()).ok();
                BIT_CALLED
            }
            Err(e) if e == SyscallError::Interrupted as i64 => BIT_ENDED,
            Err(e) if e == SyscallError::InvalidCapability as i64 => BIT_REFUSED,
            Err(e) if e == SyscallError::NoReceiver as i64 => BIT_NO_RECEIVER,
            Err(_) => BIT_BAD,
        };
        notification_send(done, bit << shift).ok();
        if bit & LAST_BITS != 0
        {
            thread_exit()
        }
        while !AGAIN.load(Ordering::Acquire)
        {
            thread_yield().ok();
        }
    }
}

/// Server: receive one call, and answer with the number of capabilities it
/// carried, and with the capability `give` when it is not 0.
#[expect(
    clippy::large_stack_frames,
    reason = "the received and reply `IpcMessage`s (568 B each), the builder's copies and the \
              `Result` of its `ipc_recv`; on the child's 16 KiB stack"
)]
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs { ep, give, .. } = unsafe { spawn::child_args(arg) };
    let page = IpcPage::addr(core::ptr::addr_of_mut!(SERVER_PAGE)) as *mut u64;
    // SAFETY: `page` is the IPC buffer this thread was created with.
    if let Ok(msg) = unsafe { ipc::ipc_recv(ep, page) }
    {
        let reply = IpcMessage::builder(0).word(0, msg.caps().len() as u64);
        let reply = if give == 0 { reply } else { reply.cap(give) };
        // SAFETY: as above.
        unsafe { ipc::ipc_reply(&reply.build(), page) }.ok();
    }
    thread_exit()
}
