// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/sent_children.rs

//! What the capabilities derived from a sent one cost the threads that handle
//! it after the sender.
//!
//! A sender chooses how many capabilities it derives from one it sends. The
//! receive that takes the capability from a queued call, a call and a reply
//! that carry it, its move and its delete each edit a fixed number of derivation links
//! whatever that number is (core/kernel/docs/capability-internals.md § Move),
//! so a server never pays for a list its client sized. The case counts the
//! cycles of each with one child and with [`CHILDREN`]. Tier 1 checks that
//! every call succeeds and that the children stay in the reach of their root's
//! revoke; `crate::icount` judges the costs.

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, cap_move, cap_revoke_all,
    thread_exit, thread_set_affinity, thread_sleep,
};
use syscall_abi::{RIGHTS_ALL, RIGHTS_EP_GRANT, RIGHTS_EP_RECEIVE, RIGHTS_EP_SEND_GRANT};

use super::cap_batches::Children;
use super::teardown_windows::Owned;
use crate::icount::{cycles, grew};
use crate::spawn::{ArgBlock, SpawnedChild, child_args};
use crate::{ChildStack, TestContext, TestResult};

/// Children of the capability in the round that has many.
const CHILDREN: u32 = 16_384;
/// The CPU the case's thread is pinned to, whose cycle counter it reads.
const CASE_CPU: u32 = 0;

/// The least cost of each step, in cycles of the case's CPU.
#[derive(Clone, Copy)]
struct Costs
{
    /// The receive that takes the capability from a queued call.
    receive: u64,
    /// The call that sends it to a parked receiver, through the reply that
    /// carries it back.
    round_trip: u64,
    /// The move of the received capability.
    move_cap: u64,
    /// The delete of the received capability.
    delete: u64,
}

impl Costs
{
    /// No round yet.
    const NONE: Self = Self {
        receive: u64::MAX,
        round_trip: u64::MAX,
        move_cap: u64::MAX,
        delete: u64::MAX,
    };

    /// The lesser cost of each step.
    fn least(self, other: Self) -> Self
    {
        Self {
            receive: self.receive.min(other.receive),
            round_trip: self.round_trip.min(other.round_trip),
            move_cap: self.move_cap.min(other.move_cap),
            delete: self.delete.min(other.delete),
        }
    }
}

#[derive(Clone, Copy)]
struct PeerArgs
{
    /// SEND and GRANT on the endpoint the case receives on.
    call: u64,
    /// RECEIVE and GRANT on the endpoint the case calls.
    serve: u64,
    /// The capability the peer sends.
    sent: u64,
}

static PEER_ARGS: ArgBlock<PeerArgs, 1> = ArgBlock::new(PeerArgs {
    call: 0,
    serve: 0,
    sent: 0,
});
static mut PEER_STACK: ChildStack = ChildStack::ZERO;
static mut PEER_PAGE: crate::IpcPage = crate::IpcPage::ZERO;
/// The peer's first failed step, 0 for none.
static PEER_FAILED: AtomicU64 = AtomicU64::new(0);

/// Tier 1: a sent capability's children, few or many, follow it through each
/// step, and the revoke of its root frees them. The verdict on the costs is
/// dropped, since no boot of this tier runs under icount.
pub fn freed_by_the_root_revoke(ctx: &TestContext) -> TestResult
{
    rounds(ctx, 1).map(drop)
}

/// `count` rounds with one child, then with [`CHILDREN`]. `Err` when a call
/// failed or a child outlived the revoke of the root; else the verdict on the
/// least costs. A sent capability costs its receiver, its next holders and the
/// thread that deletes it the same whatever the number of capabilities derived
/// from it.
pub fn rounds(ctx: &TestContext, count: u32) -> Result<TestResult, &'static str>
{
    thread_set_affinity(ctx.thread_cap, CASE_CPU).map_err(|_| "sent_children: pin failed")?;
    let result = compare(ctx, count);
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "sent_children: restore affinity failed");
    let verdict = result?;
    restored?;
    Ok(verdict)
}

fn compare(ctx: &TestContext, count: u32) -> Result<TestResult, &'static str>
{
    let one = least_costs(ctx, 1, count)?;
    let many = least_costs(ctx, CHILDREN, count)?;
    if grew(one.receive, many.receive)
    {
        return Ok(Err(
            "sent_children: the receiver of a queued call paid for the children",
        ));
    }
    if grew(one.round_trip, many.round_trip)
    {
        return Ok(Err(
            "sent_children: a call or a reply paid for the children",
        ));
    }
    if grew(one.move_cap, many.move_cap)
    {
        return Ok(Err("sent_children: the move paid for the children"));
    }
    if grew(one.delete, many.delete)
    {
        return Ok(Err("sent_children: the delete paid for the children"));
    }
    Ok(Ok(()))
}

/// The least costs of `count` rounds with `children` children, logged.
fn least_costs(ctx: &TestContext, children: u32, count: u32) -> Result<Costs, &'static str>
{
    let mut least = Costs::NONE;
    for _ in 0..count
    {
        least = least.least(round(ctx, children)?);
    }
    crate::log_args(format_args!(
        "sent_children children={children} receive={} round_trip={} move={} delete={} (cycles)",
        least.receive, least.round_trip, least.move_cap, least.delete
    ));
    Ok(least)
}

/// An endpoint in ktest's own `CSpace`.
fn endpoint(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_endpoint(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "sent_children: cap_create_endpoint failed")
}

/// One round: a copy of a fresh notification, with `children` children, goes
/// to a peer, which sends it back in a queued call; the case then sends it to
/// the parked peer, takes it back in the reply, moves it, and deletes it.
fn round(ctx: &TestContext, children: u32) -> Result<Costs, &'static str>
{
    let root = cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "sent_children: cap_create_notification failed")?;
    let mut sent = cap_copy(root.0, ctx.cspace_cap, RIGHTS_ALL)
        .map(Owned)
        .map_err(|_| "sent_children: copy the root failed")?;
    let children = Children::of(ctx, sent.0, children)?;
    let from_peer = endpoint(ctx)?;
    let to_peer = endpoint(ctx)?;

    let peer = start_peer(ctx, &from_peer, &to_peer, &mut sent)?;
    let (receive, received) = receive_queued(ctx, from_peer.0)?;
    let mut received = Owned(received);
    crate::spawn::wait_until_in_syscall(
        peer.th,
        syscall_abi::SYS_IPC_RECV,
        crate::scaled_polls(2000),
    )?;
    let (round_trip, returned) = exchange(ctx, to_peer.0, received.0)?;
    received.take();
    let mut returned = Owned(returned);
    crate::spawn::wait_until_exited(peer.th, crate::scaled_polls(2000))?;
    if PEER_FAILED.load(Ordering::Acquire) != 0
    {
        return Err("sent_children: the peer's call, receive or reply failed");
    }

    let before = cycles();
    let moved = cap_move(returned.0, ctx.cspace_cap);
    let move_cap = cycles().wrapping_sub(before);
    let mut moved = moved
        .map(Owned)
        .map_err(|_| "sent_children: the move failed")?;
    returned.take();

    let before = cycles();
    let deleted = cap_delete(moved.0);
    let delete = cycles().wrapping_sub(before);
    deleted.map_err(|_| "sent_children: the delete failed")?;
    moved.take();

    // The children followed each move, and the delete left them to the root.
    cap_revoke_all(root.0).map_err(|_| "sent_children: revoke the root failed")?;
    if !children.all_gone()?
    {
        return Err("sent_children: a child left the reach of the root's revoke");
    }
    Ok(Costs {
        receive,
        round_trip,
        move_cap,
        delete,
    })
}

/// Start the peer with its two endpoint capabilities and `sent`, moved into
/// its `CSpace`.
fn start_peer(
    ctx: &TestContext,
    from_peer: &Owned,
    to_peer: &Owned,
    sent: &mut Owned,
) -> Result<SpawnedChild, &'static str>
{
    let page = crate::IpcPage::addr(core::ptr::addr_of_mut!(PEER_PAGE));
    let peer = crate::spawn::new_child_with_buffer(ctx, page)?;
    let call = cap_copy(from_peer.0, peer.cs, RIGHTS_EP_SEND_GRANT)
        .map_err(|_| "sent_children: copy the call endpoint failed")?;
    let serve = cap_copy(to_peer.0, peer.cs, RIGHTS_EP_RECEIVE | RIGHTS_EP_GRANT)
        .map_err(|_| "sent_children: copy the serve endpoint failed")?;
    let moved = cap_move(sent.0, peer.cs).map_err(|_| "sent_children: move to the peer failed")?;
    sent.take();
    PEER_FAILED.store(0, Ordering::Release);
    // SAFETY: the peer of this round has not been started, and the last
    // round's has exited.
    let arg = unsafe {
        PEER_ARGS.publish(
            0,
            PeerArgs {
                call,
                serve,
                sent: moved,
            },
        )
    };
    // SAFETY: `PEER_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(PEER_STACK)) };
    // SAFETY: the stack is this case's own, on which no other live thread runs.
    unsafe { crate::spawn::configure_and_start(&peer, peer_entry, stack_top, arg) }?;
    Ok(peer)
}

/// Take the peer's call once it is queued: the cycles of the receive that
/// took it, and the capability it carried.
fn receive_queued(ctx: &TestContext, ep: u64) -> Result<(u64, u64), &'static str>
{
    for _ in 0..crate::scaled_bound(1000)
    {
        thread_sleep(2).map_err(|_| "sent_children: thread_sleep failed")?;
        let before = cycles();
        // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
        let got = unsafe { ipc::ipc_try_recv(ep, ctx.ipc_buf) };
        let took = cycles().wrapping_sub(before);
        match got
        {
            Ok(msg) =>
            {
                let &[cap] = msg.caps()
                else
                {
                    return Err("sent_children: the queued call brought no capability");
                };
                // SAFETY: as above.
                unsafe { ipc::ipc_reply(&IpcMessage::new(0), ctx.ipc_buf) }
                    .map_err(|_| "sent_children: the reply failed")?;
                return Ok((took, cap));
            }
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 =>
            {}
            Err(_) => return Err("sent_children: the receive failed"),
        }
    }
    Err("sent_children: the peer's call never queued")
}

/// Send `cap` to the parked peer and take it back in the reply: the cycles of
/// the call, and the capability's new handle.
fn exchange(ctx: &TestContext, ep: u64, cap: u64) -> Result<(u64, u64), &'static str>
{
    let msg = carrying(cap);
    let before = cycles();
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let reply = unsafe { ipc::ipc_call(ep, &msg, ctx.ipc_buf) };
    let took = cycles().wrapping_sub(before);
    match reply.as_ref().map(IpcMessage::caps)
    {
        Ok(&[returned]) => Ok((took, returned)),
        Ok(_) => Err("sent_children: the reply brought no capability"),
        Err(_) => Err("sent_children: the call failed"),
    }
}

/// A message that carries `cap` alone.
#[inline(never)]
fn carrying(cap: u64) -> IpcMessage
{
    IpcMessage::builder(0).cap(cap).build()
}

/// The peer: sends its capability in a call, then serves one call by sending
/// the capability it brought back in the reply.
extern "C" fn peer_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_peer` published for this thread.
    let args: PeerArgs = unsafe { child_args(arg) };
    let buf = crate::IpcPage::addr(core::ptr::addr_of_mut!(PEER_PAGE)) as *mut u64;
    if !(peer_calls(args, buf) && peer_serves(args, buf))
    {
        PEER_FAILED.store(1, Ordering::Release);
    }
    thread_exit()
}

/// The peer's call; whether it was replied to.
#[inline(never)]
fn peer_calls(args: PeerArgs, buf: *mut u64) -> bool
{
    // SAFETY: buf is the IPC buffer this thread was created with.
    unsafe { ipc::ipc_call(args.call, &carrying(args.sent), buf) }.is_ok()
}

/// The peer's receive and reply; whether both succeeded.
#[inline(never)]
fn peer_serves(args: PeerArgs, buf: *mut u64) -> bool
{
    // SAFETY: buf is the IPC buffer this thread was created with.
    let Ok(request) = (unsafe { ipc::ipc_recv(args.serve, buf) })
    else
    {
        return false;
    };
    let &[cap] = request.caps()
    else
    {
        return false;
    };
    // SAFETY: as above.
    unsafe { ipc::ipc_reply(&carrying(cap), buf) }.is_ok()
}
