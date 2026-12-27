// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/sent_payer.rs

//! What a capability a client sends costs the server that receives and deletes
//! it.
//!
//! A client chooses how many threads wait on an endpoint it sends, and how much
//! an object it sends holds. The receive that takes the capability and the
//! delete that drops the object's last reference each cost the server the same
//! whatever the client chose, but for the delete that ends an `Mmio` object's
//! mappings (core/kernel/docs/capability-internals.md § Reaper). The case is
//! the server: every capability reaches it in a queued call, and it counts the
//! cycles of that receive and of its delete with one and with many waiters,
//! capabilities, observers and mappings. Tier 1 checks that every call succeeds
//! and that what the client sent is reclaimed; `crate::icount` judges the costs.

use syscall::{
    cap_bind_death, cap_copy, cap_create_aspace, cap_create_cspace, cap_create_endpoint,
    cap_create_notification, cap_create_thread, cap_delete, cap_derive, cap_info, cap_move,
    event_queue_create_observed, mmio_map, pool_donate, thread_exit, thread_set_affinity,
    thread_sleep,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CSPACE_IPC_RECV_RESERVE, PAGE_SIZE, RIGHTS_ALL, RIGHTS_EP_RECEIVE,
    RIGHTS_EP_SEND_GRANT, SYS_IPC_CALL, SYS_IPC_RECV, ipc_call_count_arg,
};

use super::locked_windows::{BOUND, CALL_LABEL, Waiters};
use super::teardown_windows::{Owned, mmio_arena_pages, probe_page_cap};
use crate::icount::{cycles, grew};
use crate::spawn::{
    ArgBlock, child_args, configure_and_start_thread, wait_until_exited, wait_until_in_syscall,
};
use crate::{ChildStack, TestContext, TestResult};

/// Threads parked on the endpoint in the round that has many: as many as one
/// [`Waiters`] holds.
const WAITERS_MANY: u32 = 1024;
const _: () = assert!(WAITERS_MANY as usize == BOUND);
/// Capabilities or observers of the object in the round that has many.
const HELD_MANY: u32 = 16_384;
/// Observer nodes of the event queue in the round that has many: more than
/// [`HELD_MANY`], since a node costs its teardown the least.
const NODES_MANY: u32 = 65_536;
/// Mappings of the `Mmio` object in the round that has many.
const MAPPINGS_MANY: u32 = 1024;
/// The CPU the case's thread is pinned to, whose cycle counter it reads.
const CASE_CPU: u32 = 0;
/// Base of the mappings in the fresh address space of the `Mmio` path, inside
/// every paging mode's user range; no thread runs in it.
const SPACE_VA: u64 = 0x8_0000_0000;

/// What one capability cost the server, in cycles of the case's CPU.
#[derive(Clone, Copy)]
struct Costs
{
    /// The receive that took it from a queued call.
    receive: u64,
    /// The delete of it.
    delete: u64,
}

impl Costs
{
    /// Whether the receive, or the delete when `path` bounds it, grew from what
    /// it cost in `one`.
    fn outgrow(self, one: Self, path: &Path) -> bool
    {
        grew(one.receive, self.receive) || (path.bounds_delete && grew(one.delete, self.delete))
    }
}

/// One thing a client can size: the round that sends it at a size, the size
/// that is many, whether the delete is held to the bound as the receive is, and
/// the failure when the server pays for that.
struct Path
{
    name: &'static str,
    round: fn(&TestContext, u32) -> Result<Costs, &'static str>,
    many: u32,
    bounds_delete: bool,
    paid: &'static str,
}

const PATHS: [Path; 8] = [
    Path {
        name: "receivers",
        round: receivers_of_the_sent,
        many: WAITERS_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for the receivers parked through the capability",
    },
    Path {
        name: "receivers_of_another",
        round: receivers_of_another,
        many: WAITERS_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for the receivers parked through another capability",
    },
    Path {
        name: "callers",
        round: callers,
        many: WAITERS_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for the endpoint's queued callers",
    },
    Path {
        name: "cspace_of_copies",
        round: cspace_of_copies,
        many: HELD_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for the copies a CSpace held",
    },
    Path {
        name: "cspace_of_objects",
        round: cspace_of_objects,
        many: HELD_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for the objects a CSpace held",
    },
    Path {
        name: "thread_observers",
        round: observed_thread,
        many: HELD_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for a thread's death observers",
    },
    Path {
        name: "queue_nodes",
        round: queue_of_nodes,
        many: NODES_MANY,
        bounds_delete: true,
        paid: "sent_payer: the server paid for an event queue's observer nodes",
    },
    Path {
        name: "mmio_mappings",
        round: mapped_mmio,
        many: MAPPINGS_MANY,
        // The delete ends the mappings itself, so that none outlives a revoke
        // that follows it (docs/capability-model.md § Mmio); it is only logged.
        bounds_delete: false,
        paid: "sent_payer: the receive paid for an Mmio object's mappings",
    },
];

#[derive(Clone, Copy)]
struct SenderArgs
{
    /// SEND and GRANT on the endpoint the case receives on.
    call: u64,
    /// The capability the sender sends.
    sent: u64,
    /// The sender's IPC buffer.
    page: u64,
}

static SENDER_ARGS: ArgBlock<SenderArgs, 1> = ArgBlock::new(SenderArgs {
    call: 0,
    sent: 0,
    page: 0,
});
static mut SENDER_STACK: ChildStack = ChildStack::ZERO;
static mut SENDER_PAGE: crate::IpcPage = crate::IpcPage::ZERO;

/// Tier 1: what a client sends reaches the server, at either size of every
/// path, and is reclaimed after the server's delete. The verdict on the costs
/// is dropped, since no boot of this tier runs under icount.
pub fn reclaimed_after_the_delete(ctx: &TestContext) -> TestResult
{
    rounds(ctx, 1).map(drop)
}

/// `count` rounds of each size of every path. `Err` when a call failed, or when
/// what the client sent is not reclaimed after the delete; else the verdict on
/// the least costs. The receive and the delete of a sent capability cost the
/// server the same whatever its client sized, but for the delete of an `Mmio`
/// capability, which ends the mappings made through it.
pub fn rounds(ctx: &TestContext, count: u32) -> Result<TestResult, &'static str>
{
    thread_set_affinity(ctx.thread_cap, CASE_CPU).map_err(|_| "sent_payer: pin failed")?;
    let result = compare(ctx, count);
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "sent_payer: restore affinity failed");
    let verdict = result?;
    restored?;
    Ok(verdict)
}

/// Measure every path before judging any, so a failure's log has them all.
fn compare(ctx: &TestContext, count: u32) -> Result<TestResult, &'static str>
{
    // The spill chunks of the mappings come from ktest's own arena.
    pool_donate(
        ctx.memory_base,
        ctx.cspace_cap,
        mmio_arena_pages(u64::from(MAPPINGS_MANY)),
    )
    .map_err(|_| "sent_payer: fund ktest's arena failed")?;
    let mut verdict = Ok(());
    for path in &PATHS
    {
        let one = least_costs(ctx, path, 1, count)?;
        if least_costs(ctx, path, path.many, count)?.outgrow(one, path)
        {
            verdict = verdict.and(Err(path.paid));
        }
    }
    Ok(verdict)
}

/// The least costs of `count` rounds of `path` at `size`, logged.
fn least_costs(ctx: &TestContext, path: &Path, size: u32, count: u32)
-> Result<Costs, &'static str>
{
    let mut least = Costs {
        receive: u64::MAX,
        delete: u64::MAX,
    };
    for _ in 0..count
    {
        let before = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
            .map_err(|_| "sent_payer: cap_info(MEMORY_AVAILABLE) failed")?;
        let costs = (path.round)(ctx, size)?;
        least.receive = least.receive.min(costs.receive);
        least.delete = least.delete.min(costs.delete);
        // The reclaim may follow the delete's return; the next round starts
        // once it is over.
        crate::spawn::wait_memory_baseline(ctx.memory_base, before, crate::scaled_polls(2000))?;
    }
    crate::log_args(format_args!(
        "sent_payer path={} size={size} receive={} delete={} (cycles)",
        path.name, least.receive, least.delete
    ));
    Ok(least)
}

/// Receive `sent` from a sender thread's queued call: the cycles of the
/// receive, and the capability received.
pub(crate) fn deliver(ctx: &TestContext, sent: Owned) -> Result<(u64, Owned), &'static str>
{
    let carrier = endpoint(ctx)?;
    let call = Owned(
        cap_derive(carrier.0, RIGHTS_EP_SEND_GRANT)
            .map_err(|_| "sent_payer: derive the send capability failed")?,
    );
    deliver_through(ctx, sent, carrier.0, call.0, || {})
}

/// [`deliver`] by a call through `call`, received through `carrier`, with
/// `queued` run once the call is queued.
pub(super) fn deliver_through(
    ctx: &TestContext,
    mut sent: Owned,
    carrier: u64,
    call: u64,
    queued: impl FnOnce(),
) -> Result<(u64, Owned), &'static str>
{
    let sender = queue_call(ctx, call, sent.0)?;
    queued();
    let (took, received) = receive_queued(ctx, carrier)?;
    let received = Owned(received);
    sent.take();
    wait_until_exited(sender.0, crate::scaled_polls(2000))?;
    Ok((took, received))
}

/// Start the sender, whose last thread has exited, and wait until its call
/// through `call` with `sent` is queued.
fn queue_call(ctx: &TestContext, call: u64, sent: u64) -> Result<Owned, &'static str>
{
    let page = crate::IpcPage::addr(core::ptr::addr_of_mut!(SENDER_PAGE));
    // SAFETY: `SENDER_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(SENDER_STACK)) };
    let sender = Owned(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, page)
            .map_err(|_| "sent_payer: create a sender failed")?,
    );
    // SAFETY: this sender has not been started, and the entry's last one has
    // exited.
    let arg = unsafe { SENDER_ARGS.publish(0, SenderArgs { call, sent, page }) };
    // SAFETY: the stack is this case's own, on which no other live thread runs.
    unsafe { configure_and_start_thread(sender.0, sender_entry, stack_top, arg) }?;
    wait_until_in_syscall(sender.0, SYS_IPC_CALL, crate::scaled_polls(2000))?;
    Ok(sender)
}

/// Receive `sent` and delete it at once.
fn deliver_and_delete(ctx: &TestContext, sent: Owned) -> Result<Costs, &'static str>
{
    let (receive, received) = deliver(ctx, sent)?;
    let delete = timed_delete(received)?;
    Ok(Costs { receive, delete })
}

/// Delete `cap`: the cycles of the call.
fn timed_delete(mut cap: Owned) -> Result<u64, &'static str>
{
    let before = cycles();
    let deleted = cap_delete(cap.0);
    let took = cycles().wrapping_sub(before);
    deleted.map_err(|_| "sent_payer: the delete failed")?;
    cap.take();
    Ok(took)
}

/// Take the sender's call once it is queued: the cycles of the receive that
/// took it, and the capability it carried.
fn receive_queued(ctx: &TestContext, ep: u64) -> Result<(u64, u64), &'static str>
{
    for _ in 0..crate::scaled_bound(1000)
    {
        thread_sleep(2).map_err(|_| "sent_payer: thread_sleep failed")?;
        let before = cycles();
        // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
        let got = unsafe { ipc::ipc_try_recv(ep, ctx.ipc_buf) };
        let took = cycles().wrapping_sub(before);
        let msg = match got
        {
            Ok(msg) => msg,
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => continue,
            Err(_) => return Err("sent_payer: the receive failed"),
        };
        let &[cap] = msg.caps()
        else
        {
            return Err("sent_payer: the queued call brought no capability");
        };
        // SAFETY: as above.
        unsafe { ipc::ipc_reply(&ipc::IpcMessage::new(0), ctx.ipc_buf) }
            .map_err(|_| "sent_payer: the reply failed")?;
        return Ok((took, cap));
    }
    Err("sent_payer: the sender's call never queued")
}

/// The sender: sends its capability in one call.
extern "C" fn sender_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry the case published for this thread.
    let args: SenderArgs = unsafe { child_args(arg) };
    send(args);
    thread_exit()
}

/// The sender's call. Its outcome shows in what the case receives.
#[inline(never)]
fn send(args: SenderArgs)
{
    let buf = args.page as *mut u64;
    let msg = ipc::IpcMessage::builder(0).cap(args.sent).build();
    // SAFETY: buf is the IPC buffer this thread was created with.
    let _ = unsafe { ipc::ipc_call(args.call, &msg, buf) };
}

/// An endpoint in ktest's own `CSpace`.
fn endpoint(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_endpoint(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "sent_payer: create an endpoint failed")
}

/// `count` threads parked in a receive through `ep`.
fn receivers(ctx: &TestContext, ep: u64, count: u32) -> Result<Waiters, &'static str>
{
    Waiters::new(ctx, [SYS_IPC_RECV, ep, 0, 0, 0, 0, 0], count as usize)
}

/// A Receive capability through which `count` threads wait.
fn receivers_of_the_sent(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    let sent = endpoint(ctx)?;
    let waiters = receivers(ctx, sent.0, count)?;
    let costs = deliver_and_delete(ctx, sent)?;
    waiters.await_exits()?;
    Ok(costs)
}

/// A Receive capability of an endpoint on which `count` threads wait through
/// another one, which the client keeps.
fn receivers_of_another(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    let kept = endpoint(ctx)?;
    let sent = Owned(
        cap_derive(kept.0, RIGHTS_ALL)
            .map_err(|_| "sent_payer: derive the sent capability failed")?,
    );
    let (receive, received) = deliver(ctx, sent)?;
    let waiters = receivers(ctx, kept.0, count)?;
    let delete = timed_delete(received)?;
    drop(kept);
    waiters.await_exits()?;
    Ok(Costs { receive, delete })
}

/// The one Receive capability of an endpoint on which `count` callers wait.
fn callers(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    let sent = endpoint(ctx)?;
    let send_only = Owned(
        cap_derive(sent.0, RIGHTS_ALL & !RIGHTS_EP_RECEIVE)
            .map_err(|_| "sent_payer: derive the send capability failed")?,
    );
    let call = [
        SYS_IPC_CALL,
        send_only.0,
        CALL_LABEL,
        ipc_call_count_arg(0, 0),
        0,
        0,
        0,
    ];
    let waiters = Waiters::new(ctx, call, count as usize)?;
    let costs = deliver_and_delete(ctx, sent)?;
    waiters.await_exits()?;
    Ok(costs)
}

/// A `CSpace` with room for `slots` capabilities.
fn cspace(ctx: &TestContext, slots: u32) -> Result<Owned, &'static str>
{
    let slots = u64::from(slots).saturating_add(CSPACE_IPC_RECV_RESERVE);
    let pages = crate::cspace_geometry::pages_to_cover(slots).saturating_add(1);
    cap_create_cspace(ctx.memory_base, pages)
        .map(Owned)
        .map_err(|_| "sent_payer: create a CSpace failed")
}

/// A `CSpace` that holds `count` copies of one capability.
fn cspace_of_copies(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    let root = Owned(
        cap_create_notification(ctx.memory_base)
            .map_err(|_| "sent_payer: create a notification failed")?,
    );
    let full = cspace(ctx, count)?;
    for _ in 0..count
    {
        cap_copy(root.0, full.0, RIGHTS_ALL).map_err(|_| "sent_payer: copy failed")?;
    }
    deliver_and_delete(ctx, full)
}

/// A `CSpace` that holds the only capabilities to `count` endpoints, sent.
fn cspace_of_objects(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    deliver_and_delete(ctx, cspace_holding(ctx, count)?)
}

/// A `CSpace` that holds the only capabilities to `count` endpoints.
pub(super) fn cspace_holding(ctx: &TestContext, count: u32) -> Result<Owned, &'static str>
{
    let full = cspace(ctx, count)?;
    for _ in 0..count
    {
        let mut object = endpoint(ctx)?;
        cap_move(object.0, full.0).map_err(|_| "sent_payer: move an endpoint failed")?;
        object.take();
    }
    Ok(full)
}

/// An event queue with room for `nodes` death observers.
fn observed_queue(ctx: &TestContext, nodes: u32) -> Result<Owned, &'static str>
{
    event_queue_create_observed(ctx.memory_base, 1, nodes)
        .map(Owned)
        .map_err(|_| "sent_payer: create an event queue failed")
}

/// A thread, never started, whose death `count` observers wait for.
fn observed_thread(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    let queue = observed_queue(ctx, count)?;
    let thread = Owned(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "sent_payer: create a thread failed")?,
    );
    for correlator in 0..u64::from(count)
    {
        cap_bind_death(thread.0, queue.0, correlator)
            .map_err(|_| "sent_payer: bind an observer failed")?;
    }
    deliver_and_delete(ctx, thread)
}

/// An event queue with `count` observer nodes, none bound.
fn queue_of_nodes(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    deliver_and_delete(ctx, observed_queue(ctx, count)?)
}

/// An `Mmio` object with `count` one-page mappings in a space of its own.
fn mapped_mmio(ctx: &TestContext, count: u32) -> Result<Costs, &'static str>
{
    let count = u64::from(count);
    let space = Owned(
        cap_create_aspace(ctx.memory_base, count.div_ceil(512).saturating_add(14))
            .map_err(|_| "sent_payer: create an address space failed")?,
    );
    let object = Owned(
        cap_derive(probe_page_cap(ctx)?, RIGHTS_ALL)
            .map_err(|_| "sent_payer: derive the Mmio object failed")?,
    );
    for page in 0..count
    {
        let va = SPACE_VA.saturating_add(page.saturating_mul(PAGE_SIZE));
        // SAFETY: the space is fresh and no thread runs in it, so nothing
        // reads the mapping and no Rust object of ktest is at the address.
        unsafe { mmio_map(space.0, object.0, va, 0) }
            .map_err(|_| "sent_payer: map the Mmio object failed")?;
    }
    deliver_and_delete(ctx, object)
}
