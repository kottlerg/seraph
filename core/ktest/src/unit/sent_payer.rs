// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/sent_payer.rs

//! What a server pays for a capability a client sends it.

use syscall::{
    cap_bind_death, cap_copy, cap_create_aspace, cap_create_cspace, cap_create_endpoint,
    cap_create_notification, cap_create_thread, cap_delete, cap_derive, cap_move,
    event_queue_create_observed, mmio_map, pool_donate, thread_exit, thread_set_affinity,
    thread_sleep,
};
use syscall_abi::{
    CSPACE_IPC_RECV_RESERVE, PAGE_SIZE, RIGHTS_ALL, RIGHTS_EP_RECEIVE, RIGHTS_EP_SEND_GRANT,
    SYS_IPC_CALL, SYS_IPC_RECV, ipc_call_count_arg,
};

use super::locked_windows::{CALL_LABEL, Waiters};
use super::sent_children::cycles;
use super::teardown_windows::{Owned, mmio_arena_pages, probe_page_cap};
use crate::spawn::{ArgBlock, child_args, configure_and_start_thread, wait_until_exited};
use crate::{ChildStack, TestContext, TestResult};

const ROUNDS: u32 = 4;
const CASE_CPU: u32 = 0;
const SPACE_VA: u64 = 0x8_0000_0000;

#[derive(Clone, Copy)]
struct SenderArgs
{
    call: u64,
    sent: u64,
}

static SENDER_ARGS: ArgBlock<SenderArgs, 1> = ArgBlock::new(SenderArgs { call: 0, sent: 0 });
static mut SENDER_STACK: ChildStack = ChildStack::ZERO;
static mut SENDER_PAGE: crate::IpcPage = crate::IpcPage::ZERO;

/// The cost of one path at one size.
type Cost = fn(&TestContext, u32) -> Result<u64, &'static str>;

pub fn pays_a_bounded_cost(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, CASE_CPU).map_err(|_| "sent_payer: pin failed")?;
    let result = compare(ctx);
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "sent_payer: restore affinity failed");
    result.and(restored)
}

fn compare(ctx: &TestContext) -> TestResult
{
    let paths: [(&str, Cost, &[u32]); 8] = [
        ("receive_receivers", receive_with_receivers, &[1, 64, 512]),
        ("delete_receivers", delete_with_receivers, &[1, 64, 512]),
        ("delete_callers", delete_with_callers, &[1, 64, 512]),
        (
            "delete_cspace_copies",
            delete_cspace_of_copies,
            &[1, 1024, 16_384],
        ),
        (
            "delete_cspace_objects",
            delete_cspace_of_objects,
            &[1, 1024, 16_384],
        ),
        (
            "delete_thread_observers",
            delete_thread_with_observers,
            &[1, 1024, 16_384],
        ),
        (
            "delete_queue_nodes",
            delete_queue_with_nodes,
            &[1, 1024, 16_384],
        ),
        (
            "delete_mmio_mappings",
            delete_mmio_with_mappings,
            &[1, 256, 1024],
        ),
    ];
    for (name, cost, sizes) in paths
    {
        for &size in sizes
        {
            let mut least = u64::MAX;
            for _ in 0..ROUNDS
            {
                least = least.min(cost(ctx, size)?);
            }
            crate::log_args(format_args!(
                "sent_payer path={name} size={size} cycles={least}"
            ));
        }
    }
    Ok(())
}

fn timed_delete(mut owner: Owned) -> Result<u64, &'static str>
{
    let before = cycles();
    let deleted = cap_delete(owner.0);
    let took = cycles().wrapping_sub(before);
    deleted.map_err(|_| "sent_payer: the delete failed")?;
    owner.take();
    Ok(took)
}

fn endpoint(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_endpoint(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "sent_payer: create an endpoint failed")
}

fn receivers(ctx: &TestContext, ep: u64, count: u32) -> Result<Waiters, &'static str>
{
    Waiters::new(ctx, [SYS_IPC_RECV, ep, 0, 0, 0, 0, 0], count as usize)
}

fn receive_with_receivers(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
{
    let carrier = endpoint(ctx)?;
    let mut sent = endpoint(ctx)?;
    let waiters = receivers(ctx, sent.0, count)?;
    let call = Owned(
        cap_derive(carrier.0, RIGHTS_EP_SEND_GRANT)
            .map_err(|_| "sent_payer: derive the send capability failed")?,
    );
    let page = crate::IpcPage::addr(core::ptr::addr_of_mut!(SENDER_PAGE));
    let sender = Owned(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, page)
            .map_err(|_| "sent_payer: create the sender failed")?,
    );
    // SAFETY: this round's sender has not been started and the last round's has exited.
    let arg = unsafe {
        SENDER_ARGS.publish(
            0,
            SenderArgs {
                call: call.0,
                sent: sent.0,
            },
        )
    };
    // SAFETY: `SENDER_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(SENDER_STACK)) };
    // SAFETY: the stack is this case's own, on which no other live thread runs.
    unsafe { configure_and_start_thread(sender.0, sender_entry, stack_top, arg) }?;
    let (took, received) = receive_queued(ctx, carrier.0)?;
    let _received = Owned(received);
    sent.take();
    wait_until_exited(sender.0, crate::scaled_polls(2000))?;
    waiters.await_exits()?;
    Ok(took)
}

fn receive_queued(ctx: &TestContext, ep: u64) -> Result<(u64, u64), &'static str>
{
    for _ in 0..crate::scaled_bound(1000)
    {
        thread_sleep(2).map_err(|_| "sent_payer: thread_sleep failed")?;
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
                    return Err("sent_payer: the queued call brought no capability");
                };
                // SAFETY: as above.
                unsafe { ipc::ipc_reply(&ipc::IpcMessage::new(0), ctx.ipc_buf) }
                    .map_err(|_| "sent_payer: the reply failed")?;
                return Ok((took, cap));
            }
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 =>
            {}
            Err(_) => return Err("sent_payer: the receive failed"),
        }
    }
    Err("sent_payer: the sender's call never queued")
}

extern "C" fn sender_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry the case published for this thread.
    let args: SenderArgs = unsafe { child_args(arg) };
    send(args);
    thread_exit()
}

#[inline(never)]
fn send(args: SenderArgs)
{
    let buf = crate::IpcPage::addr(core::ptr::addr_of_mut!(SENDER_PAGE)) as *mut u64;
    let msg = ipc::IpcMessage::builder(0).cap(args.sent).build();
    // SAFETY: buf is the IPC buffer this thread was created with.
    let _ = unsafe { ipc::ipc_call(args.call, &msg, buf) };
}

fn delete_with_receivers(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
{
    let ep = endpoint(ctx)?;
    let waiters = receivers(ctx, ep.0, count)?;
    let took = timed_delete(ep)?;
    waiters.await_exits()?;
    Ok(took)
}

fn delete_with_callers(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
{
    let ep = endpoint(ctx)?;
    let send_only = Owned(
        cap_derive(ep.0, RIGHTS_ALL & !RIGHTS_EP_RECEIVE)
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
    let took = timed_delete(ep)?;
    waiters.await_exits()?;
    Ok(took)
}

fn cspace(ctx: &TestContext, slots: u32) -> Result<Owned, &'static str>
{
    let slots = u64::from(slots).saturating_add(CSPACE_IPC_RECV_RESERVE);
    let pages = crate::cspace_geometry::pages_to_cover(slots).saturating_add(1);
    cap_create_cspace(ctx.memory_base, pages)
        .map(Owned)
        .map_err(|_| "sent_payer: create a CSpace failed")
}

fn delete_cspace_of_copies(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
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
    timed_delete(full)
}

fn delete_cspace_of_objects(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
{
    let full = cspace(ctx, count)?;
    for _ in 0..count
    {
        let mut object = endpoint(ctx)?;
        cap_move(object.0, full.0).map_err(|_| "sent_payer: move an endpoint failed")?;
        object.take();
    }
    timed_delete(full)
}

fn delete_thread_with_observers(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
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
    timed_delete(thread)
}

fn observed_queue(ctx: &TestContext, nodes: u32) -> Result<Owned, &'static str>
{
    event_queue_create_observed(ctx.memory_base, 1, nodes)
        .map(Owned)
        .map_err(|_| "sent_payer: create an event queue failed")
}

fn delete_queue_with_nodes(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
{
    timed_delete(observed_queue(ctx, count)?)
}

fn delete_mmio_with_mappings(ctx: &TestContext, count: u32) -> Result<u64, &'static str>
{
    let count = u64::from(count);
    pool_donate(ctx.memory_base, ctx.cspace_cap, mmio_arena_pages(count))
        .map_err(|_| "sent_payer: fund ktest's arena failed")?;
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
    timed_delete(object)
}
