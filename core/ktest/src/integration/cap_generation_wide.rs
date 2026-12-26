// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/cap_generation_wide.rs

//! Integration: the full width of a cap handle is validated (#637).
//!
//! Exercises `docs/capability-model.md` § Capability Handle Format with
//! generations past one byte and handle bits past 32:
//!
//! 1. A slot recycled 256 times keeps its index while its generation moves
//!    past 255, and the handle from 256 recycles earlier stays stale. A
//!    generation stored or carried in 8 bits wraps back to that handle's
//!    value there, and the stale handle would name the new occupant.
//! 2. A live handle with only its high half altered (bit 63 set, the
//!    generation off by one, the generation cleared) is refused, so the
//!    kernel decodes the whole register and truncates nothing.
//! 3. A call that transfers the stale handle is refused before it blocks: the
//!    IPC buffer's cap block carries the full handle, generation included.
//! 4. A cap-bearing call or reply of a thread created with no IPC buffer is
//!    refused with `InvalidArgument`, since the cap handles travel in that
//!    page; the reply's refusal takes precedence over its missing reply
//!    capability.

use ipc::IpcMessage;
use syscall::{
    MsgRegs, cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete,
    notification_send, notification_wait_timeout, raw_ipc_call, raw_ipc_reply, thread_exit,
};
use syscall_abi::{
    CAP_GEN_MASK, SyscallError, cap_handle_encode, cap_handle_gen, cap_handle_index,
};

use crate::spawn::{ArgBlock, SpawnedChild, child_args};
use crate::{ChildStack, IpcPage, TestContext, TestResult};

/// Recycles of one slot between the stale handle and the live one: the
/// period of an 8-bit generation.
const RECYCLES: u32 = 256;

pub fn run(ctx: &TestContext) -> TestResult
{
    crate::log("cap_generation_wide: starting");

    let (stale, live) = recycle_past_one_byte(ctx)?;
    let result = check_live_and_stale(ctx, stale, live);
    cap_delete(live).ok();
    result?;

    crate::log("cap_generation_wide: PASS");
    Ok(())
}

/// Create a notification, then delete and recreate it `RECYCLES` times on the
/// same slot (the slot freed last is the next one handed out). Returns `(stale, live)`: the first
/// handle and the last occupant's.
fn recycle_past_one_byte(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let stale = cap_create_notification(ctx.memory_base)
        .map_err(|_| "cap_generation_wide: cap_create_notification (first) failed")?;
    let mut live = stale;
    for _ in 0..RECYCLES
    {
        cap_delete(live)
            .map_err(|_| "cap_generation_wide: cap_delete in the recycle loop failed")?;
        live = cap_create_notification(ctx.memory_base)
            .map_err(|_| "cap_generation_wide: cap_create_notification in the loop failed")?;
        if cap_handle_index(live) != cap_handle_index(stale)
        {
            cap_delete(live).ok();
            return Err("cap_generation_wide: freed slot was not recycled (index differs)");
        }
    }
    if Some(cap_handle_gen(live)) != cap_handle_gen(stale).checked_add(RECYCLES)
    {
        cap_delete(live).ok();
        return Err("cap_generation_wide: generation did not advance once per recycle");
    }
    Ok((stale, live))
}

fn check_live_and_stale(ctx: &TestContext, stale: u64, live: u64) -> TestResult
{
    // The live handle works.
    notification_send(live, 0x1).map_err(|_| "cap_generation_wide: live handle send failed")?;

    // (1) The handle from 256 recycles earlier is stale, not an alias.
    expect_invalid_cap(
        notification_send(stale, 0x1),
        "cap_generation_wide: handle 256 recycles stale still names the slot",
    )?;

    // (2) Altering only the bits above the index is refused.
    let index = cap_handle_index(live);
    let generation = cap_handle_gen(live);
    let altered = [
        live | (1u64 << 63),
        cap_handle_encode(index, generation.wrapping_add(1) & CAP_GEN_MASK),
        u64::from(index),
    ];
    for handle in altered
    {
        expect_invalid_cap(
            notification_send(handle, 0x1),
            "cap_generation_wide: handle with an altered high half accepted",
        )?;
    }

    // (3) and (4) need an endpoint to call; nothing receives on it, so a call
    // that passed its checks would block, and each call below must fail first.
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "cap_generation_wide: cap_create_endpoint failed")?;
    let result = check_call_paths(ctx, ep, stale);
    cap_delete(ep).ok();
    result
}

/// Cases (3) and (4), each a child thread of ktest's own `CSpace` that makes
/// the call: one the kernel wrongly accepts leaves the child blocked on `ep`,
/// and the bounded wait of [`in_child`] reports it.
fn check_call_paths(ctx: &TestContext, ep: u64, stale: u64) -> TestResult
{
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "cap_generation_wide: cap_create_notification(done) failed")?;
    let args = CallArgs { ep, done, stale };
    let page = IpcPage::addr(core::ptr::addr_of_mut!(CALL_IPC_PAGE));
    let result = in_child(ctx, args, page, stale_call_entry)
        .and_then(|()| in_child(ctx, args, 0, unbuffered_entry));
    cap_delete(done).ok();
    result
}

/// Bound on the wait for a child's report, in milliseconds: a call the kernel
/// wrongly accepted blocks on the unserved endpoint, and surfaces as a failure
/// rather than a wedged harness.
const REPORT_WAIT_MS: u64 = 10_000;

/// Child report: every call was refused with the error it must be.
const REFUSED: u64 = 0x1;
/// Child report: a transfer of the stale handle returned any other way.
const STALE_OTHER: u64 = 0x2;
/// Child report: an unbuffered cap-bearing call returned any other way.
const CALL_OTHER: u64 = 0x4;
/// Child report: an unbuffered cap-bearing reply returned any other way.
const REPLY_OTHER: u64 = 0x8;

#[derive(Clone, Copy)]
struct CallArgs
{
    ep: u64,
    done: u64,
    stale: u64,
}

static CALL_ARGS: ArgBlock<CallArgs, 1> = ArgBlock::new(CallArgs {
    ep: 0,
    done: 0,
    stale: 0,
});
/// Stack of the one child live at a time.
static mut CALL_STACK: ChildStack = ChildStack::ZERO;
/// IPC page of the [`stale_call_entry`] child.
static mut CALL_IPC_PAGE: IpcPage = IpcPage::ZERO;

/// Run `entry` in a child created with `ipc_buffer` and require its report of
/// [`REFUSED`].
fn in_child(
    ctx: &TestContext,
    args: CallArgs,
    ipc_buffer: u64,
    entry: extern "C" fn(u64) -> !,
) -> TestResult
{
    let th = cap_create_thread(
        ctx.memory_base,
        ctx.aspace_cap,
        ctx.cspace_cap,
        0,
        0,
        ipc_buffer,
    )
    .map_err(|_| "cap_generation_wide: cap_create_thread failed")?;
    // Bound to ktest's own `CSpace`: the guard deletes only the thread.
    let _child = SpawnedChild { th, cs: 0 };
    // SAFETY: no child is live: the guard of an earlier one deleted it.
    let arg = unsafe { CALL_ARGS.publish(0, args) };
    // SAFETY: `CALL_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CALL_STACK)) };
    // SAFETY: the stack is `CALL_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start_thread(th, entry, stack_top, arg) }
        .map_err(|_| "cap_generation_wide: configure_and_start_thread failed")?;
    match notification_wait_timeout(args.done, REPORT_WAIT_MS)
    {
        Ok(REFUSED) => Ok(()),
        Ok(0) => Err("cap_generation_wide: a call that must be refused blocked (accepted)"),
        Ok(STALE_OTHER) =>
        {
            Err("cap_generation_wide: stale-handle call did not fail InvalidCapability")
        }
        Ok(CALL_OTHER) =>
        {
            Err("cap_generation_wide: unbuffered cap-bearing call did not fail InvalidArgument")
        }
        Ok(REPLY_OTHER) =>
        {
            Err("cap_generation_wide: unbuffered cap-bearing reply did not fail InvalidArgument")
        }
        _ => Err("cap_generation_wide: waiting on a child's report failed"),
    }
}

/// Case (3): a call transferring the stale handle is refused before it blocks:
/// the cap block carries the full handle.
extern "C" fn stale_call_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry the test published for this child.
    let CallArgs { ep, done, stale } = unsafe { child_args(arg) };
    let buf_addr = IpcPage::addr(core::ptr::addr_of_mut!(CALL_IPC_PAGE));
    let msg = IpcMessage::builder(1).cap(stale).build();
    // SAFETY: buf_addr is the IPC buffer this thread was created with.
    let bits = match unsafe { ipc::ipc_call(ep, &msg, buf_addr as *mut u64) }
    {
        Err(e) if e == SyscallError::InvalidCapability as i64 => REFUSED,
        _ => STALE_OTHER,
    };
    notification_send(done, bits).ok();
    thread_exit()
}

/// Case (4): in a thread with no IPC buffer, a cap-bearing call, then a
/// cap-bearing reply, cannot name their caps. The reply has no caller bound, so
/// its `InvalidArgument` also shows the payload check keeps precedence over the
/// missing reply capability.
extern "C" fn unbuffered_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry the test published for this child.
    let CallArgs { ep, done, .. } = unsafe { child_args(arg) };
    let invalid = Some(SyscallError::InvalidArgument as i64);
    let bits = if raw_ipc_call(ep, 1, 0, 1, &MsgRegs::default()).err() != invalid
    {
        CALL_OTHER
    }
    else if raw_ipc_reply(1, 0, 1, &MsgRegs::default()).err() != invalid
    {
        REPLY_OTHER
    }
    else
    {
        REFUSED
    };
    notification_send(done, bits).ok();
    thread_exit()
}

fn expect_invalid_cap(result: Result<(), i64>, msg: &'static str) -> TestResult
{
    match result
    {
        Err(e) if e == SyscallError::InvalidCapability as i64 => Ok(()),
        _ => Err(msg),
    }
}
