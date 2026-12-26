// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/park_interrupted_upcall.rs

//! Integration: a thread parked in any non-call blocking syscall and posted an
//! upcall returns `Interrupted` — never a stale wake deposit surfaced as
//! success.
//!
//! The cancel contract under test is defined in
//! [fault-handling.md](../../../../docs/fault-handling.md) § Asynchronous Upcalls
//! and [ipc-internals.md](../../../kernel/docs/ipc-internals.md) § Park
//! Dispositions and Episodes. One phase per parking surface:
//!
//!   1. **`notification_wait`** — a wait that surfaced a cancel as a 0-bits
//!      "success" would fail here. Includes a sanity wait after the upcall
//!      proving the cancel left the waiter slot and observer flag consistent
//!      (a genuine send still delivers).
//!   2. **`notification_wait_timeout`** — exercises the sleep-list claim
//!      gating (the cancelled timed wait must not surface a timeout).
//!   3. **`event_recv`** (indefinite) — stale payload surface.
//!   4. **`ipc_recv`** — a cancelled receive that returned success would
//!      publish a stale `ipc_msg` into the server's userspace buffer.
//!   5. **`wait_set_wait`** — stale badge surface.
//!   6. **`thread_sleep`** — a cancelled sleep that returned `Ok` would report a
//!      truncated sleep as success.
//!
//! In each phase the controller posts the parked child one upcall, which one
//! [`UpcallHandler`] answers with a resume, and the child itself asserts the
//! `Interrupted` contract — raising an OK bit on the contract or a BAD bit on
//! any other result.
//!
//! The post waits until the child's registers read as those of a thread blocked
//! in the phase's syscall (`spawn::wait_until_in_syscall`), so what it cancels
//! is always a committed park.

use syscall::{
    RIGHTS_ALL, cap_copy, cap_create_endpoint, cap_create_notification, cap_delete,
    event_queue_create, event_recv, notification_send, notification_wait,
    notification_wait_timeout, thread_exit, thread_sleep, wait_set_add, wait_set_create,
    wait_set_wait,
};
use syscall_abi::{
    RIGHTS_EP_RECEIVE, SYS_EVENT_RECV, SYS_IPC_RECV, SYS_NOTIFICATION_WAIT, SYS_THREAD_SLEEP,
    SYS_WAIT_SET_WAIT, SyscallError,
};

use crate::upcall::UpcallHandler;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Notification NOTIFY right (the child's `done` sends).
const RIGHTS_SIGNAL: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;
/// Notification WAIT right (the child's parked waits on its source notification).
const RIGHTS_WAIT: u64 = syscall_abi::RIGHTS_NTF_WAIT;

/// One parking surface: its syscall's number, the bits its child reports with,
/// and the failure of a cancelled wait that returned anything but
/// `Interrupted`.
struct Phase
{
    nr: u64,
    ok: u64,
    bad: u64,
    message: &'static str,
}

const NOTIFICATION: Phase = Phase {
    nr: SYS_NOTIFICATION_WAIT,
    ok: 1 << 0,
    bad: 1 << 1,
    message: "integration::park_interrupted_upcall: cancelled notification_wait returned a \
              non-Interrupted result (stale 0-bits success)",
};
/// The sanity verdict of phase 1: a genuine send after the cancelled wait still
/// delivers.
const BIT_N_OK2: u64 = 1 << 2;
const BIT_N_BAD2: u64 = 1 << 3;

const TIMED: Phase = Phase {
    nr: SYS_NOTIFICATION_WAIT,
    ok: 1 << 4,
    bad: 1 << 5,
    message: "integration::park_interrupted_upcall: cancelled timed notification_wait returned a \
              non-Interrupted result (stale success or fabricated timeout)",
};

const EVENT: Phase = Phase {
    nr: SYS_EVENT_RECV,
    ok: 1 << 6,
    bad: 1 << 7,
    message: "integration::park_interrupted_upcall: cancelled event_recv returned a \
              non-Interrupted result (stale payload surfaced)",
};

const RECV: Phase = Phase {
    nr: SYS_IPC_RECV,
    ok: 1 << 8,
    bad: 1 << 9,
    message: "integration::park_interrupted_upcall: cancelled ipc_recv returned a \
              non-Interrupted result (stale ipc_msg published to userspace)",
};

const WAIT_SET: Phase = Phase {
    nr: SYS_WAIT_SET_WAIT,
    ok: 1 << 10,
    bad: 1 << 11,
    message: "integration::park_interrupted_upcall: cancelled wait_set_wait returned a \
              non-Interrupted result (stale badge surfaced)",
};

const SLEEP: Phase = Phase {
    nr: SYS_THREAD_SLEEP,
    ok: 1 << 12,
    bad: 1 << 13,
    message: "integration::park_interrupted_upcall: cancelled thread_sleep returned a \
              non-Interrupted result (truncated sleep reported as success)",
};

/// Bits the phase-1 sanity send must deliver verbatim.
const SANITY_BITS: u64 = 0x55;

/// Parks that must never elapse on their own (the upcall is the only exit).
const PARK_FOREVER_MS: u64 = 600_000;

/// 1 ms polls a phase waits, at most, for its child to park. Applied through
/// `crate::scaled_polls`.
const PARK_POLLS: u32 = 2000;

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;

/// A phase child's arguments (handles in its own `CSpace`): its copy of the
/// phase's source (0 when the phase has none) and of `done`, handed to the
/// child entry by address. The phases run sequentially and each child is
/// reaped before the next is spawned, so one entry serves every phase.
#[derive(Clone, Copy)]
struct ChildArgs
{
    source: u64,
    done: u64,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 1> =
    spawn::ArgBlock::new(ChildArgs { source: 0, done: 0 });

/// A page-aligned 4 KiB IPC buffer page for the `ipc_recv` phase's child.
#[repr(C, align(4096))]
struct IpcBufPage([u64; 512]);

// Used only by phase 4's single child (phases run sequentially).
static mut CHILD_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

/// What every phase uses: the handler that answers the upcalls, and the
/// notification the children report on, with the bits received from it so far.
struct Rig<'a>
{
    ctx: &'a TestContext,
    upcalls: UpcallHandler,
    done: u64,
    acc: u64,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::park_interrupted_upcall: create done failed")?;
    // The children are unpinned; CPU 0 will do for a handler that blocks except
    // while serving, and the controller sleeps meanwhile.
    let mut rig = Rig {
        ctx,
        upcalls: UpcallHandler::start(ctx, 0)?,
        done,
        acc: 0,
    };
    notification_phase(&mut rig)?;
    timed_phase(&mut rig)?;
    event_phase(&mut rig)?;
    recv_phase(&mut rig)?;
    wait_set_phase(&mut rig)?;
    let child = spawn_phase(&rig, 0, 0, sleep_entry, 0)?;
    drive(&mut rig, child.th, &SLEEP)?;
    reap(child)?;
    cap_delete(done).map_err(|_| "integration::park_interrupted_upcall: del done failed")
}

/// Phase 1: `notification_wait`, plus post-upcall delivery sanity.
fn notification_phase(rig: &mut Rig<'_>) -> TestResult
{
    let sig = cap_create_notification(rig.ctx.memory_base)
        .map_err(|_| "integration::park_interrupted_upcall: create sig failed")?;
    let child = spawn_phase(rig, sig, RIGHTS_WAIT, notif_entry, 0)?;
    drive(rig, child.th, &NOTIFICATION)?;
    // The child is now waiting again on `sig`; a genuine send must deliver.
    notification_send(sig, SANITY_BITS)
        .map_err(|_| "integration::park_interrupted_upcall: sanity send failed")?;
    verdict(
        rig,
        BIT_N_OK2,
        BIT_N_BAD2,
        "integration::park_interrupted_upcall: post-cancel notification delivery broken \
         (cancel corrupted the waiter slot / observer flag)",
    )?;
    reap(child)?;
    cap_delete(sig).map_err(|_| "integration::park_interrupted_upcall: del sig failed")
}

/// Phase 2: `notification_wait_timeout` (sleep-list claim gating).
fn timed_phase(rig: &mut Rig<'_>) -> TestResult
{
    let sig = cap_create_notification(rig.ctx.memory_base)
        .map_err(|_| "integration::park_interrupted_upcall: create sigt failed")?;
    let child = spawn_phase(rig, sig, RIGHTS_WAIT, notif_timeout_entry, 0)?;
    drive(rig, child.th, &TIMED)?;
    reap(child)?;
    cap_delete(sig).map_err(|_| "integration::park_interrupted_upcall: del sigt failed")
}

/// Phase 3: `event_recv` (indefinite block).
fn event_phase(rig: &mut Rig<'_>) -> TestResult
{
    let eq = event_queue_create(rig.ctx.memory_base, 4)
        .map_err(|_| "integration::park_interrupted_upcall: create eq failed")?;
    let child = spawn_phase(rig, eq, RIGHTS_ALL, event_entry, 0)?;
    drive(rig, child.th, &EVENT)?;
    reap(child)?;
    cap_delete(eq).map_err(|_| "integration::park_interrupted_upcall: del eq failed")
}

/// Phase 4: `ipc_recv` (empty endpoint, no caller ever arrives).
fn recv_phase(rig: &mut Rig<'_>) -> TestResult
{
    let ep = cap_create_endpoint(rig.ctx.memory_base)
        .map_err(|_| "integration::park_interrupted_upcall: create ep failed")?;
    let buf = core::ptr::addr_of_mut!(CHILD_IPC_BUF) as u64;
    let child = spawn_phase(rig, ep, RIGHTS_EP_RECEIVE, recv_entry, buf)?;
    drive(rig, child.th, &RECV)?;
    reap(child)?;
    cap_delete(ep).map_err(|_| "integration::park_interrupted_upcall: del ep failed")
}

/// Phase 5: `wait_set_wait` (member registered, never ready).
fn wait_set_phase(rig: &mut Rig<'_>) -> TestResult
{
    let ws = wait_set_create(rig.ctx.memory_base, crate::WS_CAPACITY)
        .map_err(|_| "integration::park_interrupted_upcall: create ws failed")?;
    let member = cap_create_notification(rig.ctx.memory_base)
        .map_err(|_| "integration::park_interrupted_upcall: create member failed")?;
    wait_set_add(ws, member, 0xB1D)
        .map_err(|_| "integration::park_interrupted_upcall: wait_set_add failed")?;
    let child = spawn_phase(rig, ws, RIGHTS_ALL, waitset_entry, 0)?;
    drive(rig, child.th, &WAIT_SET)?;
    reap(child)?;
    cap_delete(ws).map_err(|_| "integration::park_interrupted_upcall: del ws failed")?;
    cap_delete(member).map_err(|_| "integration::park_interrupted_upcall: del member failed")
}

/// Spawn one phase's child, its IPC buffer page at `ipc_buffer` (0 for none)
/// and its upcalls served by the rig's handler: copy the phase's source cap (skipped when
/// `source == 0`) and the `done` notification into its `CSpace`, then start it
/// on the shared stack with the address of its [`ChildArgs`] as its argument.
fn spawn_phase(
    rig: &Rig<'_>,
    source: u64,
    source_rights: u64,
    entry: extern "C" fn(u64) -> !,
    ipc_buffer: u64,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let child = spawn::new_child_with_buffer(rig.ctx, ipc_buffer)
        .map_err(|_| "integration::park_interrupted_upcall: spawn child failed")?;
    rig.upcalls.serve(child.th)?;
    let c_source = if source == 0
    {
        0
    }
    else
    {
        cap_copy(source, child.cs, source_rights)
            .map_err(|_| "integration::park_interrupted_upcall: cap_copy source failed")?
    };
    let c_done = cap_copy(rig.done, child.cs, RIGHTS_SIGNAL)
        .map_err(|_| "integration::park_interrupted_upcall: cap_copy done failed")?;
    // Phases run sequentially and each child is reaped before the next spawn,
    // so the shared stack and argument entry have exactly one live user.
    // SAFETY: the previous phase's child, the entry's last reader, is reaped.
    let arg = unsafe {
        CHILD_ARGS.publish(
            0,
            ChildArgs {
                source: c_source,
                done: c_done,
            },
        )
    };
    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start(&child, entry, stack, arg) }
        .map_err(|_| "integration::park_interrupted_upcall: start child failed")?;
    Ok(child)
}

/// One phase's cancel sequence: wait until the child is blocked in the phase's
/// syscall, post it an upcall, then take its verdict.
fn drive(rig: &mut Rig<'_>, th: u64, phase: &Phase) -> TestResult
{
    spawn::wait_until_in_syscall(th, phase.nr, crate::scaled_polls(PARK_POLLS))
        .map_err(|_| "integration::park_interrupted_upcall: a child never parked")?;
    rig.upcalls
        .post(th)
        .map_err(|_| "integration::park_interrupted_upcall: thread_post_upcall failed")?;
    verdict(rig, phase.ok, phase.bad, phase.message)
}

/// Wait until `ok` or `bad` arrives; fail with `message` on `bad`.
fn verdict(rig: &mut Rig<'_>, ok: u64, bad: u64, message: &'static str) -> TestResult
{
    while rig.acc & (ok | bad) == 0
    {
        rig.acc |= notification_wait(rig.done)
            .map_err(|_| "integration::park_interrupted_upcall: notification_wait failed")?;
    }
    if rig.acc & bad != 0
    {
        return Err(message);
    }
    Ok(())
}

/// Reap a phase's child (thread + `CSpace`).
fn reap(mut child: spawn::SpawnedChild) -> Result<(), &'static str>
{
    child
        .delete_thread()
        .map_err(|_| "integration::park_interrupted_upcall: reap child thread failed")?;
    child
        .delete_cspace()
        .map_err(|_| "integration::park_interrupted_upcall: reap child cspace failed")?;
    Ok(())
}

/// `true` iff the wrapper error is the kernel's `Interrupted`.
fn is_interrupted(e: i64) -> bool
{
    e == SyscallError::Interrupted as i64
}

/// A phase child's `(source, done)` handles, from the [`ChildArgs`] entry
/// `spawn_phase` published at `arg`.
fn unpack(arg: u64) -> (u64, u64)
{
    // SAFETY: every phase entry receives the address `spawn_phase` published,
    // and the entry is not rewritten until this child is reaped.
    let ChildArgs { source, done } = unsafe { spawn::child_args(arg) };
    (source, done)
}

/// Phase 1 child: cancelled wait must return `Interrupted`; then a second,
/// genuine wait must deliver `SANITY_BITS` verbatim.
extern "C" fn notif_entry(arg: u64) -> !
{
    let (sig, done) = unpack(arg);
    let bit = match notification_wait(sig)
    {
        Err(e) if is_interrupted(e) => NOTIFICATION.ok,
        _ => NOTIFICATION.bad,
    };
    notification_send(done, bit).ok();
    if bit == NOTIFICATION.ok
    {
        let bit2 = match notification_wait(sig)
        {
            Ok(bits) if bits == SANITY_BITS => BIT_N_OK2,
            _ => BIT_N_BAD2,
        };
        notification_send(done, bit2).ok();
    }
    thread_exit()
}

/// Phase 2 child: the cancelled timed wait must return `Interrupted` — not a
/// 0-bits timeout, not a success.
extern "C" fn notif_timeout_entry(arg: u64) -> !
{
    let (sig, done) = unpack(arg);
    let bit = match notification_wait_timeout(sig, PARK_FOREVER_MS)
    {
        Err(e) if is_interrupted(e) => TIMED.ok,
        _ => TIMED.bad,
    };
    notification_send(done, bit).ok();
    thread_exit()
}

/// Phase 3 child: cancelled blocking `event_recv` must return `Interrupted`.
extern "C" fn event_entry(arg: u64) -> !
{
    let (eq, done) = unpack(arg);
    let bit = match event_recv(eq)
    {
        Err(e) if is_interrupted(e) => EVENT.ok,
        _ => EVENT.bad,
    };
    notification_send(done, bit).ok();
    thread_exit()
}

/// Phase 4 child: cancelled `ipc_recv` must return `Interrupted` (a success
/// here would publish a stale `ipc_msg` into the buffer).
extern "C" fn recv_entry(arg: u64) -> !
{
    let (ep, done) = unpack(arg);
    // Sole live user of CHILD_IPC_BUF (phases run sequentially).
    let buf = core::ptr::addr_of_mut!(CHILD_IPC_BUF).cast::<u64>();
    // SAFETY: `buf` is this thread's own page-aligned IPC buffer page (the static
    // above), given at its creation; no Rust object lives in it, and the thread
    // reaches it only through the raw `buf` pointer.
    let bit = match unsafe { ipc::ipc_recv(ep, buf) }
    {
        Err(e) if is_interrupted(e) => RECV.ok,
        _ => RECV.bad,
    };
    notification_send(done, bit).ok();
    thread_exit()
}

/// Phase 5 child: cancelled `wait_set_wait` must return `Interrupted`.
extern "C" fn waitset_entry(arg: u64) -> !
{
    let (ws, done) = unpack(arg);
    let bit = match wait_set_wait(ws)
    {
        Err(e) if is_interrupted(e) => WAIT_SET.ok,
        _ => WAIT_SET.bad,
    };
    notification_send(done, bit).ok();
    thread_exit()
}

/// Phase 6 child: cancelled `thread_sleep` must return `Interrupted`.
extern "C" fn sleep_entry(arg: u64) -> !
{
    let (_, done) = unpack(arg);
    let bit = match thread_sleep(PARK_FOREVER_MS)
    {
        Err(e) if is_interrupted(e) => SLEEP.ok,
        _ => SLEEP.bad,
    };
    notification_send(done, bit).ok();
    thread_exit()
}
