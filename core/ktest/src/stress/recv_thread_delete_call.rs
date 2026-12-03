// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/recv_thread_delete_call.rs

//! Stress: the teardown of a thread parked in a receive takes it off the
//! endpoint's receive queue before it marks it `Exited`, so a concurrent call
//! never binds the dying receiver, and a receive the dying thread is still
//! running binds no caller after the teardown's reply claim; every call
//! returns, with `Ok`, `Interrupted` or `NoReceiver`
//! ([thread-lifecycle-and-sleep.md](../../../kernel/docs/thread-lifecycle-and-sleep.md)
//! § `dealloc_object(Thread)` Drain Protocol).
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs. The controller runs on CPU 0, the server (the receiver) on
//! CPU 1 and the caller on CPU 2. Each round makes a fresh endpoint, and the
//! controller deletes the server's last Thread capability (`dealloc_object(Thread)`)
//! and then its own capability to the endpoint, the last with a Receive right.
//!
//! - `parked`: the server is read blocked in its receive, and the caller waits
//!   at a gate. The controller opens the gate and deletes the server, each
//!   after a spin that a sweep varies from the caller waiting up to 64 steps
//!   longer to the controller doing so, so the call crosses the teardown from
//!   before the receive queue is left to after the endpoint has no receiver.
//! - `served`: the server answers a caller that calls in a loop, and the
//!   controller deletes the server after a swept delay, so the teardown
//!   meets a receive the server is running and a call that is bound.
//!
//! ## Pass criterion
//!
//! Every call returns, each within the bound of its wait, with `Ok`,
//! `Interrupted` or `NoReceiver`; in `parked` some calls return before the
//! endpoint loses its receiver and some after, which the cell logs.

use core::sync::atomic::{AtomicU32, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, ipc_buffer_set,
    notification_send, notification_wait_timeout, system_info, thread_exit, thread_read_regs,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{
    RIGHTS_EP_RECEIVE, RIGHTS_EP_SEND_GRANT, RIGHTS_NTF_NOTIFY, SyscallError, SystemInfoType,
    THREAD_REGS_SYSCALL,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The log name of this cell.
const CELL: &str = "stress::recv_thread_delete_call";

/// Rounds of the `parked` phase.
const ROUNDS_PARKED: u32 = 1024;

/// Rounds of the `served` phase.
const ROUNDS_SERVED: u32 = 256;

/// Spins one step of a sweep offset is worth.
const STEP: u64 = 32;

/// Sweep offsets of the `parked` phase: a round's offset runs from
/// `-SWEEP_HALF` to `SWEEP_HALF`.
const SWEEP_HALF: i64 = 64;

/// Distinct offsets of the `parked` sweep, `-SWEEP_HALF` through
/// `SWEEP_HALF`.
const SWEEP_SPAN: u32 = 129;

/// Distinct delays of the `served` phase's sweep.
const SERVED_SWEEP: u32 = 64;

/// Milliseconds each wait on a child's report is given.
const WAIT_MS: u64 = 2000;

/// The CPU the controller runs on.
const CONTROLLER_CPU: u32 = 0;

/// The CPU the server runs on.
const SERVER_CPU: u32 = 1;

/// The CPU the caller runs on.
const CALLER_CPU: u32 = 2;

/// CPUs the cell needs.
const MIN_CPUS: u64 = 3;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the controller takes to reach its CPU.
const MAX_YIELDS: u32 = 64;

/// Polls of the server's registers before it is found blocked, in
/// [`crate::scaled_polls`] units; the first [`YIELD_POLLS`] only yield.
const READ_POLLS: u32 = 2000;

/// Polls that yield instead of sleeping 1 ms.
const YIELD_POLLS: u32 = 256;

/// Register-file buffer size; holds the arch `TrapFrame`.
const REGS_BUF: usize = 512;
const _: () = assert!(REGS_BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// `done` bit: the caller is at its gate.
const BIT_CALLER_READY: u64 = 1 << 0;

/// `done` bit: the server received its first call (`served`).
const BIT_SERVER_SERVING: u64 = 1 << 1;

/// `done` bit: the caller's last call returned `Ok`.
const BIT_CALL_OK: u64 = 1 << 2;

/// `done` bit: the caller's last call returned `Interrupted`.
const BIT_CALL_INTERRUPTED: u64 = 1 << 3;

/// `done` bit: the caller's last call returned `NoReceiver`.
const BIT_CALL_NO_RECEIVER: u64 = 1 << 4;

/// `done` bit: the caller's last call returned another error.
const BIT_CALL_BAD: u64 = 1 << 5;

/// The result bits of the caller.
const RESULT_MASK: u64 = BIT_CALL_OK | BIT_CALL_INTERRUPTED | BIT_CALL_NO_RECEIVER | BIT_CALL_BAD;

/// The round the `parked` caller's gate waits for, 1-based so the initial 0
/// opens no gate.
static GO: AtomicU32 = AtomicU32::new(0);

/// A page-aligned 4 KiB IPC buffer page.
#[repr(C, align(4096))]
struct IpcBufPage([u64; 512]);

// Used only by the server child of the current round.
static mut SERVER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

// Used only by the caller child of the current round.
static mut CALLER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// The child's endpoint capability.
    ep: u64,
    /// The child's `done` capability.
    done: u64,
    /// The value of [`GO`] the caller waits for (0: no gate).
    go: u32,
    /// Spins the caller makes after its gate, before its call.
    delay: u64,
}

/// [`ChildArgs`] entry of the server.
const SERVER_ARGS: usize = 0;

/// [`ChildArgs`] entry of the caller.
const CALLER_ARGS: usize = 1;

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 2> = spawn::ArgBlock::new(ChildArgs {
    ep: 0,
    done: 0,
    go: 0,
    delay: 0,
});

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::recv_thread_delete_call: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("ktest: stress::recv_thread_delete_call SKIP (need 3+ CPUs)");
        return Ok(());
    }
    let result = pin_self(ctx).and_then(|()| parked(ctx).and_then(|()| served(ctx)));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "stress::recv_thread_delete_call: restore affinity failed")
}

/// The CPU this thread runs on.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32)
}

/// Pin the controller to [`CONTROLLER_CPU`] and run there.
fn pin_self(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::recv_thread_delete_call: pin failed")?;
    for _ in 0..MAX_YIELDS
    {
        if current_cpu() == CONTROLLER_CPU
        {
            return Ok(());
        }
        let _ = thread_yield();
    }
    if current_cpu() == CONTROLLER_CPU
    {
        Ok(())
    }
    else
    {
        Err("stress::recv_thread_delete_call: the controller never ran on its CPU")
    }
}

/// Spin `count` times.
fn spin(count: u64)
{
    for _ in 0..count
    {
        core::hint::spin_loop();
    }
}

/// Create a child holding `ep` with `ep_rights` and `done`, publish its
/// arguments in `slot` and start it at `entry` on its stack, pinned to `cpu`.
fn start(
    ctx: &TestContext,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    (ep, ep_rights): (u64, u64),
    done: u64,
    (go, delay): (u32, u64),
    cpu: u32,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let child = spawn::new_child(ctx)
        .map_err(|_| "stress::recv_thread_delete_call: spawn::new_child failed")?;
    let child_ep = cap_copy(ep, child.cs, ep_rights)
        .map_err(|_| "stress::recv_thread_delete_call: cap_copy ep failed")?;
    let child_done = cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "stress::recv_thread_delete_call: cap_copy done failed")?;
    // SAFETY: `slot` < 2; the previous round's child of the slot, the entry's
    // only reader, has been reaped.
    let arg = unsafe {
        CHILD_ARGS.publish(
            slot,
            ChildArgs {
                ep: child_ep,
                done: child_done,
                go,
                delay,
            },
        )
    };
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), slot) }?;
    // SAFETY: the stack is this slot's `super::STRESS_STACKS` entry, this test's
    // own `ChildStack`, on which no other live thread runs (`ChildStack`'s
    // rule): the previous round's child of the slot has been reaped.
    unsafe { spawn::configure_and_start_pinned(&child, entry, stack, arg, cpu) }
        .map_err(|_| "stress::recv_thread_delete_call: start of a child failed")?;
    Ok(child)
}

/// Read `th`'s registers until it reads blocked in a syscall, at most the
/// scaled [`READ_POLLS`] polls.
fn await_blocked(th: u64) -> TestResult
{
    let mut regs = [0u8; REGS_BUF];
    for poll in 0..crate::scaled_polls(READ_POLLS)
    {
        if matches!(thread_read_regs(th, &mut regs), Ok((_, held)) if held == THREAD_REGS_SYSCALL)
        {
            return Ok(());
        }
        if poll < YIELD_POLLS
        {
            let _ = thread_yield();
        }
        else
        {
            let _ = thread_sleep(1);
        }
    }
    Err("stress::recv_thread_delete_call: the server never blocked in its receive")
}

/// Wait, at most [`WAIT_MS`] per wait, until one of the caller's result bits
/// is in `acc`; fail when the caller's call never returned or returned a bad
/// result.
fn await_result(done: u64, acc: &mut u64) -> TestResult
{
    while *acc & RESULT_MASK == 0
    {
        match notification_wait_timeout(done, WAIT_MS)
        {
            Ok(bits) if bits != 0 => *acc |= bits,
            _ =>
            {
                return Err(
                    "stress::recv_thread_delete_call: a call never returned (stranded on a dying \
                     receiver)",
                );
            }
        }
    }
    if *acc & BIT_CALL_BAD != 0
    {
        return Err("stress::recv_thread_delete_call: a call returned an unexpected error");
    }
    Ok(())
}

/// Reap a child whose thread and `CSpace` are still held.
fn reap(child: &mut spawn::SpawnedChild) -> TestResult
{
    child
        .delete_thread()
        .map_err(|_| "stress::recv_thread_delete_call: cap_delete of a child thread failed")?;
    child
        .delete_cspace()
        .map_err(|_| "stress::recv_thread_delete_call: cap_delete of a child cspace failed")
}

/// Tear down the server, then the controller's endpoint capability, the last
/// with a Receive right.
fn tear_down(server: &mut spawn::SpawnedChild, ep: u64) -> TestResult
{
    server
        .delete_thread()
        .map_err(|_| "stress::recv_thread_delete_call: cap_delete server th failed")?;
    server
        .delete_cspace()
        .map_err(|_| "stress::recv_thread_delete_call: cap_delete server cs failed")?;
    cap_delete(ep).map_err(|_| "stress::recv_thread_delete_call: cap_delete ep failed")
}

/// The `parked` phase.
fn parked(ctx: &TestContext) -> TestResult
{
    let (mut early, mut late) = (0u64, 0u64);
    for round in 0..ROUNDS_PARKED
    {
        let ep = cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "stress::recv_thread_delete_call: cap_create_endpoint failed")?;
        let done = cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::recv_thread_delete_call: cap_create_notification failed")?;
        let offset = i64::from(round % SWEEP_SPAN).saturating_sub(SWEEP_HALF);
        let spins = offset.unsigned_abs().saturating_mul(STEP);
        let (caller_delay, own_delay) = if offset >= 0 { (spins, 0) } else { (0, spins) };
        let go = round.saturating_add(1);

        let mut caller = start(
            ctx,
            CALLER_ARGS,
            caller_entry,
            (ep, RIGHTS_EP_SEND_GRANT),
            done,
            (go, caller_delay),
            CALLER_CPU,
        )?;
        let mut acc = 0u64;
        crate::tally::await_report(
            done,
            &mut acc,
            BIT_CALLER_READY,
            "stress::recv_thread_delete_call: the caller never reached its gate",
        )?;
        let mut server = start(
            ctx,
            SERVER_ARGS,
            server_entry,
            (ep, RIGHTS_EP_RECEIVE),
            done,
            (0, 0),
            SERVER_CPU,
        )?;
        await_blocked(server.th)?;

        GO.store(go, Ordering::Release);
        spin(own_delay);
        tear_down(&mut server, ep)?;
        await_result(done, &mut acc)?;
        if acc & (BIT_CALL_OK | BIT_CALL_INTERRUPTED) != 0
        {
            early = early.saturating_add(1);
        }
        if acc & BIT_CALL_NO_RECEIVER != 0
        {
            late = late.saturating_add(1);
        }

        reap(&mut caller)?;
        cap_delete(done).map_err(|_| "stress::recv_thread_delete_call: cap_delete done failed")?;
    }
    crate::tally::log_cell_u64(CELL, " parked early=", early);
    crate::tally::log_cell_u64(CELL, " parked late=", late);
    if early == 0 || late == 0
    {
        return Err("stress::recv_thread_delete_call: the sweep never crossed the teardown");
    }
    Ok(())
}

/// The `served` phase.
fn served(ctx: &TestContext) -> TestResult
{
    for round in 0..ROUNDS_SERVED
    {
        let ep = cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "stress::recv_thread_delete_call: cap_create_endpoint failed")?;
        let done = cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::recv_thread_delete_call: cap_create_notification failed")?;

        let mut server = start(
            ctx,
            SERVER_ARGS,
            serving_entry,
            (ep, RIGHTS_EP_RECEIVE),
            done,
            (0, 0),
            SERVER_CPU,
        )?;
        let mut caller = start(
            ctx,
            CALLER_ARGS,
            looping_caller_entry,
            (ep, RIGHTS_EP_SEND_GRANT),
            done,
            (0, 0),
            CALLER_CPU,
        )?;
        let mut acc = 0u64;
        crate::tally::await_report(
            done,
            &mut acc,
            BIT_SERVER_SERVING,
            "stress::recv_thread_delete_call: the server never served a call",
        )?;
        spin(u64::from(round % SERVED_SWEEP).saturating_mul(STEP));
        tear_down(&mut server, ep)?;
        await_result(done, &mut acc)?;

        reap(&mut caller)?;
        cap_delete(done).map_err(|_| "stress::recv_thread_delete_call: cap_delete done failed")?;
    }
    Ok(())
}

// ── Child entries ───────────────────────────────────────────────────────────

/// This child's IPC buffer page, registered; exits the thread when the kernel
/// refuses it.
fn register(page: *mut IpcBufPage) -> *mut u64
{
    let buf = page.cast::<u64>();
    // SAFETY: `buf` is this thread's own page-aligned IPC page (a static of
    // this cell used by one child at a time), registered by one thread; no
    // Rust object lives in it, and the thread reaches it only through the raw
    // `buf` pointer.
    if unsafe { ipc_buffer_set(buf as u64) }.is_err()
    {
        thread_exit()
    }
    buf
}

/// The `done` bit of a call's outcome.
fn result_bit(outcome: &Result<IpcMessage, i64>) -> u64
{
    match outcome
    {
        Ok(_) => BIT_CALL_OK,
        Err(e) if *e == SyscallError::Interrupted as i64 => BIT_CALL_INTERRUPTED,
        Err(e) if *e == SyscallError::NoReceiver as i64 => BIT_CALL_NO_RECEIVER,
        Err(_) => BIT_CALL_BAD,
    }
}

/// `parked` caller: report, wait at the gate, spin its delay, make one call
/// and report its outcome.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs {
        ep,
        done,
        go,
        delay,
    } = unsafe { spawn::child_args(arg) };
    let buf = register(core::ptr::addr_of_mut!(CALLER_IPC_BUF));
    notification_send(done, BIT_CALLER_READY).ok();
    while GO.load(Ordering::Acquire) != go
    {
        core::hint::spin_loop();
    }
    spin(delay);
    // SAFETY: `buf` was registered as this thread's IPC buffer above.
    let outcome = unsafe { ipc::ipc_call(ep, &IpcMessage::new(0), buf) };
    notification_send(done, result_bit(&outcome)).ok();
    thread_exit()
}

/// `served` caller: call until a call does not return `Ok`, then report that
/// outcome.
extern "C" fn looping_caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs { ep, done, .. } = unsafe { spawn::child_args(arg) };
    let buf = register(core::ptr::addr_of_mut!(CALLER_IPC_BUF));
    loop
    {
        // SAFETY: `buf` was registered as this thread's IPC buffer above.
        let outcome = unsafe { ipc::ipc_call(ep, &IpcMessage::new(0), buf) };
        if outcome.is_err()
        {
            notification_send(done, result_bit(&outcome)).ok();
            thread_exit()
        }
    }
}

/// `parked` server: receive and reply until the receive fails.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs { ep, .. } = unsafe { spawn::child_args(arg) };
    let buf = register(core::ptr::addr_of_mut!(SERVER_IPC_BUF));
    // SAFETY: `buf` was registered as this thread's IPC buffer above.
    while unsafe { ipc::ipc_recv(ep, buf) }.is_ok()
    {
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(0), buf) };
    }
    thread_exit()
}

/// `served` server: as [`server_entry`], announcing its first received call.
extern "C" fn serving_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs { ep, done, .. } = unsafe { spawn::child_args(arg) };
    let buf = register(core::ptr::addr_of_mut!(SERVER_IPC_BUF));
    let mut announced = false;
    // SAFETY: `buf` was registered as this thread's IPC buffer above.
    while unsafe { ipc::ipc_recv(ep, buf) }.is_ok()
    {
        if !announced
        {
            announced = true;
            notification_send(done, BIT_SERVER_SERVING).ok();
        }
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(0), buf) };
    }
    thread_exit()
}
