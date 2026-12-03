// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/reply_pair_delete.rs

//! Stress: delete a reply-blocked client and the server it is parked on at
//! once, so the client's teardown cancels its call while the server's
//! teardown frees the server; every delete returns `Ok` in bounded time and
//! the kernel's turn hand-back never touches a freed server
//! ([scheduling-internals.md](../../../kernel/docs/scheduling-internals.md)
//! § Cross-CPU TCB Ownership, the CLOSURE LEMMA).
//!
//! ## The hazard
//!
//! The client's `dealloc_object(Thread)` cancels its `BlockedOnReply` park
//! by a compare-and-swap of the server's `reply_tcb` under the client's
//! `sched_lock`, and gives the client back the turn its call lent the server
//! (`sched::turn::reclaim_turn`), which writes the server's turn word. Once
//! that compare-and-swap wins, the server's own `dealloc_object(Thread)`
//! finds `reply_tcb` empty and frees the server without taking the client's
//! lock, so the hand-back is made before the claim. A hand-back after it
//! would write a server the other CPU may have freed. The window is a few
//! instructions with interrupts masked, which a stall of the client's CPU
//! (an NMI, a host's preemption of a vCPU) opens; the cell cannot open it at
//! will, so it does not fail on a kernel that hands the turn back after the
//! claim, and it guards the order rather than proving it: the hand-back
//! debug-asserts the server's `magic`, which the server's teardown poisons
//! before the free.
//!
//! ## How this exercises it
//!
//! Needs 4 CPUs. The controller runs on CPU 0, the server on CPU 1, the
//! client on CPU 2 and a killer on CPU 3, all fair. Each round the server
//! receives the client's call and sleeps without replying, the killer holds
//! the last capability to the server's thread, and the controller holds the
//! client's. The controller opens a gate and deletes the client while the
//! killer deletes the server, each after a spin that a sweep varies from the
//! killer waiting up to 64 steps longer to the controller doing so, so either
//! teardown can reach the reply binding first.
//!
//! ## Pass criterion
//!
//! Every round's two deletes return `Ok`, the killer's within the bound of
//! its wait; a call that returns, when the server's teardown claimed the
//! binding first and the client ran before its own, returns `Interrupted`,
//! and the cell logs how many did; and the boot shows no kernel fault or
//! assertion.

use core::sync::atomic::{AtomicU32, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, ipc_buffer_set,
    notification_send, notification_wait_timeout, system_info, thread_exit, thread_read_regs,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{
    RIGHTS_EP_RECEIVE, RIGHTS_EP_SEND_GRANT, RIGHTS_NTF_NOTIFY, RIGHTS_THREAD_CONTROL,
    SyscallError, SystemInfoType, THREAD_REGS_SYSCALL,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The log name of this cell.
const CELL: &str = "stress::reply_pair_delete";

/// Rounds of the cell.
const ROUNDS: u32 = 512;

/// Spins one step of a sweep offset is worth.
const STEP: u64 = 32;

/// Sweep offsets: a round's offset runs from `-SWEEP_HALF` to `SWEEP_HALF`.
const SWEEP_HALF: i64 = 64;

/// Distinct offsets of the sweep, `-SWEEP_HALF` through `SWEEP_HALF`.
const SWEEP_SPAN: u32 = 129;

/// Milliseconds each wait on a child's report is given.
const WAIT_MS: u64 = 2000;

/// Milliseconds the server sleeps at a time once it holds the call.
const HOLD_MS: u64 = 1000;

/// The CPU the controller runs on.
const CONTROLLER_CPU: u32 = 0;

/// The CPU the server runs on.
const SERVER_CPU: u32 = 1;

/// The CPU the client runs on.
const CLIENT_CPU: u32 = 2;

/// The CPU the killer runs on.
const KILLER_CPU: u32 = 3;

/// CPUs the cell needs.
const MIN_CPUS: u64 = 4;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the controller takes to reach its CPU.
const MAX_YIELDS: u32 = 64;

/// Polls of the client's registers before it is found blocked, in
/// [`crate::scaled_polls`] units; the first [`YIELD_POLLS`] only yield.
const READ_POLLS: u32 = 2000;

/// Polls that yield instead of sleeping 1 ms.
const YIELD_POLLS: u32 = 256;

/// Register-file buffer size; holds the arch `TrapFrame`.
const REGS_BUF: usize = 512;
const _: () = assert!(REGS_BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// `done` bit: the server received the client's call.
const BIT_SERVER_HOLDS: u64 = 1 << 0;

/// `done` bit: the killer is at its gate.
const BIT_KILLER_READY: u64 = 1 << 1;

/// `done` bit: the killer's delete of the server returned `Ok`.
const BIT_KILL_OK: u64 = 1 << 2;

/// `done` bit: the killer's delete of the server returned an error.
const BIT_KILL_BAD: u64 = 1 << 3;

/// The round the killer's gate waits for, 1-based so the initial 0 opens no
/// gate.
static GO: AtomicU32 = AtomicU32::new(0);

/// [`CALL`]: the client's call has not returned.
const CALL_PENDING: u32 = 0;

/// [`CALL`]: the client's call returned `Interrupted`, as the server's
/// teardown ends it when it claims the reply binding first and the client
/// runs before its own teardown.
const CALL_INTERRUPTED: u32 = 1;

/// [`CALL`]: the client's call returned anything else.
const CALL_BAD: u32 = 2;

/// The outcome of the current round's call, which the controller reads once
/// the client's teardown has returned, the client off every CPU.
static CALL: AtomicU32 = AtomicU32::new(CALL_PENDING);

/// A page-aligned 4 KiB IPC buffer page.
#[repr(C, align(4096))]
struct IpcBufPage([u64; 512]);

// Used only by the server child of the current round.
static mut SERVER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

// Used only by the client child of the current round.
static mut CLIENT_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// The child's endpoint capability (the server and the client), or its
    /// capability to the server's thread (the killer).
    cap: u64,
    /// The child's `done` capability.
    done: u64,
    /// The value of [`GO`] the killer waits for (0: no gate).
    go: u32,
    /// Spins the killer makes after its gate, before its delete.
    delay: u64,
}

/// [`ChildArgs`] entry and stack slot of the server.
const SERVER_SLOT: usize = 0;

/// [`ChildArgs`] entry and stack slot of the client.
const CLIENT_SLOT: usize = 1;

/// [`ChildArgs`] entry and stack slot of the killer.
const KILLER_SLOT: usize = 2;

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 3> = spawn::ArgBlock::new(ChildArgs {
    cap: 0,
    done: 0,
    go: 0,
    delay: 0,
});

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::reply_pair_delete: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("ktest: stress::reply_pair_delete SKIP (need 4+ CPUs)");
        return Ok(());
    }
    let result = pin_self(ctx).and_then(|()| rounds(ctx));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "stress::reply_pair_delete: restore affinity failed")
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
        .map_err(|_| "stress::reply_pair_delete: pin failed")?;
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
        Err("stress::reply_pair_delete: the controller never ran on its CPU")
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

/// Start `child`, which holds `cap` and `done` in its own `CSpace`,
/// at `entry` on the stack of `slot`, pinned to `cpu`, its arguments
/// published in `slot`.
fn start(
    child: &spawn::SpawnedChild,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    (cap, done): (u64, u64),
    (go, delay): (u32, u64),
    cpu: u32,
) -> TestResult
{
    // SAFETY: `slot` < 3; the previous round's child of the slot, the
    // entry's only reader, has been reaped.
    let arg = unsafe {
        CHILD_ARGS.publish(
            slot,
            ChildArgs {
                cap,
                done,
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
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "stress::reply_pair_delete: start of a child failed")
}

/// A new child holding a copy of `cap` with `rights` and of `done`;
/// returns the child and the two copies.
fn new_child(
    ctx: &TestContext,
    (cap, rights): (u64, u64),
    done: u64,
) -> Result<(spawn::SpawnedChild, u64, u64), &'static str>
{
    let child =
        spawn::new_child(ctx).map_err(|_| "stress::reply_pair_delete: spawn::new_child failed")?;
    let child_cap = cap_copy(cap, child.cs, rights)
        .map_err(|_| "stress::reply_pair_delete: cap_copy of a child's cap failed")?;
    let child_done = cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "stress::reply_pair_delete: cap_copy done failed")?;
    Ok((child, child_cap, child_done))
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
    Err("stress::reply_pair_delete: the client never blocked in its call")
}

/// Wait, at most [`WAIT_MS`] per wait, until the killer's result is in
/// `acc`; fail when it never came or the delete failed.
fn await_kill(done: u64, acc: &mut u64) -> TestResult
{
    while *acc & (BIT_KILL_OK | BIT_KILL_BAD) == 0
    {
        match notification_wait_timeout(done, WAIT_MS)
        {
            Ok(bits) if bits != 0 => *acc |= bits,
            _ =>
            {
                return Err(
                    "stress::reply_pair_delete: the killer's delete of the server never \
                            returned",
                );
            }
        }
    }
    if *acc & BIT_KILL_BAD != 0
    {
        return Err("stress::reply_pair_delete: the killer's delete of the server failed");
    }
    Ok(())
}

/// The rounds of the cell.
fn rounds(ctx: &TestContext) -> TestResult
{
    let mut interrupted = 0u64;
    for round in 0..ROUNDS
    {
        let ep = cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "stress::reply_pair_delete: cap_create_endpoint failed")?;
        let done = cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::reply_pair_delete: cap_create_notification failed")?;
        let offset = i64::from(round % SWEEP_SPAN).saturating_sub(SWEEP_HALF);
        let spins = offset.unsigned_abs().saturating_mul(STEP);
        let (killer_delay, own_delay) = if offset >= 0 { (spins, 0) } else { (0, spins) };
        let go = round.saturating_add(1);

        let (mut server, server_ep, server_done) = new_child(ctx, (ep, RIGHTS_EP_RECEIVE), done)?;
        start(
            &server,
            SERVER_SLOT,
            server_entry,
            (server_ep, server_done),
            (0, 0),
            SERVER_CPU,
        )?;
        let (mut client, client_ep, client_done) =
            new_child(ctx, (ep, RIGHTS_EP_SEND_GRANT), done)?;
        CALL.store(CALL_PENDING, Ordering::Relaxed);
        start(
            &client,
            CLIENT_SLOT,
            client_entry,
            (client_ep, client_done),
            (0, 0),
            CLIENT_CPU,
        )?;
        let mut acc = 0u64;
        crate::tally::await_report(
            done,
            &mut acc,
            BIT_SERVER_HOLDS,
            "stress::reply_pair_delete: the server never received the call",
        )?;
        await_blocked(client.th)?;

        // The killer's copy of the server's thread capability is the last
        // once the controller deletes its own.
        let (mut killer, killer_target, killer_done) =
            new_child(ctx, (server.th, RIGHTS_THREAD_CONTROL), done)?;
        server.delete_thread().map_err(
            |_| "stress::reply_pair_delete: cap_delete of the controller's server cap failed",
        )?;
        start(
            &killer,
            KILLER_SLOT,
            killer_entry,
            (killer_target, killer_done),
            (go, killer_delay),
            KILLER_CPU,
        )?;
        crate::tally::await_report(
            done,
            &mut acc,
            BIT_KILLER_READY,
            "stress::reply_pair_delete: the killer never reached its gate",
        )?;

        GO.store(go, Ordering::Release);
        spin(own_delay);
        client
            .delete_thread()
            .map_err(|_| "stress::reply_pair_delete: cap_delete of the client failed")?;
        await_kill(done, &mut acc)?;
        match CALL.load(Ordering::Acquire)
        {
            CALL_PENDING =>
            {}
            CALL_INTERRUPTED => interrupted = interrupted.saturating_add(1),
            _ => return Err("stress::reply_pair_delete: a call returned other than Interrupted"),
        }

        reap(&mut killer)?;
        server
            .delete_cspace()
            .map_err(|_| "stress::reply_pair_delete: cap_delete server cs failed")?;
        client
            .delete_cspace()
            .map_err(|_| "stress::reply_pair_delete: cap_delete client cs failed")?;
        cap_delete(ep).map_err(|_| "stress::reply_pair_delete: cap_delete ep failed")?;
        cap_delete(done).map_err(|_| "stress::reply_pair_delete: cap_delete done failed")?;
    }
    crate::tally::log_cell_u64(CELL, " rounds=", u64::from(ROUNDS));
    crate::tally::log_cell_u64(CELL, " interrupted=", interrupted);
    Ok(())
}

/// Reap the killer, whose thread and `CSpace` are still held.
fn reap(child: &mut spawn::SpawnedChild) -> TestResult
{
    child
        .delete_thread()
        .map_err(|_| "stress::reply_pair_delete: cap_delete of the killer's thread failed")?;
    child
        .delete_cspace()
        .map_err(|_| "stress::reply_pair_delete: cap_delete of the killer's cspace failed")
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

/// The client: make one call, which a teardown ends, and record a return in
/// [`CALL`].
extern "C" fn client_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs { cap: ep, .. } = unsafe { spawn::child_args(arg) };
    let buf = register(core::ptr::addr_of_mut!(CLIENT_IPC_BUF));
    // SAFETY: `buf` was registered as this thread's IPC buffer above.
    let outcome = unsafe { ipc::ipc_call(ep, &IpcMessage::new(0), buf) };
    let call = match outcome
    {
        Err(e) if e == SyscallError::Interrupted as i64 => CALL_INTERRUPTED,
        _ => CALL_BAD,
    };
    CALL.store(call, Ordering::Release);
    thread_exit()
}

/// The server: receive one call, report it, and hold it unanswered, asleep,
/// until its deletion.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs { cap: ep, done, .. } = unsafe { spawn::child_args(arg) };
    let buf = register(core::ptr::addr_of_mut!(SERVER_IPC_BUF));
    // SAFETY: `buf` was registered as this thread's IPC buffer above.
    if unsafe { ipc::ipc_recv(ep, buf) }.is_err()
    {
        thread_exit()
    }
    notification_send(done, BIT_SERVER_HOLDS).ok();
    loop
    {
        let _ = thread_sleep(HOLD_MS);
    }
}

/// The killer: report, wait at the gate, spin its delay, delete the last
/// capability to the server's thread, and report the outcome.
extern "C" fn killer_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start` published for this child.
    let ChildArgs {
        cap: target,
        done,
        go,
        delay,
    } = unsafe { spawn::child_args(arg) };
    notification_send(done, BIT_KILLER_READY).ok();
    while GO.load(Ordering::Acquire) != go
    {
        core::hint::spin_loop();
    }
    spin(delay);
    let bit = if cap_delete(target).is_ok()
    {
        BIT_KILL_OK
    }
    else
    {
        BIT_KILL_BAD
    };
    notification_send(done, bit).ok();
    thread_exit()
}
