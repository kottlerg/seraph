// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/rt_reply_pull.rs

//! Integration: a plain `SYS_IPC_REPLY` from an RT server that then runs on
//! wakes its fair, unpinned caller into the front segment of the server's
//! CPU's fair queue, and an idle CPU pulls it from there within the idle
//! pull's bound while the server works on
//! (core/kernel/docs/scheduler.md § Thread Assignment and § Load Balancing).
//!
//! ## The hazard
//!
//! A fair caller of an RT server that replies plain and runs on is either
//! bounced to another CPU at every call, or stranded behind the server: it
//! sits in the server's CPU's queue, which the server does not leave until it
//! blocks, past the bound within which an idle CPU pulls it.
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs and the `SchedControl` cap (skips otherwise). The harness
//! pins itself to CPU 0 and blocks on a notification while the rounds run, so
//! CPU 0 and CPU 2 are idle. The server S is an RT thread pinned to P (CPU 1).
//! Each of [`ROUNDS`] rounds it receives a call, replies with a plain
//! `ipc_reply`, spins for [`WORK_MS`] without a blocking syscall, stores the
//! round into [`WORK_DONE`], and receives again. The caller C is a fair
//! thread started pinned to K (CPU 2); before each call it pins itself to K,
//! clears its affinity, reads its own placement counts
//! (`CAP_INFO_THREAD_PLACEMENT`), calls S, and on return reads [`WORK_DONE`]
//! and its counts again.
//!
//! ## Pass criterion
//!
//! In every round, on C's return [`WORK_DONE`] is below the round (S is still
//! spinning, so C was not left waiting behind S until S parked), and C's pull
//! count rose by at least one (an idle CPU pulled it). A round that fails
//! names the round and both values.

use core::sync::atomic::{AtomicU32, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity, thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Calls.
const ROUNDS: u32 = 4;

/// The server's CPU.
const P: u32 = 1;

/// The caller's CPU before each call.
const K: u32 = 2;

/// The harness's CPU, away from K and P.
const HARNESS_CPU: u32 = 0;

/// The caller's fair level and the server's RT level (as
/// `sync_ipc_placement` sets them).
const FAIR: u8 = 10;
const RT: u8 = 24;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields a thread takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms waits the harness gives the caller to finish; applied through
/// [`crate::scaled_polls`].
const DONE_POLLS: u32 = 8_000;

/// Milliseconds the server spins after each reply.
const WORK_MS: u64 = 200;

/// The last round the server finished spinning for (0 before the first).
static WORK_DONE: AtomicU32 = AtomicU32::new(0);

/// C's pull count across each round's call, and `WORK_DONE` as C read it on
/// return.
static PULLED: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static SEEN_DONE: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// C's copy of its own Thread cap and of `done`; unused for the server.
    me: u64,
    done: u64,
    /// Its copy of the endpoint.
    ep: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 2> = spawn::ArgBlock::new(ChildArgs {
    me: 0,
    done: 0,
    ep: 0,
    slot: 0,
});

/// Stacks and IPC pages: the server on 0, C on 1.
static mut STACKS: [ChildStack; 2] = [const { ChildStack::ZERO }; 2];
static mut IPC_PAGES: [crate::IpcPage; 2] = [const { crate::IpcPage::ZERO }; 2];

const SERVER: usize = 0;
const CALLER: usize = 1;

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "rt_reply_pull: system_info(CpuCount) failed")?;
    if cpus < 3
    {
        crate::log("ktest: rt_reply_pull SKIP (needs 3 CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("ktest: rt_reply_pull SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let result = thread_set_affinity(ctx.thread_cap, HARNESS_CPU)
        .map_err(|_| "rt_reply_pull: pin failed")
        .and_then(|()| {
            if reach(HARNESS_CPU)
            {
                Ok(())
            }
            else
            {
                Err("rt_reply_pull: the harness never ran on its CPU")
            }
        })
        .and_then(|()| run_case(ctx));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "rt_reply_pull: restore affinity failed")
}

/// The CPU this thread runs on.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32)
}

/// Yield until this thread, just pinned to `cpu`, runs there.
fn reach(cpu: u32) -> bool
{
    for _ in 0..MAX_YIELDS
    {
        if current_cpu() == cpu
        {
            return true;
        }
        let _ = thread_yield();
    }
    current_cpu() == cpu
}

/// Microseconds on the monotonic clock the other ktests use
/// (`elapsed_us`, core/ktest/src/main.rs:1042); 0 if the query fails.
fn elapsed_us() -> u64
{
    system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// Run the rounds with their own endpoint, children and `done` notification.
fn run_case(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "rt_reply_pull: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("rt_reply_pull: cap_create_notification failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 2];
    let result = rounds(ctx, ep, done, &mut children);
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let deleted_done = cap_delete(done);
    let deleted_ep = cap_delete(ep);
    result?;
    deleted_done.map_err(|_| "rt_reply_pull: cap_delete done failed")?;
    deleted_ep.map_err(|_| "rt_reply_pull: cap_delete endpoint failed")
}

/// Spawn the child of `slot` at `level`, give it `ep` with `ep_rights`, and
/// start it on `entry`, pinned to `cpu`; `done` gives it a copy of its own
/// Thread cap and of that notification when set.
#[expect(
    clippy::too_many_arguments,
    reason = "one child's whole set-up; a struct would only restate the arguments"
)]
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    level: u8,
    entry: extern "C" fn(u64) -> !,
    ep: u64,
    ep_rights: u64,
    done: Option<u64>,
    cpu: u32,
) -> TestResult
{
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, level)
        .map_err(|_| "rt_reply_pull: spawn child failed")?;
    let me = if done.is_some()
    {
        cap_copy(child.th, child.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
            .map_err(|_| "rt_reply_pull: cap_copy thread failed")?
    }
    else
    {
        0
    };
    let done = match done
    {
        Some(done) => cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "rt_reply_pull: cap_copy done failed")?,
        None => 0,
    };
    let ep =
        cap_copy(ep, child.cs, ep_rights).map_err(|_| "rt_reply_pull: cap_copy endpoint failed")?;
    // SAFETY: entry `slot` is this child's alone; it has not started.
    let arg = unsafe { CHILD_ARGS.publish(slot, ChildArgs { me, done, ep, slot }) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "rt_reply_pull: start child failed")
}

/// Start the threads, wait for C's rounds, and check them.
fn rounds(
    ctx: &TestContext,
    ep: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild; 2],
) -> TestResult
{
    WORK_DONE.store(0, Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    for count in PULLED.iter().chain(&SEEN_DONE)
    {
        count.store(0, Ordering::Release);
    }
    let [server, caller] = children;
    start_child(
        ctx,
        server,
        SERVER,
        RT,
        server_entry,
        ep,
        syscall_abi::RIGHTS_EP_RECEIVE,
        None,
        P,
    )?;
    start_child(
        ctx,
        caller,
        CALLER,
        FAIR,
        caller_entry,
        ep,
        syscall_abi::RIGHTS_EP_SEND,
        Some(done),
        K,
    )?;

    let mut finished = false;
    for _ in 0..crate::scaled_polls(DONE_POLLS)
    {
        if notification_wait_timeout(done, 1).is_ok_and(|bits| bits != 0)
        {
            finished = true;
            break;
        }
    }
    if !finished
    {
        return Err("rt_reply_pull: the caller never finished its rounds");
    }
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("rt_reply_pull: a child syscall failed");
    }
    check()
}

/// Check each round against what C recorded.
fn check() -> TestResult
{
    for (round, (pulled, seen)) in (1..=ROUNDS).zip(PULLED.iter().zip(&SEEN_DONE))
    {
        let pulled = pulled.load(Ordering::Acquire);
        let seen = seen.load(Ordering::Acquire);
        if seen >= round || pulled == 0
        {
            crate::log_args(format_args!(
                "ktest: rt_reply_pull FAIL round {round}: work_done={seen} pulls={pulled}"
            ));
            return Err(
                "rt_reply_pull: a fair caller of an RT server was not pulled while the server \
                 worked on",
            );
        }
    }
    crate::log_args(format_args!(
        "ktest: rt_reply_pull: rounds={ROUNDS} each pulled before the server finished its work"
    ));
    Ok(())
}

/// C's pull count of its own placement, `None` when the read fails.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a count is a 32-bit counter"
)]
fn pulls(me: u64) -> Option<u32>
{
    Some(syscall::cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_PULLS).ok()? as u32)
}

/// Register IPC page `slot` as this thread's IPC buffer.
fn ipc_buffer(slot: usize) -> Option<*mut u64>
{
    let addr = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot).ok()?;
    // SAFETY: entry `slot` of `IPC_PAGES` is this child's own IPC page, used by
    // one thread at a time (`IpcPage`'s rule); no Rust object lives in it, and
    // the child reaches it only through the raw pointer returned.
    unsafe { syscall::ipc_buffer_set(addr) }.ok()?;
    Some(addr as *mut u64)
}

/// Count a child syscall failure.
fn fail()
{
    CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
}

/// The server: [`ROUNDS`] times, receive a call, reply with a plain
/// `ipc_reply`, spin [`WORK_MS`] without blocking, and store the round into
/// [`WORK_DONE`]; then exit.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for the server.
    let ChildArgs { ep, slot, .. } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        thread_exit()
    };
    for round in 1..=ROUNDS
    {
        // SAFETY: buf is this thread's registered IPC buffer.
        if unsafe { ipc::ipc_recv(ep, buf) }.is_err()
        {
            fail();
            break;
        }
        // SAFETY: as for the receive.
        if unsafe { ipc::ipc_reply(&IpcMessage::new(0), buf) }.is_err()
        {
            fail();
            break;
        }
        let start = elapsed_us();
        while elapsed_us().saturating_sub(start) < WORK_MS.saturating_mul(1_000)
        {
            core::hint::spin_loop();
        }
        WORK_DONE.store(round, Ordering::Release);
    }
    thread_exit()
}

/// C: each round, pin to K and reach it, clear its affinity, read its pull
/// count, call, and record [`WORK_DONE`] and the pull count's difference;
/// then report on `done`.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for C.
    let ChildArgs { me, done, ep, slot } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        let _ = notification_send(done, 1);
        thread_exit()
    };
    for round in 1..=ROUNDS
    {
        if thread_set_affinity(me, K).is_err() || !reach(K)
        {
            fail();
        }
        if thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        let before = pulls(me);
        // SAFETY: buf is this thread's registered IPC buffer.
        if unsafe { ipc::ipc_call(ep, &IpcMessage::new(u64::from(round)), buf) }.is_err()
        {
            fail();
            break;
        }
        let seen = WORK_DONE.load(Ordering::Acquire);
        let after = pulls(me);
        let Some(index) = usize::try_from(round.saturating_sub(1)).ok()
        else
        {
            break;
        };
        if let (Some(seen_slot), Some(pulled_slot)) = (SEEN_DONE.get(index), PULLED.get(index))
        {
            seen_slot.store(seen, Ordering::Release);
            match (before, after)
            {
                (Some(b), Some(a)) => pulled_slot.store(a.wrapping_sub(b), Ordering::Release),
                _ => fail(),
            }
        }
    }
    let _ = notification_send(done, 1);
    thread_exit()
}
