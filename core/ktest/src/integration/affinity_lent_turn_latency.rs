// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/affinity_lent_turn_latency.rs

//! Integration: a hard-affinity change moving a thread off the CPU it runs on
//! takes effect within one time slice of the target even while the target is a
//! fair server running on turns its callers lent it
//! (core/kernel/docs/syscalls.md § `SYS_THREAD_SET_AFFINITY` and
//! core/kernel/docs/scheduler.md § Timer-Driven Preemption).
//!
//! ## The hazard
//!
//! A fair server that serves a backlog through `SYS_IPC_REPLY_RECV` never
//! parks: each reply binds the next queued call, and the server runs on that
//! caller's lent turn. If a tick charges the target no slice while a lent turn
//! lasts, the target is never preempted and an affinity change moving it
//! takes effect only when the backlog ends.
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs and the `SchedControl` cap (skips otherwise). The harness
//! pins itself to CPU 0 and parks on a notification while the moves run. The
//! server S is a fair thread at [`FAIR`] with hard affinity to P (CPU 1). It
//! receives a call, then forever spins [`WORK_MS`], counts the call in
//! [`SERVED`], and answers with `ipc_reply_recv`. Two fair callers pinned to
//! K (CPU 2) call S back to back for [`CALLER_RUN_MS`], so a backlog stands at
//! S and S runs on their lent turns.
//!
//! With the backlog standing, the harness moves S's hard affinity through
//! [`MOVE_TARGETS`], CPU 0 and back to CPU 1 twice; S stamps
//! [`S_ARRIVED_US`] at its first spin on each new CPU.
//!
//! ## Pass criterion
//!
//! The longest move's latency (from the call to S's stamp) is at most
//! [`BOUND_MS`], twice the one-slice bound of the server's level, scaled past
//! 16 CPUs as core/ktest/README.md § Tier S says, every move arrived, no child
//! syscall failed, and S had served 20 calls before the first move. A run logs
//! the measurement and the bound before it judges them.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity, thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The server's CPU.
const P: u32 = 1;

/// The callers' CPU.
const K: u32 = 2;

/// The harness's CPU, away from K and P.
const HARNESS_CPU: u32 = 0;

/// The fair level of the server and the callers.
const FAIR: u8 = 10;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields a thread takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// Milliseconds the server spins per call.
const WORK_MS: u64 = 2;

/// Milliseconds the callers keep calling.
const CALLER_RUN_MS: u64 = 1_000;

/// The CPUs the affinity moves send S to in turn, each from the last: a
/// move that a backlog delays is caught by one of them even when another
/// meets a reschedule by chance.
const MOVE_TARGETS: [u32; 4] = [HARNESS_CPU, P, HARNESS_CPU, P];

/// Calls S must have served before a measurement.
const BACKLOG_CALLS: u32 = 20;

/// The longest a move may take, in milliseconds: twice the
/// one-slice bound of the server's level ([`FAIR`] ticks of 1 ms), for the
/// IPI, the drain and TCG; applied through [`crate::scaled_bound`].
const BOUND_MS: u64 = 2 * FAIR as u64;

/// 1 ms waits for each wait of the harness; applied through
/// [`crate::scaled_polls`].
const POLLS: u32 = 2_000;

/// Slots: the server, then two callers.
const SERVER: usize = 0;
const SLOTS: usize = 3;

/// Both callers' bits on `done`.
const BOTH_DONE: u64 = 0b11;

/// Calls S has served.
static SERVED: AtomicU32 = AtomicU32::new(0);

/// The CPU the current move sends S to; `u32::MAX` for none.
static S_TARGET: AtomicU32 = AtomicU32::new(u32::MAX);

/// The `elapsed_us` time at which S first ran its spin on [`S_TARGET`]; 0
/// before.
static S_ARRIVED_US: AtomicU64 = AtomicU64::new(0);

/// The `elapsed_us` time at which the callers stop.
static CALLERS_UNTIL_US: AtomicU64 = AtomicU64::new(0);

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// `done` for a caller; unused for the server.
    done: u64,
    /// The caller's bit on `done`.
    bit: u64,
    /// Its copy of the endpoint.
    ep: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, SLOTS> = spawn::ArgBlock::new(ChildArgs {
    done: 0,
    bit: 0,
    ep: 0,
    slot: 0,
});

static mut STACKS: [ChildStack; SLOTS] = [const { ChildStack::ZERO }; SLOTS];
static mut IPC_PAGES: [crate::IpcPage; SLOTS] = [const { crate::IpcPage::ZERO }; SLOTS];

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "affinity_lent_turn_latency: system_info(CpuCount) failed")?;
    if cpus < 3
    {
        crate::log("affinity_lent_turn_latency SKIP (needs 3 CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("affinity_lent_turn_latency SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let result = thread_set_affinity(ctx.thread_cap, HARNESS_CPU)
        .map_err(|_| "affinity_lent_turn_latency: pin failed")
        .and_then(|()| {
            if reach(HARNESS_CPU)
            {
                Ok(())
            }
            else
            {
                Err("affinity_lent_turn_latency: the harness never ran on its CPU")
            }
        })
        .and_then(|()| run_case(ctx));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "affinity_lent_turn_latency: restore affinity failed")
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

/// Microseconds on the monotonic clock the other ktests use; 0 if the query
/// fails.
fn elapsed_us() -> u64
{
    system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// Run the case with its own endpoint, children and `done` notification.
fn run_case(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "affinity_lent_turn_latency: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("affinity_lent_turn_latency: cap_create_notification failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; SLOTS];
    let result = run_moves(ctx, ep, done, &mut children);
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let deleted_done = cap_delete(done);
    let deleted_ep = cap_delete(ep);
    result?;
    deleted_done.map_err(|_| "affinity_lent_turn_latency: cap_delete done failed")?;
    deleted_ep.map_err(|_| "affinity_lent_turn_latency: cap_delete endpoint failed")
}

/// Spawn the child of `slot` at [`FAIR`], give it `ep` with `ep_rights`, and
/// start it on `entry`, pinned to `cpu`; `done` gives it a copy of that
/// notification, and `bit` is its bit on it.
#[expect(
    clippy::too_many_arguments,
    reason = "one child's whole set-up; a struct would only restate the arguments"
)]
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    ep: u64,
    ep_rights: u64,
    done: Option<(u64, u64)>,
    cpu: u32,
) -> TestResult
{
    let page = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot)?;
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, FAIR, page)
        .map_err(|_| "affinity_lent_turn_latency: spawn child failed")?;
    let (done, bit) = match done
    {
        Some((done, bit)) => (
            cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
                .map_err(|_| "affinity_lent_turn_latency: cap_copy done failed")?,
            bit,
        ),
        None => (0, 0),
    };
    let ep = cap_copy(ep, child.cs, ep_rights)
        .map_err(|_| "affinity_lent_turn_latency: cap_copy endpoint failed")?;
    // SAFETY: entry `slot` is this child's alone; it has not started.
    let arg = unsafe {
        CHILD_ARGS.publish(
            slot,
            ChildArgs {
                done,
                bit,
                ep,
                slot,
            },
        )
    };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "affinity_lent_turn_latency: start child failed")
}

/// Start the two callers, in the slots after the server's, for a new window.
fn start_callers(
    ctx: &TestContext,
    ep: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild],
) -> TestResult
{
    CALLERS_UNTIL_US.store(
        elapsed_us().saturating_add(CALLER_RUN_MS * 1_000),
        Ordering::Release,
    );
    for (slot, bit) in [(1, 0b01), (2, 0b10)]
    {
        let child = children
            .get_mut(slot)
            .ok_or("affinity_lent_turn_latency: caller slot out of range")?;
        start_child(
            ctx,
            child,
            slot,
            caller_entry,
            ep,
            syscall_abi::RIGHTS_EP_SEND,
            Some((done, bit)),
            K,
        )?;
    }
    Ok(())
}

/// Wait until S has served [`BACKLOG_CALLS`] calls beyond `base`.
fn wait_backlog(done: u64, base: u32, seen: &mut u64) -> TestResult
{
    for _ in 0..crate::scaled_polls(POLLS)
    {
        if SERVED.load(Ordering::Acquire).wrapping_sub(base) >= BACKLOG_CALLS
        {
            return Ok(());
        }
        if let Ok(bits) = notification_wait_timeout(done, 1)
        {
            *seen |= bits;
        }
    }
    Err("affinity_lent_turn_latency: the backlog never formed")
}

/// Wait until both callers have signalled.
fn wait_done(done: u64, seen: &mut u64) -> TestResult
{
    for _ in 0..crate::scaled_polls(POLLS * 4)
    {
        if *seen & BOTH_DONE == BOTH_DONE
        {
            *seen = 0;
            return Ok(());
        }
        if let Ok(bits) = notification_wait_timeout(done, 1)
        {
            *seen |= bits;
        }
    }
    Err("affinity_lent_turn_latency: the callers never finished")
}

/// Start the threads, run the moves, and check them.
fn run_moves(
    ctx: &TestContext,
    ep: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild; SLOTS],
) -> TestResult
{
    SERVED.store(0, Ordering::Release);
    S_TARGET.store(u32::MAX, Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    let mut seen = 0u64;
    let server = children
        .get_mut(SERVER)
        .ok_or("affinity_lent_turn_latency: server slot out of range")?;
    start_child(
        ctx,
        server,
        SERVER,
        server_entry,
        ep,
        syscall_abi::RIGHTS_EP_RECEIVE,
        None,
        P,
    )?;
    let server_th = server.th;

    start_callers(ctx, ep, done, children)?;
    wait_backlog(done, SERVED.load(Ordering::Acquire), &mut seen)?;
    let mut move_us = 0u64;
    let mut moved = true;
    for target in MOVE_TARGETS
    {
        let (arrived, us) = move_server(server_th, target, done, &mut seen)?;
        moved &= arrived;
        move_us = move_us.max(us);
    }
    wait_done(done, &mut seen)?;

    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("affinity_lent_turn_latency: a child syscall failed");
    }
    // The measurement is logged before it is judged, so a failing run shows
    // the latency.
    // Scaled past UNSCALED_CPUS, as every bound whose expiry fails a test
    // (core/ktest/README.md § Tier S): the latency is cross-CPU handoffs.
    let bound_us = crate::scaled_bound(BOUND_MS * 1_000);
    crate::log_args(format_args!(
        "affinity_lent_turn_latency: move {move_us} us (moved={moved}), bound {bound_us} us, \
         served {}",
        SERVED.load(Ordering::Acquire)
    ));
    if !moved || move_us > bound_us
    {
        return Err("affinity_lent_turn_latency: the affinity move exceeded its bound");
    }
    Ok(())
}

/// Set S's hard affinity to `target` and wait for S to stamp its first spin
/// there: whether it arrived, and the microseconds from the call to the stamp
/// (to the end of the wait when it never arrived).
fn move_server(
    server_th: u64,
    target: u32,
    done: u64,
    seen: &mut u64,
) -> Result<(bool, u64), &'static str>
{
    S_ARRIVED_US.store(0, Ordering::Release);
    S_TARGET.store(target, Ordering::Release);
    let t0 = elapsed_us();
    thread_set_affinity(server_th, target)
        .map_err(|_| "affinity_lent_turn_latency: set affinity failed")?;
    for _ in 0..crate::scaled_polls(POLLS)
    {
        let arrived = S_ARRIVED_US.load(Ordering::Acquire);
        if arrived != 0
        {
            return Ok((true, arrived.saturating_sub(t0)));
        }
        if let Ok(bits) = notification_wait_timeout(done, 1)
        {
            *seen |= bits;
        }
    }
    Ok((false, elapsed_us().saturating_sub(t0)))
}

/// IPC page `slot`, this thread's IPC buffer, given at its creation. The child
/// reaches it only through the raw pointer (`IpcPage`'s rule).
fn ipc_buffer(slot: usize) -> Option<*mut u64>
{
    let addr = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot).ok()?;
    Some(addr as *mut u64)
}

/// Count a child syscall failure.
fn fail()
{
    CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
}

/// The server: receive the first call, then forever spin [`WORK_MS`], count
/// the call, and answer with `ipc_reply_recv`, which binds the next queued
/// call.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `run_moves` published for the server.
    let ChildArgs { ep, slot, .. } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        thread_exit()
    };
    // SAFETY: buf is this thread's IPC buffer, given at its creation.
    if unsafe { ipc::ipc_recv(ep, buf) }.is_err()
    {
        fail();
        thread_exit()
    }
    loop
    {
        let start = elapsed_us();
        loop
        {
            let now = elapsed_us();
            if now.saturating_sub(start) >= WORK_MS * 1_000
            {
                break;
            }
            if current_cpu() == S_TARGET.load(Ordering::Acquire)
                && S_ARRIVED_US.load(Ordering::Acquire) == 0
            {
                S_ARRIVED_US.store(now, Ordering::Release);
            }
        }
        SERVED.fetch_add(1, Ordering::AcqRel);
        // SAFETY: as for the receive.
        if unsafe { ipc::ipc_reply_recv(ep, &IpcMessage::new(0), buf, 0) }.is_err()
        {
            fail();
            thread_exit()
        }
    }
}

/// A caller: call S with an empty message until [`CALLERS_UNTIL_US`], then
/// signal its bit on `done`.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_callers` published for this caller.
    let ChildArgs {
        done,
        bit,
        ep,
        slot,
    } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        let _ = notification_send(done, bit);
        thread_exit()
    };
    let until = CALLERS_UNTIL_US.load(Ordering::Acquire);
    while elapsed_us() < until
    {
        // SAFETY: buf is this thread's IPC buffer, given at its creation.
        if unsafe { ipc::ipc_call(ep, &IpcMessage::new(0), buf) }.is_err()
        {
            fail();
            break;
        }
    }
    let _ = notification_send(done, bit);
    thread_exit()
}
