// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/fair_wake_behind_callers.rs

//! Integration: a fair thread woken at the tail of a CPU's fair queue runs
//! within the turns of the threads queued ahead of it while several callers
//! keep a fair server busy (core/kernel/docs/scheduler.md § Scheduling Classes,
//! § Service Call Latency, the reverse direction).
//!
//! ## The hazard
//!
//! A call, a reply and a fault delivery pass the thread they wake into the
//! front segment of the waker's CPU, ahead of every fair thread linked at its
//! tail, and the passed thread runs on its caller's turn. A server that
//! callers on several CPUs keep busy replies on its own CPU and passes each
//! caller there, so that CPU's front segment is fed by turns that began on
//! other CPUs. Unless those passes are bounded by the turns of the threads
//! ahead of a thread at the tail, a thread woken there (a sleeper whose
//! timer expired) waits for as long as the callers keep calling.
//!
//! ## How this exercises it
//!
//! Needs the `SchedControl` cap and 2 CPUs (skips otherwise). A server at
//! [`SERVER_LEVEL`] answers every request with a reply-and-receive after a
//! little work, and [`CALLERS`] threads at [`FAIR`] call it in a loop, all
//! unpinned. Once they have made [`WARM_CALLS`], a sleeper at [`FAIR`] sleeps
//! [`GAP_MS`] [`ROUNDS`] times and measures how late each sleep returns: once
//! pinned to the last CPU, and once unpinned.
//!
//! ## Pass criterion
//!
//! Each sleeper finishes its rounds, and no sleep returns later than its
//! layout's budget past its end (stretched past 16 CPUs by the width's
//! oversubscription factor, [`crate::scaled_bound`]): the tick that rounds the
//! wake, and the bound of a thread linked at the tail, two turns of the queue
//! it is linked behind (core/kernel/docs/scheduler.md § Run Queue Structure,
//! "The due point"), with room for a slow emulated host.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait_timeout, system_info, thread_exit, thread_sleep,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The callers' and the sleeper's level: the default spawn level.
const FAIR: u8 = 10;

/// The server's level, logd's in `shared/ipc`'s `sched_policy`: a fair level
/// with the longest slice but two.
const SERVER_LEVEL: u8 = 18;

/// The callers: with the server and the sleeper they fill 4 CPUs over twice.
const CALLERS: usize = 7;

/// The server's work per request, in spin iterations: a few microseconds, so
/// that calls from several CPUs queue on it.
const SERVER_WORK: u32 = 2_000;

/// Calls the callers make before the first sleeper starts.
const WARM_CALLS: u64 = 1_000;

/// The sleeper's rounds and the length of each sleep (ms).
const ROUNDS: u64 = 100;
const GAP_MS: u64 = 10;

/// 1 ms waits the parent gives the callers to warm up and to stop, applied
/// through [`crate::scaled_polls`].
const WARM_POLLS: u32 = 4_000;
const DONE_POLLS: u32 = 4_000;

/// How late a sleep may return (us) in [`Layout::Split`]: one tick of
/// rounding and the bound of a thread linked at the tail behind the server,
/// the one other thread on the sleeper's CPU, two of its slices and a tick
/// (core/kernel/docs/scheduler.md § Run Queue Structure, "The due point"),
/// 38 ms at 1 ms ticks, with room for a slow emulated host.
const SPLIT_BUDGET_US: u64 = 50_000;

/// How late a sleep may return (us) in [`Layout::Spread`]: one tick of
/// rounding and the bound of a thread linked at the tail of a queue that holds
/// every caller and the server, two turns of each and a tick
/// (core/kernel/docs/scheduler.md § Run Queue Structure, "The due point"),
/// 178 ms at 1 ms ticks.
const SPREAD_BUDGET_US: u64 = 200_000;

/// The child slots: the server, the callers, then the two sleepers.
const SERVER: usize = 0;
const FIRST_CALLER: usize = 1;
const PINNED_SLEEPER: usize = FIRST_CALLER + CALLERS;
const FREE_SLEEPER: usize = PINNED_SLEEPER + 1;
const SLOTS: usize = FREE_SLEEPER + 1;

/// Set by the parent to end the callers' loops.
static STOP: AtomicBool = AtomicBool::new(false);

/// The callers' calls so far.
static CALLS: AtomicU64 = AtomicU64::new(0);

/// The running sleeper's rounds so far and its latest sleep's return past
/// its end (us).
static SLEPT_ROUNDS: AtomicU64 = AtomicU64::new(0);
static SLOWEST_LATE_US: AtomicU64 = AtomicU64::new(0);

/// The running sleeper's budget (us), and its rounds that returned past it.
static BUDGET_US: AtomicU64 = AtomicU64::new(0);
static LATE_ROUNDS: AtomicU64 = AtomicU64::new(0);

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// Its copy of `done`; unused by the server.
    done: u64,
    /// Its copy of the endpoint; unused by the sleepers.
    ep: u64,
    /// Its slot: its stack, its IPC page and its `done` bit.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, SLOTS> = spawn::ArgBlock::new(ChildArgs {
    done: 0,
    ep: 0,
    slot: 0,
});

/// Stacks and IPC pages, one per child slot.
static mut STACKS: [ChildStack; SLOTS] = [const { ChildStack::ZERO }; SLOTS];
static mut IPC_PAGES: [crate::IpcPage; SLOTS] = [const { crate::IpcPage::ZERO }; SLOTS];

/// The `done` bit of the child in `slot`.
const fn bit(slot: usize) -> u64
{
    1 << slot
}

/// The `done` bits of every caller.
const fn caller_bits() -> u64
{
    ((1 << CALLERS) - 1) << FIRST_CALLER
}

pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("ktest: fair_wake_behind_callers SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "fair_wake_behind_callers: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("ktest: fair_wake_behind_callers SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let last = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "fair_wake_behind_callers: CPU index too wide")?;
    let split = run_layout(ctx, Layout::Split, last);
    let spread = run_layout(ctx, Layout::Spread, last);
    split?;
    spread
}

/// Where the threads of one run of the test are placed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout
{
    /// The server and the sleeper pinned to the last CPU, the callers pinned
    /// to the others in turn: on the sleeper's CPU only the server is ahead
    /// of it, for at most one slice.
    Split,
    /// Every thread unpinned but the first sleeper, pinned to the last CPU,
    /// as svctest's `fair_load` places its probe; the second sleeper is
    /// unpinned.
    Spread,
}

impl Layout
{
    fn name(self) -> &'static str
    {
        match self
        {
            Layout::Split => "split",
            Layout::Spread => "spread",
        }
    }

    /// How late a sleep may return (us), before [`crate::scaled_bound`].
    fn budget_us(self) -> u64
    {
        match self
        {
            Layout::Split => SPLIT_BUDGET_US,
            Layout::Spread => SPREAD_BUDGET_US,
        }
    }
}

/// Run one layout: its server, its callers and its sleepers, and tear them
/// down on every path.
fn run_layout(ctx: &TestContext, layout: Layout, last: u32) -> TestResult
{
    STOP.store(false, Ordering::Release);
    CALLS.store(0, Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "fair_wake_behind_callers: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("fair_wake_behind_callers: cap_create_notification failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; SLOTS];
    let result = run_children(ctx, layout, ep, done, last, &mut children);

    // Stop the callers on every path and give them the drain to post their
    // bits; the server stays parked in its receive. Delete every child
    // wherever it is.
    STOP.store(true, Ordering::Release);
    let mut seen = 0;
    for _ in 0..crate::scaled_polls(DONE_POLLS)
    {
        if seen & caller_bits() == caller_bits()
        {
            break;
        }
        seen |= notification_wait_timeout(done, 1).unwrap_or(0);
    }
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let _ = cap_delete(done);
    let _ = cap_delete(ep);
    result?;
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("fair_wake_behind_callers: a child syscall failed");
    }
    Ok(())
}

/// Spawn the child of `slot` at `level`, give it `ep` with `ep_rights`
/// (none when 0) and `done` when set, and start it on `entry`, pinned to
/// `cpu` when set.
#[expect(
    clippy::too_many_arguments,
    reason = "one helper starts every child of the test; a struct for its eight inputs would \
              be built once per call site and read once"
)]
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    level: u8,
    entry: extern "C" fn(u64) -> !,
    ep: (u64, u64),
    done: Option<u64>,
    cpu: Option<u32>,
) -> TestResult
{
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, level)
        .map_err(|_| "fair_wake_behind_callers: spawn child failed")?;
    let done = match done
    {
        Some(done) => cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "fair_wake_behind_callers: cap_copy done failed")?,
        None => 0,
    };
    let (ep, ep_rights) = ep;
    let ep = if ep_rights == 0
    {
        0
    }
    else
    {
        cap_copy(ep, child.cs, ep_rights)
            .map_err(|_| "fair_wake_behind_callers: cap_copy endpoint failed")?
    };
    // SAFETY: entry `slot` is this child's alone, and it has not started.
    let arg = unsafe { CHILD_ARGS.publish(slot, ChildArgs { done, ep, slot }) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    let started = if let Some(cpu) = cpu
    {
        // SAFETY: the stack is this test's own `STACKS` slot, on which no
        // other live thread runs (`ChildStack`'s rule).
        unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
    }
    else
    {
        // SAFETY: as above.
        unsafe { spawn::configure_and_start(child, entry, stack, arg) }
    };
    started.map_err(|_| "fair_wake_behind_callers: start child failed")
}

/// Start the server and the callers as `layout` places them, wait for them
/// to warm up, then run the layout's sleepers in turn.
fn run_children(
    ctx: &TestContext,
    layout: Layout,
    ep: u64,
    done: u64,
    last: u32,
    children: &mut [spawn::SpawnedChild; SLOTS],
) -> TestResult
{
    let [server, callers @ .., pinned, free] = children;
    let split = layout == Layout::Split;
    start_child(
        ctx,
        server,
        SERVER,
        SERVER_LEVEL,
        server_entry,
        (ep, syscall_abi::RIGHTS_EP_RECEIVE),
        None,
        split.then_some(last),
    )?;
    for ((slot, caller), cpu) in (FIRST_CALLER..)
        .zip(callers.iter_mut())
        .zip((0..last).cycle())
    {
        start_child(
            ctx,
            caller,
            slot,
            FAIR,
            caller_entry,
            (ep, syscall_abi::RIGHTS_EP_SEND),
            Some(done),
            split.then_some(cpu),
        )?;
    }
    let mut warm = false;
    for _ in 0..crate::scaled_polls(WARM_POLLS)
    {
        if CALLS.load(Ordering::Acquire) >= WARM_CALLS
        {
            warm = true;
            break;
        }
        let _ = thread_sleep(1);
    }
    if !warm
    {
        crate::log_u64(
            "fair_wake_behind_callers: calls=",
            CALLS.load(Ordering::Acquire),
        );
        return Err("fair_wake_behind_callers: the callers never warmed up");
    }
    let budget_us = crate::scaled_bound(layout.budget_us());
    let pinned_result = run_sleeper(
        ctx,
        layout,
        done,
        pinned,
        PINNED_SLEEPER,
        Some(last),
        budget_us,
    );
    if split
    {
        return pinned_result;
    }
    let free_result = run_sleeper(ctx, layout, done, free, FREE_SLEEPER, None, budget_us);
    pinned_result?;
    free_result
}

/// Run the sleeper of `slot`, pinned to `cpu` when set, while the callers
/// call, and judge its rounds against `budget_us`.
fn run_sleeper(
    ctx: &TestContext,
    layout: Layout,
    done: u64,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    cpu: Option<u32>,
    budget_us: u64,
) -> TestResult
{
    SLEPT_ROUNDS.store(0, Ordering::Release);
    SLOWEST_LATE_US.store(0, Ordering::Release);
    LATE_ROUNDS.store(0, Ordering::Release);
    BUDGET_US.store(budget_us, Ordering::Release);
    let calls_at_start = CALLS.load(Ordering::Acquire);
    start_child(
        ctx,
        child,
        slot,
        FAIR,
        sleeper_entry,
        (0, 0),
        Some(done),
        cpu,
    )?;
    // Every round may take its sleep and the budget; past that the sleeper
    // is held for good.
    let limit_ms = ROUNDS.saturating_mul(GAP_MS.saturating_add(budget_us / 1000));
    let started_at = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "fair_wake_behind_callers: system_info before sleeper failed")?;
    let mut finished = false;
    loop
    {
        let now = system_info(SystemInfoType::ElapsedUs as u64)
            .map_err(|_| "fair_wake_behind_callers: system_info during sleeper failed")?;
        let waited_ms = now.wrapping_sub(started_at) / 1000;
        if waited_ms >= limit_ms
        {
            break;
        }
        let bits = notification_wait_timeout(done, limit_ms.saturating_sub(waited_ms))
            .map_err(|_| "fair_wake_behind_callers: notification_wait_timeout failed")?;
        if bits & bit(slot) != 0
        {
            finished = true;
            break;
        }
    }
    let rounds = SLEPT_ROUNDS.load(Ordering::Acquire);
    let slowest = SLOWEST_LATE_US.load(Ordering::Acquire);
    let late = LATE_ROUNDS.load(Ordering::Acquire);
    let calls = CALLS.load(Ordering::Acquire).wrapping_sub(calls_at_start);
    crate::log_args(format_args!(
        "ktest: fair_wake_behind_callers layout={} sleeper={} rounds={rounds} late_rounds={late} \
         slowest_late_us={slowest} budget_us={budget_us} calls={calls}",
        layout.name(),
        if cpu.is_some() { "pinned" } else { "unpinned" },
    ));
    if !finished
    {
        let _ = child.delete_thread();
        return Err("fair_wake_behind_callers: a woken sleeper was held off its CPU for good");
    }
    if slowest > budget_us
    {
        return Err("fair_wake_behind_callers: a woken sleeper waited past the turns ahead of it");
    }
    Ok(())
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

/// The server: receive once, then answer every request with a
/// reply-and-receive after [`SERVER_WORK`]. Runs until a receive fails; the
/// test deletes it, parked.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the server.
    let ChildArgs { ep, slot, .. } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        thread_exit()
    };
    // SAFETY: buf is this thread's registered IPC buffer.
    if unsafe { ipc::ipc_recv(ep, buf) }.is_err()
    {
        thread_exit()
    }
    let reply = IpcMessage::new(0);
    loop
    {
        for _ in 0..SERVER_WORK
        {
            core::hint::spin_loop();
        }
        // SAFETY: as for the receive.
        if unsafe { ipc::ipc_reply_recv(ep, &reply, buf, 0) }.is_err()
        {
            thread_exit()
        }
    }
}

/// A caller: call until [`STOP`], counting each call, then post its bit.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for this caller.
    let ChildArgs { done, ep, slot } = unsafe { spawn::child_args(arg) };
    if let Some(buf) = ipc_buffer(slot)
    {
        let request = IpcMessage::new(1);
        while !STOP.load(Ordering::Acquire)
        {
            // SAFETY: buf is this thread's registered IPC buffer.
            if unsafe { ipc::ipc_call(ep, &request, buf) }.is_err()
            {
                fail();
                break;
            }
            CALLS.fetch_add(1, Ordering::AcqRel);
        }
    }
    else
    {
        fail();
    }
    let _ = notification_send(done, bit(slot));
    thread_exit()
}

/// The sleeper: sleep [`GAP_MS`] [`ROUNDS`] times, recording after each
/// round how late its slowest sleep returned, then post its bit and exit.
extern "C" fn sleeper_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for this sleeper.
    let ChildArgs { done, slot, .. } = unsafe { spawn::child_args(arg) };
    let mut slowest = 0;
    for round in 1..=ROUNDS
    {
        let Ok(before) = system_info(SystemInfoType::ElapsedUs as u64)
        else
        {
            fail();
            break;
        };
        if thread_sleep(GAP_MS).is_err()
        {
            fail();
            break;
        }
        let Ok(after) = system_info(SystemInfoType::ElapsedUs as u64)
        else
        {
            fail();
            break;
        };
        let late = after.wrapping_sub(before).saturating_sub(GAP_MS * 1000);
        slowest = slowest.max(late);
        if late > BUDGET_US.load(Ordering::Acquire)
        {
            LATE_ROUNDS.fetch_add(1, Ordering::AcqRel);
        }
        SLOWEST_LATE_US.store(slowest, Ordering::Release);
        SLEPT_ROUNDS.store(round, Ordering::Release);
    }
    let _ = notification_send(done, bit(slot));
    thread_exit()
}
