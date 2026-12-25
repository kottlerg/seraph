// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/pulled_server_keeps_pass.rs

//! Integration: a fair server serving a call on its caller's CPU, pulled
//! away by a busy CPU while RT work runs on the caller's CPU, runs at once on
//! the puller and does not wait out the slice of the fair thread running there
//! (core/kernel/docs/scheduler.md § Service Call Latency, § Load Balancing).
//!
//! ## The hazard
//!
//! While RT work runs or waits on a CPU, a load balancer's pull from that CPU
//! reads the fair queue's front segment and its head, where a server passed
//! for a call, or preempted while it served one, waits. A busy CPU whose
//! queues hold nothing pulls past the imbalance threshold. Linked at that
//! CPU's tail, the pulled server waits out the rest of the slice of the fair
//! thread running there, and its caller with it: up to a whole slice per call,
//! beyond the RT work the latency bound allows.
//!
//! ## How this exercises it
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise), and runs at
//! [`crate::UNSCALED_CPUS`] CPUs or fewer, where it can keep every CPU busy.
//! On the last CPU (home): a caller at fair [`CALLER_LEVEL`], two CPU-bound spinners at
//! fair [`SPINNER_LEVEL`], and an RT worker at [`RT_LEVEL`]; on every other CPU one
//! spinner at fair [`SPINNER_LEVEL`], so that no CPU idles and each queues nothing.
//! An unpinned fair server answers each call: it signals the RT worker, which
//! preempts it and spins for [`RT_WORK_US`], then replies. While the worker
//! spins, home queues the server and its two spinners, three threads past
//! every other CPU's empty queue by more than the imbalance threshold.
//!
//! ## Pass criterion
//!
//! The caller makes [`CALLS`] calls; nine in ten return within [`LATE_BOUND_US`],
//! a quarter of a spinner's slice, of the end of the worker's spin, which the
//! worker records. A kernel that links a pulled server behind the puller's running
//! spinner makes the calls it pulls wait the rest of that slice, past the end of
//! the spin. The end is recorded and not taken as [`RT_WORK_US`] after the call:
//! a host that takes home's CPU away while the worker spins there lengthens the
//! spin and the call alike. A wait before the spin is not judged: no pull has
//! moved the server in that call yet, and it can wait behind a spinner its last
//! reply displaced on home, or, at the first call, for its own first run. The
//! server's pulls are logged, not judged.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait, notification_wait_timeout, system_info, thread_exit, thread_sleep,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The level of the caller and of the server: the default spawn level.
const CALLER_LEVEL: u8 = 10;

/// The level of the spinners: the highest fair level, whose slice of 20 ticks
/// is the longest a pulled server can be made to wait.
const SPINNER_LEVEL: u8 = 20;

/// The level of the RT worker: the lowest RT level.
const RT_LEVEL: u8 = 21;

/// The RT worker's spin per call (us): several ticks, so that a busy CPU's
/// tick balances while the server waits behind it.
const RT_WORK_US: u64 = 4_000;

/// The time after the end of the worker's spin nine in ten calls return within
/// (us): a quarter of a spinner's 20-tick slice at the 1 ms tick.
const LATE_BOUND_US: u64 = 5_000;

/// The calls the caller makes.
const CALLS: u64 = 40;

/// The spinners on home.
const HOME_SPINNERS: usize = 2;

/// The spinners at most: two on home and one on each other CPU.
/// [`crate::UNSCALED_CPUS`] is 16.
const MAX_SPINNERS: usize = HOME_SPINNERS + 15;

/// A spinner's work between two increments of its step count.
const STEP_ITERATIONS: u32 = 1_000;

/// 1 ms polls for the spinners to start and to stop.
const START_POLLS: u32 = 2_000;

/// 1 s waits for the caller to finish.
const DONE_WAITS: u32 = 60;

/// `done` bit: the caller finished.
const CALLER_BIT: u64 = 0x1;

/// Set by the parent to end the spinners.
static STOP: AtomicBool = AtomicBool::new(false);

/// Spinners started, and spinners stopped.
static STARTED: AtomicU32 = AtomicU32::new(0);
static STOPPED: AtomicU32 = AtomicU32::new(0);

/// When the worker's last spin ended, on the clock of `ElapsedUs`.
static SPIN_END_US: AtomicU64 = AtomicU64::new(0);

/// The caller's calls: those within the bound, and the latest return (us).
static WITHIN: AtomicU64 = AtomicU64::new(0);
static LATEST_US: AtomicU64 = AtomicU64::new(0);
static CALLS_MADE: AtomicU64 = AtomicU64::new(0);

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// `done` for the caller, the worker's notification for the server
    /// and the worker; unused by the spinners.
    ntf: u64,
    /// The endpoint, for the caller and the server.
    ep: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

/// The slots: the server, the worker, the caller, then the spinners.
const SERVER: usize = 0;
const WORKER: usize = 1;
const CALLER: usize = 2;
const FIRST_SPINNER: usize = 3;
const SLOTS: usize = FIRST_SPINNER + MAX_SPINNERS;

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, SLOTS> = spawn::ArgBlock::new(ChildArgs {
    ntf: 0,
    ep: 0,
    slot: 0,
});

/// Stacks, one per slot, and IPC pages for the server and the caller.
static mut STACKS: [ChildStack; SLOTS] = [const { ChildStack::ZERO }; SLOTS];
static mut IPC_PAGES: [crate::IpcPage; 3] = [const { crate::IpcPage::ZERO }; 3];

pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("pulled_server_keeps_pass SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "pulled_server_keeps_pass: system_info(CpuCount) failed")?;
    if !(2..=crate::UNSCALED_CPUS).contains(&cpus)
    {
        crate::log("pulled_server_keeps_pass SKIP (needs 2 to 16 CPUs)");
        return Ok(());
    }
    let home = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "pulled_server_keeps_pass: CPU index too wide")?;
    STOP.store(false, Ordering::Release);
    for counter in [&STARTED, &STOPPED, &CHILD_ERRORS]
    {
        counter.store(0, Ordering::Release);
    }
    for counter in [&SPIN_END_US, &WITHIN, &LATEST_US, &CALLS_MADE]
    {
        counter.store(0, Ordering::Release);
    }
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "pulled_server_keeps_pass: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("pulled_server_keeps_pass: cap_create_notification failed");
    };
    let Ok(work) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(done);
        let _ = cap_delete(ep);
        return Err("pulled_server_keeps_pass: cap_create_notification failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; SLOTS];
    let result = run_children(ctx, (cpus, home), (ep, done, work), &mut children);
    let pulls = syscall::cap_info_thread_placement(
        children[SERVER].th,
        syscall_abi::THREAD_PLACEMENT_PULLS,
    )
    .unwrap_or(0);

    STOP.store(true, Ordering::Release);
    let started = STARTED.load(Ordering::Acquire);
    for _ in 0..crate::scaled_polls(START_POLLS)
    {
        if STOPPED.load(Ordering::Acquire) >= started
        {
            break;
        }
        let _ = thread_sleep(1);
    }
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let _ = cap_delete(work);
    let _ = cap_delete(done);
    let _ = cap_delete(ep);
    result?;
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("pulled_server_keeps_pass: a child syscall failed");
    }
    judge(pulls)
}

/// Judge the caller's calls; `pulls` is the server's pull count.
fn judge(pulls: u64) -> TestResult
{
    let calls = CALLS_MADE.load(Ordering::Acquire);
    let within = WITHIN.load(Ordering::Acquire);
    crate::log_args(format_args!(
        "pulled_server_keeps_pass calls={calls} within={within} latest_us={} \
         server_pulls={pulls}",
        LATEST_US.load(Ordering::Acquire)
    ));
    if calls < CALLS
    {
        return Err("pulled_server_keeps_pass: the caller made too few calls");
    }
    if within.saturating_mul(10) < calls.saturating_mul(9)
    {
        return Err("pulled_server_keeps_pass: a pulled server waited a fair slice on the puller");
    }
    Ok(())
}

/// Spawn the child of `slot` at `level`, give it `ep` with `ep_rights`
/// (none when 0) and `ntf` with `ntf_rights` (none when 0), and start it on
/// `entry`, pinned to `cpu` when given.
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    (slot, entry): (usize, extern "C" fn(u64) -> !),
    (level, cpu): (u8, Option<u32>),
    (ep, ep_rights): (u64, u64),
    (ntf, ntf_rights): (u64, u64),
) -> TestResult
{
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, level)
        .map_err(|_| "pulled_server_keeps_pass: spawn child failed")?;
    let ntf = if ntf_rights == 0
    {
        0
    }
    else
    {
        cap_copy(ntf, child.cs, ntf_rights)
            .map_err(|_| "pulled_server_keeps_pass: cap_copy notification failed")?
    };
    let ep = if ep_rights == 0
    {
        0
    }
    else
    {
        cap_copy(ep, child.cs, ep_rights)
            .map_err(|_| "pulled_server_keeps_pass: cap_copy endpoint failed")?
    };
    // SAFETY: entry `slot` is this child's alone, and it has not started.
    let arg = unsafe { CHILD_ARGS.publish(slot, ChildArgs { ntf, ep, slot }) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    let started = if let Some(cpu) = cpu
    {
        // SAFETY: the stack is this test's own `STACKS` slot, on which no other
        // live thread runs (`ChildStack`'s rule).
        unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
    }
    else
    {
        // SAFETY: as for the pinned start.
        unsafe { spawn::configure_and_start(child, entry, stack, arg) }
    };
    started.map_err(|_| "pulled_server_keeps_pass: start child failed")
}

/// Start the spinners, the server and the worker, then the caller, and wait
/// for the caller to finish.
fn run_children(
    ctx: &TestContext,
    (cpus, home): (u64, u32),
    (ep, done, work): (u64, u64, u64),
    children: &mut [spawn::SpawnedChild; SLOTS],
) -> TestResult
{
    let spinners =
        HOME_SPINNERS.saturating_add(usize::try_from(cpus.saturating_sub(1)).unwrap_or(0));
    for n in 0..spinners
    {
        let cpu = if n < HOME_SPINNERS
        {
            home
        }
        else
        {
            u32::try_from(n.saturating_sub(HOME_SPINNERS))
                .map_err(|_| "pulled_server_keeps_pass: CPU index")?
        };
        let slot = FIRST_SPINNER.saturating_add(n);
        let child = children
            .get_mut(slot)
            .ok_or("pulled_server_keeps_pass: spinner slot")?;
        start_child(
            ctx,
            child,
            (slot, spinner_entry),
            (SPINNER_LEVEL, Some(cpu)),
            (0, 0),
            (0, 0),
        )?;
    }
    let mut started = false;
    for _ in 0..crate::scaled_polls(START_POLLS)
    {
        if STARTED.load(Ordering::Acquire) as usize >= spinners
        {
            started = true;
            break;
        }
        let _ = thread_sleep(1);
    }
    if !started
    {
        return Err("pulled_server_keeps_pass: the spinners never ran");
    }
    let [server, worker, caller, ..] = children;
    start_child(
        ctx,
        worker,
        (WORKER, worker_entry),
        (RT_LEVEL, Some(home)),
        (0, 0),
        (work, syscall_abi::RIGHTS_NTF_WAIT),
    )?;
    start_child(
        ctx,
        server,
        (SERVER, server_entry),
        (CALLER_LEVEL, None),
        (ep, syscall_abi::RIGHTS_EP_RECEIVE),
        (work, syscall_abi::RIGHTS_NTF_NOTIFY),
    )?;
    start_child(
        ctx,
        caller,
        (CALLER, caller_entry),
        (CALLER_LEVEL, Some(home)),
        (ep, syscall_abi::RIGHTS_EP_SEND),
        (done, syscall_abi::RIGHTS_NTF_NOTIFY),
    )?;
    for _ in 0..DONE_WAITS
    {
        let bits = notification_wait_timeout(done, 1_000)
            .map_err(|_| "pulled_server_keeps_pass: notification_wait_timeout failed")?;
        if bits & CALLER_BIT != 0
        {
            return Ok(());
        }
    }
    Err("pulled_server_keeps_pass: the caller never finished")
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

/// The server: receive once, then for each request signal the worker and
/// answer with a reply-and-receive. Runs until a receive fails; the test
/// deletes it, parked.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the server.
    let ChildArgs { ntf, ep, slot } = unsafe { spawn::child_args(arg) };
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
        if notification_send(ntf, 1).is_err()
        {
            fail();
        }
        // SAFETY: as for the receive.
        if unsafe { ipc::ipc_reply_recv(ep, &reply, buf, 0) }.is_err()
        {
            thread_exit()
        }
    }
}

/// The RT worker: for each signal, spin for [`RT_WORK_US`] and record the end in
/// [`SPIN_END_US`]. The test deletes it, waiting.
extern "C" fn worker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the worker.
    let ChildArgs { ntf, .. } = unsafe { spawn::child_args(arg) };
    let elapsed = || system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    while notification_wait(ntf).is_ok()
    {
        let started_at = elapsed();
        let mut now = started_at;
        while now.wrapping_sub(started_at) < RT_WORK_US
        {
            core::hint::spin_loop();
            now = elapsed();
        }
        SPIN_END_US.store(now, Ordering::Release);
    }
    fail();
    thread_exit()
}

/// A spinner: step until [`STOP`].
extern "C" fn spinner_entry(_arg: u64) -> !
{
    STARTED.fetch_add(1, Ordering::AcqRel);
    let mut x = 1u64;
    while !STOP.load(Ordering::Acquire)
    {
        for _ in 0..STEP_ITERATIONS
        {
            x = core::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
        }
    }
    STOPPED.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}

/// The caller: make [`CALLS`] calls, timing each return from the end of the
/// worker's spin against [`LATE_BOUND_US`], then post [`CALLER_BIT`].
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the caller.
    let ChildArgs { ntf, ep, slot } = unsafe { spawn::child_args(arg) };
    let elapsed = || system_info(SystemInfoType::ElapsedUs as u64).ok();
    let calls = (|| {
        let buf = ipc_buffer(slot)?;
        let request = IpcMessage::new(1);
        for _ in 0..CALLS
        {
            let before = elapsed()?;
            // SAFETY: buf is this thread's registered IPC buffer.
            unsafe { ipc::ipc_call(ep, &request, buf) }.ok()?;
            let after = elapsed()?;
            // A spin that ended before the call is an earlier call's: this
            // call's has not run, and the whole call counts.
            let due = SPIN_END_US.load(Ordering::Acquire).max(before);
            let late = after.saturating_sub(due);
            CALLS_MADE.fetch_add(1, Ordering::AcqRel);
            if late <= LATE_BOUND_US
            {
                WITHIN.fetch_add(1, Ordering::AcqRel);
            }
            LATEST_US.fetch_max(late, Ordering::AcqRel);
        }
        Some(())
    })();
    if calls.is_none()
    {
        fail();
    }
    let _ = notification_send(ntf, CALLER_BIT);
    thread_exit()
}
