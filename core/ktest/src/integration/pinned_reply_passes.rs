// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/pinned_reply_passes.rs

//! Integration: a fair caller pinned to one CPU, whose fair server runs on
//! another, passes the fair threads queued on its own CPU at the reply, and
//! the fair thread beside it keeps its share of that CPU
//! (core/kernel/docs/scheduler.md § Service Call Latency).
//!
//! ## The hazard
//!
//! A reply whose caller's hard affinity names a CPU other than its server's
//! cannot pass the caller on the server's CPU. Linked at the tail of its own
//! CPU's fair queue, the caller waits there for the slice of every fair
//! thread queued ahead of it, and for the rest of the slice of the thread that
//! CPU dispatched when the caller blocked in its call: about one whole slice
//! of a CPU-bound neighbour per call. Passed there without displacing the
//! running neighbour, it still waits out that slice.
//!
//! ## How this exercises it
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise). A fair server
//! pinned to CPU 0 answers every call with `SYS_IPC_REPLY_RECV`. On the last
//! CPU, a CPU-bound spinner at fair [`SPINNER_LEVEL`], whose slice is
//! [`SPINNER_LEVEL`] ticks, counts its steps. With [`CONTROL_MIN_CPUS`] or
//! more, a control spinner, the same code at the same level, counts its own on
//! [`CONTROL_CPU`], which no call touches. The parent first measures the
//! steps both make with the spinner alone on its CPU. A caller at fair
//! [`CALLER_LEVEL`], pinned beside the spinner, then calls the server back to
//! back for [`WINDOW_US`], timing each call, and reads both spinners' steps at
//! the window's ends.
//!
//! ## Pass criterion
//!
//! The caller makes at least [`MIN_CALLS`] calls, and nine in ten of them
//! return within [`CALL_BOUND_US`] (stretched past 16 CPUs by the width's
//! oversubscription factor, [`crate::scaled_bound`]), a quarter of the
//! spinner's slice: a call that waits the spinner's slice fails it. A caller's
//! turn that runs out during a call sends it to the tail, where that call waits
//! the slice, so not every call is held to the bound. Over the window the
//! spinner makes at least its fair share of the steps it would have made alone:
//! two thirds, its level's share of the two levels on its CPU, so the caller's
//! calls displace it no longer than one turn of the caller's each.
//!
//! The steps it would have made alone are its solo steps scaled by the
//! control's steps in the window against the control's in the solo
//! measurement. Under an emulator the guest clock is host time, and a host
//! with fewer cores than the guest has vCPUs gives each vCPU a share of a core
//! that changes over the run; the control's vCPU loses the same time as the
//! spinner's, so the ratio cancels it, where a rate in guest microseconds
//! would charge it to the scheduler. With fewer than [`CONTROL_MIN_CPUS`] the
//! case has no CPU for the control and scales the solo steps by the window's
//! length against the solo measurement's. Six 4-CPU boots, three on each
//! architecture, read 75 to 85 per cent against the control and 68 to 85 per
//! cent by length.
//!
//! The share is judged at [`crate::UNSCALED_CPUS`] CPUs or fewer and only
//! logged past that. Under TCG at 128 vCPUs on a 16-core host a call costs
//! about 5 ms, against about 0.1 ms at 16 CPUs, and the emulator charges part
//! of that cost to the spinner's vCPU alone, which the control does not
//! cancel: a riscv64 boot at 128 CPUs read 54 per cent by length, and another
//! 65 per cent against the control, while x86_64 under KVM at 128 CPUs read
//! 80 per cent. A share defect that shows only past 16 CPUs goes unjudged.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait_timeout, system_info, thread_exit, thread_sleep,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The level of the server and of the caller: the default spawn level.
const CALLER_LEVEL: u8 = 10;

/// The level of the spinner: the highest fair level, whose slice of 20 ticks
/// is the longest a caller can be made to wait.
const SPINNER_LEVEL: u8 = 20;

/// The CPU the server is pinned to.
const SERVER_CPU: u32 = 0;

/// The CPU the control spinner is pinned to: neither the server's nor the
/// last, the spinner's and the caller's, once there are [`CONTROL_MIN_CPUS`].
const CONTROL_CPU: u32 = 1;

/// The CPUs the case needs to run the control spinner.
const CONTROL_MIN_CPUS: u64 = 3;

/// How long the caller calls (us), unscaled: the spinner's share is measured
/// over it.
const WINDOW_US: u64 = 300_000;

/// How long the parent measures the spinner alone (ms).
const SOLO_MS: u64 = 100;

/// The bound nine in ten calls meet (us): a quarter of the spinner's
/// 20-tick slice at the 1 ms tick. Applied through [`crate::scaled_bound`].
const CALL_BOUND_US: u64 = 5_000;

/// The calls the caller must make in the window; a caller held a whole
/// spinner slice per call still makes them, so the latency is what fails it.
const MIN_CALLS: u64 = 10;

/// The spinner's work between two increments of its step count.
const STEP_ITERATIONS: u32 = 1_000;

/// 1 ms polls the parent gives the spinner to start, and the caller to finish
/// its window (applied through [`crate::scaled_polls`]).
const START_POLLS: u32 = 2_000;
const DONE_POLLS: u32 = 10_000;

/// `done` bits: the caller finished its window; the spinner stopped; the
/// control stopped.
const CALLER_BIT: u64 = 0x1;
const SPINNER_BIT: u64 = 0x2;
const CONTROL_BIT: u64 = 0x4;

/// Set by the parent to end both spinners.
static STOP: AtomicBool = AtomicBool::new(false);

/// The spinner's and the control's steps so far.
static STEPS: AtomicU64 = AtomicU64::new(0);
static CONTROL_STEPS: AtomicU64 = AtomicU64::new(0);

/// The caller's window: its calls, those within the bound, the slowest (us),
/// its length (us), and the spinner's and the control's steps in it.
static CALLS: AtomicU64 = AtomicU64::new(0);
static WITHIN: AtomicU64 = AtomicU64::new(0);
static SLOWEST_US: AtomicU64 = AtomicU64::new(0);
static WINDOW_TOOK_US: AtomicU64 = AtomicU64::new(0);
static WINDOW_STEPS: AtomicU64 = AtomicU64::new(0);
static WINDOW_CONTROL_STEPS: AtomicU64 = AtomicU64::new(0);

/// The bound the caller times its calls against (us), scaled by the parent.
static BOUND_US: AtomicU64 = AtomicU64::new(CALL_BOUND_US);

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// Its copy of `done`; unused by the server.
    done: u64,
    /// Its copy of the endpoint; unused by the spinners.
    ep: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 4> = spawn::ArgBlock::new(ChildArgs {
    done: 0,
    ep: 0,
    slot: 0,
});

/// Stacks and IPC pages, one per child slot.
static mut STACKS: [ChildStack; 4] = [const { ChildStack::ZERO }; 4];
static mut IPC_PAGES: [crate::IpcPage; 4] = [const { crate::IpcPage::ZERO }; 4];

/// The slots of the four children.
const SERVER: usize = 0;
const SPINNER: usize = 1;
const CALLER: usize = 2;
const CONTROL: usize = 3;

pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("ktest: pinned_reply_passes SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "pinned_reply_passes: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("ktest: pinned_reply_passes SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let home = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "pinned_reply_passes: CPU index too wide")?;
    let control = cpus >= CONTROL_MIN_CPUS;
    STOP.store(false, Ordering::Release);
    for counter in [
        &STEPS,
        &CONTROL_STEPS,
        &CALLS,
        &WITHIN,
        &SLOWEST_US,
        &WINDOW_TOOK_US,
        &WINDOW_STEPS,
        &WINDOW_CONTROL_STEPS,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    BOUND_US.store(crate::scaled_bound(CALL_BOUND_US), Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "pinned_reply_passes: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("pinned_reply_passes: cap_create_notification failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 4];
    let result = run_children(ctx, (home, control), ep, done, &mut children);

    // Stop the spinners on every path and give them the drain to post their
    // bits; the server stays parked in its receive. Delete them wherever they
    // are.
    STOP.store(true, Ordering::Release);
    let stopped = if control
    {
        SPINNER_BIT | CONTROL_BIT
    }
    else
    {
        SPINNER_BIT
    };
    let mut seen = result.as_ref().map_or(0, |&(bits, _)| bits);
    for _ in 0..crate::scaled_polls(START_POLLS)
    {
        if seen & stopped == stopped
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
    let (_, solo) = result?;
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("pinned_reply_passes: a child syscall failed");
    }
    judge(solo, cpus)
}

/// The spinner's solo steps, the control's steps over the same measurement
/// (0 without a control), and the time they took (us).
#[derive(Clone, Copy)]
struct Solo
{
    steps: u64,
    control_steps: u64,
    took_us: u64,
}

/// `steps` scaled by `now` against `then`: 0 when `then` is 0.
fn scale(steps: u64, now: u64, then: u64) -> u128
{
    u128::from(steps)
        .saturating_mul(u128::from(now))
        .checked_div(u128::from(then))
        .unwrap_or(0)
}

/// Judge the caller's window against the criterion, from the solo
/// measurement `solo`, on a machine of `cpus` CPUs.
fn judge(solo: Solo, cpus: u64) -> TestResult
{
    let calls = CALLS.load(Ordering::Acquire);
    let within = WITHIN.load(Ordering::Acquire);
    let took_us = WINDOW_TOOK_US.load(Ordering::Acquire);
    let steps = WINDOW_STEPS.load(Ordering::Acquire);
    let control_steps = WINDOW_CONTROL_STEPS.load(Ordering::Acquire);
    // The steps the spinner would have made alone over the window: by the
    // control's progress when there is one, by the window's length otherwise.
    let by_length = scale(solo.steps, took_us, solo.took_us);
    let (alone, basis) = if solo.control_steps == 0
    {
        (by_length, "length")
    }
    else
    {
        (
            scale(solo.steps, control_steps, solo.control_steps),
            "control",
        )
    };
    let share_pct = |alone: u128| {
        u128::from(steps)
            .saturating_mul(100)
            .checked_div(alone)
            .unwrap_or(0)
    };
    crate::log_args(format_args!(
        "ktest: pinned_reply_passes calls={calls} within={within} slowest_us={} \
         window_us={took_us}",
        SLOWEST_US.load(Ordering::Acquire)
    ));
    crate::log_args(format_args!(
        "ktest: pinned_reply_passes share_pct={} basis={basis} length_share_pct={}",
        share_pct(alone),
        share_pct(by_length)
    ));
    if calls < MIN_CALLS
    {
        return Err("pinned_reply_passes: the caller made too few calls in its window");
    }
    if within.saturating_mul(10) < calls.saturating_mul(9)
    {
        return Err(
            "pinned_reply_passes: a pinned caller waited the fair threads on its CPU after replies",
        );
    }
    if cpus <= crate::UNSCALED_CPUS && u128::from(steps).saturating_mul(3) < alone.saturating_mul(2)
    {
        return Err("pinned_reply_passes: the spinner beside the caller fell below its fair share");
    }
    Ok(())
}

/// Spawn the child of `slot` at `level`, give it `ep` with `ep_rights`
/// (none when 0) and `done` when set, and start it on `entry`, pinned to
/// `cpu`.
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    (level, cpu): (u8, u32),
    (ep, ep_rights): (u64, u64),
    done: Option<u64>,
) -> TestResult
{
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, level)
        .map_err(|_| "pinned_reply_passes: spawn child failed")?;
    let done = match done
    {
        Some(done) => cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "pinned_reply_passes: cap_copy done failed")?,
        None => 0,
    };
    let ep = if ep_rights == 0
    {
        0
    }
    else
    {
        cap_copy(ep, child.cs, ep_rights)
            .map_err(|_| "pinned_reply_passes: cap_copy endpoint failed")?
    };
    // SAFETY: entry `slot` is this child's alone, and it has not started.
    let arg = unsafe { CHILD_ARGS.publish(slot, ChildArgs { done, ep, slot }) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "pinned_reply_passes: start child failed")
}

/// Start the server, the spinner and, when `control` is set, the control,
/// measure the spinner alone, then start the caller and wait for its window.
/// Returns the bits the wait took and the solo measurement.
fn run_children(
    ctx: &TestContext,
    (home, control): (u32, bool),
    ep: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild; 4],
) -> Result<(u64, Solo), &'static str>
{
    let [server, spinner, caller, control_child] = children;
    start_child(
        ctx,
        server,
        SERVER,
        server_entry,
        (CALLER_LEVEL, SERVER_CPU),
        (ep, syscall_abi::RIGHTS_EP_RECEIVE),
        None,
    )?;
    start_child(
        ctx,
        spinner,
        SPINNER,
        spinner_entry,
        (SPINNER_LEVEL, home),
        (0, 0),
        Some(done),
    )?;
    if control
    {
        start_child(
            ctx,
            control_child,
            CONTROL,
            spinner_entry,
            (SPINNER_LEVEL, CONTROL_CPU),
            (0, 0),
            Some(done),
        )?;
    }
    let mut started = false;
    for _ in 0..crate::scaled_polls(START_POLLS)
    {
        if STEPS.load(Ordering::Acquire) != 0
            && (!control || CONTROL_STEPS.load(Ordering::Acquire) != 0)
        {
            started = true;
            break;
        }
        let _ = thread_sleep(1);
    }
    if !started
    {
        return Err("pinned_reply_passes: a spinner never ran");
    }
    let solo = solo_rate()?;

    start_child(
        ctx,
        caller,
        CALLER,
        caller_entry,
        (CALLER_LEVEL, home),
        (ep, syscall_abi::RIGHTS_EP_SEND),
        Some(done),
    )?;
    let mut bits = 0;
    for _ in 0..crate::scaled_polls(DONE_POLLS)
    {
        bits |= notification_wait_timeout(done, 1)
            .map_err(|_| "pinned_reply_passes: notification_wait_timeout failed")?;
        if bits & CALLER_BIT != 0
        {
            return Ok((bits, solo));
        }
    }
    Err("pinned_reply_passes: the caller never finished its window")
}

/// The spinner's steps over [`SOLO_MS`] alone on its CPU, and the
/// control's over the same time.
fn solo_rate() -> Result<Solo, &'static str>
{
    let elapsed = || {
        system_info(SystemInfoType::ElapsedUs as u64)
            .map_err(|_| "pinned_reply_passes: system_info(ElapsedUs) failed")
    };
    let started_at = elapsed()?;
    let steps_at = STEPS.load(Ordering::Acquire);
    let control_at = CONTROL_STEPS.load(Ordering::Acquire);
    let _ = thread_sleep(SOLO_MS);
    let steps = STEPS.load(Ordering::Acquire).wrapping_sub(steps_at);
    let control_steps = CONTROL_STEPS
        .load(Ordering::Acquire)
        .wrapping_sub(control_at);
    let took_us = elapsed()?.wrapping_sub(started_at);
    if steps == 0
    {
        return Err("pinned_reply_passes: the spinner made no step alone");
    }
    Ok(Solo {
        steps,
        control_steps,
        took_us,
    })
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
/// reply-and-receive, whose receive parks. Runs until a receive fails; the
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
    // SAFETY: as for the receive.
    while unsafe { ipc::ipc_reply_recv(ep, &reply, buf, 0) }.is_ok()
    {}
    thread_exit()
}

/// A spinner: step until [`STOP`], counting each step, then post its bit;
/// the spinner of slot [`SPINNER`] counts in [`STEPS`] and posts
/// [`SPINNER_BIT`], the control in [`CONTROL_STEPS`] and [`CONTROL_BIT`].
extern "C" fn spinner_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for this spinner.
    let ChildArgs { done, slot, .. } = unsafe { spawn::child_args(arg) };
    let (counter, bit) = if slot == CONTROL
    {
        (&CONTROL_STEPS, CONTROL_BIT)
    }
    else
    {
        (&STEPS, SPINNER_BIT)
    };
    let mut x = 1u64;
    while !STOP.load(Ordering::Acquire)
    {
        for _ in 0..STEP_ITERATIONS
        {
            x = core::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
        }
        counter.fetch_add(1, Ordering::AcqRel);
    }
    let _ = notification_send(done, bit);
    thread_exit()
}

/// The caller: call back to back for [`WINDOW_US`] through [`call_window`],
/// reading both spinners' steps at the window's ends, then post
/// [`CALLER_BIT`].
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the caller.
    let ChildArgs { done, ep, slot } = unsafe { spawn::child_args(arg) };
    let window = (|| {
        let buf = ipc_buffer(slot)?;
        let started_at = system_info(SystemInfoType::ElapsedUs as u64).ok()?;
        let steps_at = STEPS.load(Ordering::Acquire);
        let control_at = CONTROL_STEPS.load(Ordering::Acquire);
        let ended_at = call_window(ep, buf, started_at)?;
        WINDOW_STEPS.store(
            STEPS.load(Ordering::Acquire).wrapping_sub(steps_at),
            Ordering::Release,
        );
        WINDOW_CONTROL_STEPS.store(
            CONTROL_STEPS
                .load(Ordering::Acquire)
                .wrapping_sub(control_at),
            Ordering::Release,
        );
        WINDOW_TOOK_US.store(ended_at.wrapping_sub(started_at), Ordering::Release);
        Some(())
    })();
    if window.is_none()
    {
        fail();
    }
    let _ = notification_send(done, CALLER_BIT);
    thread_exit()
}

/// Call the server on `ep` back to back through the IPC buffer `buf` from
/// `started_at` (us) for [`WINDOW_US`], timing each call against
/// [`BOUND_US`]. Returns when the window ended (us); `None` when a call or
/// a clock read fails.
fn call_window(ep: u64, buf: *mut u64, started_at: u64) -> Option<u64>
{
    let elapsed = || system_info(SystemInfoType::ElapsedUs as u64).ok();
    let bound_us = BOUND_US.load(Ordering::Acquire);
    let request = IpcMessage::new(1);
    let mut now = started_at;
    while now.wrapping_sub(started_at) < WINDOW_US
    {
        // SAFETY: buf is this thread's registered IPC buffer.
        unsafe { ipc::ipc_call(ep, &request, buf) }.ok()?;
        let after = elapsed()?;
        let took = after.wrapping_sub(now);
        CALLS.fetch_add(1, Ordering::AcqRel);
        if took <= bound_us
        {
            WITHIN.fetch_add(1, Ordering::AcqRel);
        }
        SLOWEST_US.fetch_max(took, Ordering::AcqRel);
        now = after;
    }
    Some(now)
}
