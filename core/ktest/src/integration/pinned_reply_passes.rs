// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/pinned_reply_passes.rs

//! Integration: a fair caller pinned to one CPU, whose fair server runs on
//! another, passes the fair threads queued on its own CPU at the reply, on
//! its own turn, which the pass does not refill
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
//! [`SPINNER_LEVEL`] ticks, counts its steps; the parent first measures the
//! rate at which it steps alone there. A caller at fair [`CALLER_LEVEL`],
//! pinned beside the spinner, then calls the server back to back for
//! [`WINDOW_US`], timing each call, and reads the spinner's steps at the
//! window's ends.
//!
//! ## Pass criterion
//!
//! The caller makes at least [`MIN_CALLS`] calls, and nine in ten of them
//! return within [`CALL_BOUND_US`] (stretched past 16 CPUs by the width's
//! oversubscription factor, [`crate::scaled_bound`]), a quarter of the
//! spinner's slice: a call that waits the spinner's slice fails it. That
//! criterion tells the defect apart: a kernel that leaves the caller at the
//! tail makes every call wait.
//!
//! At least one call misses that bound: the caller's turn ran out at least
//! once in the window and sent it behind the spinner, so the passes run the
//! caller on its own turn and do not refill it. A pass that started a fresh
//! turn would never send the caller to the tail, and the caller would take
//! the spinner's CPU for as long as it called. The caller's turn is
//! [`CALLER_LEVEL`] ticks, charged with the caller's ticks on its CPU and,
//! through the turn its call lends, with the server's on CPU 0. The calls run
//! one after another, so a tick finds the caller or the server running except
//! in transit between them, and a fraction `f` of the window is charged to
//! the turn. Each run-out sends the caller to the tail, where it waits out the
//! rest of the spinner's [`SPINNER_LEVEL`]-tick slice. While the turn lasts,
//! the spinner runs only while the caller is off the CPU, at most
//! `CALLER_LEVEL / f` ticks. With `f` above two thirds, the spinner has
//! more than five ticks of its slice left when the caller's turn ends, and
//! the 300 ms window holds about `300 / (CALLER_LEVEL / f + SPINNER_LEVEL)`
//! run-outs, eight or more. Transit time is not charged, and under an
//! emulator it is set by the host, so `f` is not the test's to fix. The
//! test therefore asks for one miss and not eight: a single wait beyond the
//! bound already shows the turn ran out. The criterion is judged at
//! [`crate::UNSCALED_CPUS`] CPUs or fewer, where the bound is unscaled. The
//! scaled bound reaches the spinner's slice at 64 CPUs and passes it from 80,
//! where a wait behind the spinner falls within it, and a wide boot under an
//! emulator oversubscribes its host's cores, so transit time sets `f`.
//!
//! The spinner's share of its solo rate over the window is logged and not
//! judged. Under an emulator the guest clock is host time, so the spinner's
//! steps per guest microsecond drift with the host. A TCG boot at 4 CPUs saw
//! the spinner step at 72 to 130 per cent of its earlier solo rate. The kernel
//! gave it 72 to 84 per cent of its CPU, read by the cycle counter. The share
//! also does not tell the turn defect apart there: under TCG at 4 CPUs, a
//! kernel whose home pass starts a fresh turn left the spinner 58 to 75 per
//! cent. The test does not verify the spinner's share to the percent.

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

/// `done` bits: the caller finished its window; the spinner stopped.
const CALLER_BIT: u64 = 0x1;
const SPINNER_BIT: u64 = 0x2;

/// Set by the parent to end the spinner.
static STOP: AtomicBool = AtomicBool::new(false);

/// The spinner's steps so far.
static STEPS: AtomicU64 = AtomicU64::new(0);

/// The caller's window: its calls, those within the bound, the slowest (us),
/// its length (us) and the spinner's steps in it.
static CALLS: AtomicU64 = AtomicU64::new(0);
static WITHIN: AtomicU64 = AtomicU64::new(0);
static SLOWEST_US: AtomicU64 = AtomicU64::new(0);
static WINDOW_TOOK_US: AtomicU64 = AtomicU64::new(0);
static WINDOW_STEPS: AtomicU64 = AtomicU64::new(0);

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
    /// Its copy of the endpoint; unused by the spinner.
    ep: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 3> = spawn::ArgBlock::new(ChildArgs {
    done: 0,
    ep: 0,
    slot: 0,
});

/// Stacks and IPC pages, one per child slot.
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];
static mut IPC_PAGES: [crate::IpcPage; 3] = [const { crate::IpcPage::ZERO }; 3];

/// The slots of the three children.
const SERVER: usize = 0;
const SPINNER: usize = 1;
const CALLER: usize = 2;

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
    STOP.store(false, Ordering::Release);
    STEPS.store(0, Ordering::Release);
    for counter in [&CALLS, &WITHIN, &SLOWEST_US, &WINDOW_TOOK_US, &WINDOW_STEPS]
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
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 3];
    let result = run_children(ctx, home, ep, done, &mut children);

    // Stop the spinner on every path and give it the drain to post its bit;
    // the server stays parked in its receive. Delete them wherever they are.
    STOP.store(true, Ordering::Release);
    let mut seen = result.as_ref().map_or(0, |&(bits, _)| bits);
    for _ in 0..crate::scaled_polls(START_POLLS)
    {
        if seen & SPINNER_BIT != 0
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

/// The spinner's solo steps and the time they took (us).
#[derive(Clone, Copy)]
struct Solo
{
    steps: u64,
    took_us: u64,
}

/// Judge the caller's window against the criterion, from the spinner's solo
/// rate `solo`, on a machine of `cpus` CPUs.
fn judge(solo: Solo, cpus: u64) -> TestResult
{
    let calls = CALLS.load(Ordering::Acquire);
    let within = WITHIN.load(Ordering::Acquire);
    let took_us = WINDOW_TOOK_US.load(Ordering::Acquire);
    let steps = WINDOW_STEPS.load(Ordering::Acquire);
    // The steps the spinner would have made alone over the window.
    let alone = u128::from(solo.steps)
        .saturating_mul(u128::from(took_us))
        .checked_div(u128::from(solo.took_us))
        .unwrap_or(0);
    let share_pct = u128::from(steps)
        .saturating_mul(100)
        .checked_div(alone)
        .unwrap_or(0);
    crate::log_args(format_args!(
        "ktest: pinned_reply_passes calls={calls} within={within} slowest_us={} \
         window_us={took_us} spinner_share_pct={share_pct}",
        SLOWEST_US.load(Ordering::Acquire)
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
    if cpus <= crate::UNSCALED_CPUS && within == calls
    {
        return Err("pinned_reply_passes: the caller's turn never ran out: passes refilled it");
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

/// Start the server and the spinner, measure the spinner alone, then start
/// the caller and wait for its window. Returns the bits the wait took and the
/// spinner's solo measurement.
fn run_children(
    ctx: &TestContext,
    home: u32,
    ep: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild; 3],
) -> Result<(u64, Solo), &'static str>
{
    let [server, spinner, caller] = children;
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
    let mut started = false;
    for _ in 0..crate::scaled_polls(START_POLLS)
    {
        if STEPS.load(Ordering::Acquire) != 0
        {
            started = true;
            break;
        }
        let _ = thread_sleep(1);
    }
    if !started
    {
        return Err("pinned_reply_passes: the spinner never ran");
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

/// The spinner's steps over [`SOLO_MS`] alone on its CPU.
fn solo_rate() -> Result<Solo, &'static str>
{
    let elapsed = || {
        system_info(SystemInfoType::ElapsedUs as u64)
            .map_err(|_| "pinned_reply_passes: system_info(ElapsedUs) failed")
    };
    let started_at = elapsed()?;
    let steps_at = STEPS.load(Ordering::Acquire);
    let _ = thread_sleep(SOLO_MS);
    let steps = STEPS.load(Ordering::Acquire).wrapping_sub(steps_at);
    let took_us = elapsed()?.wrapping_sub(started_at);
    if steps == 0
    {
        return Err("pinned_reply_passes: the spinner made no step alone");
    }
    Ok(Solo { steps, took_us })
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

/// The spinner: step until [`STOP`], counting each step, then post
/// [`SPINNER_BIT`].
extern "C" fn spinner_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the spinner.
    let ChildArgs { done, .. } = unsafe { spawn::child_args(arg) };
    let mut x = 1u64;
    while !STOP.load(Ordering::Acquire)
    {
        for _ in 0..STEP_ITERATIONS
        {
            x = core::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
        }
        STEPS.fetch_add(1, Ordering::AcqRel);
    }
    let _ = notification_send(done, SPINNER_BIT);
    thread_exit()
}

/// The caller: call back to back for [`WINDOW_US`], timing each call
/// against [`BOUND_US`] and reading the spinner's steps at the window's
/// ends, then post [`CALLER_BIT`].
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the caller.
    let ChildArgs { done, ep, slot } = unsafe { spawn::child_args(arg) };
    let elapsed = || system_info(SystemInfoType::ElapsedUs as u64).ok();
    let window = (|| {
        let buf = ipc_buffer(slot)?;
        let bound_us = BOUND_US.load(Ordering::Acquire);
        let request = IpcMessage::new(1);
        let started_at = elapsed()?;
        let steps_at = STEPS.load(Ordering::Acquire);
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
        WINDOW_STEPS.store(
            STEPS.load(Ordering::Acquire).wrapping_sub(steps_at),
            Ordering::Release,
        );
        WINDOW_TOOK_US.store(now.wrapping_sub(started_at), Ordering::Release);
        Some(())
    })();
    if window.is_none()
    {
        fail();
    }
    let _ = notification_send(done, CALLER_BIT);
    thread_exit()
}
