// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/lifecycle_storm.rs

//! Stress: drive the thread lifecycle syscalls concurrently from every CPU.
//!
//! One worker per CPU spins and yields, pinned to its CPU. One controller
//! per CPU, pinned to the next CPU, runs [`ROUNDS`] rounds on its worker: a
//! stop, a register read of the settled worker, a priority change, and a
//! start; every [`RECREATE_PERIOD`]th round it also deletes the worker's last
//! Thread capability while the worker runs, then creates, pins and starts a
//! fresh worker. All controllers start from one release flag, so every CPU
//! issues lifecycle calls at once. Every stack guard is unmapped before the
//! first thread starts, and the controllers wait for the flag by yielding, so
//! neither a TLB shootdown nor the sleep path enters the measured storm.
//!
//! The purpose is the scaling of the cell's wall time with the CPU count: a
//! lifecycle path that takes every CPU's scheduler lock serialises the CPUs,
//! so the time the controllers need grows with the CPU count, and the
//! ktest-timing report measures that growth. The cell logs the time of its
//! setup (the guard unmaps and the spawn of every thread), the wall time of
//! the storm, from the release to the last controller's report, and, for each
//! step of the storm, the time the controllers spent in it, summed, and its
//! longest call, so a growth of the cell's time can be placed in its setup,
//! its storm, or one step. The four calls that make a replacement worker (the
//! create, the configure, the pin and the first start) are steps of their own.
//! The kernel design it exercises is core/kernel/docs/scheduling-internals.md
//! § Lock Hierarchy and § `ThreadState` Transitions.
//!
//! Every controller's calls must succeed; a controller that sees an error
//! stops, records the first failing step and its code, and reports done, and
//! the cell fails naming that controller's CPU, step and code.
//!
//! Needs 2 or more CPUs and `SchedControl`; with fewer it logs `SKIP`. Each
//! CPU runs two threads, so a boot of [`MAX_CPUS`] CPUs runs twice as many,
//! past the shared `STRESS_STACKS` cap of 64; the cell carries its own small
//! guarded stacks, as `sleep_list_wide` does, and uses the first
//! [`MAX_CPUS`] CPUs of a larger boot. The round count is the same at every
//! width; the wait for the controllers goes through [`crate::scaled_polls`],
//! which stretches it past [`crate::UNSCALED_CPUS`] CPUs.

use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_thread, cap_delete, system_info, thread_configure, thread_exit, thread_read_regs,
    thread_set_affinity, thread_set_priority, thread_sleep, thread_start, thread_stop,
    thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{GuardedStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::lifecycle_storm";

/// Most CPUs the cell drives; a wider boot uses its first this many.
const MAX_CPUS: usize = 128;

/// Rounds of stop, read, set-priority and start each controller runs.
const ROUNDS: u32 = 16;

/// A controller replaces its worker after every this many rounds.
const RECREATE_PERIOD: u32 = 4;

/// Busy iterations a worker spins between yields.
const SPINS: u32 = 200;

/// The two priorities a controller alternates its worker between, the
/// levels other cells give ordinary threads.
const PRIORITY_LOW: u8 = 5;
const PRIORITY_HIGH: u8 = 11;

/// A worker's creation priority.
const WORKER_PRIORITY: u8 = PRIORITY_LOW;

/// A controller's priority. It and both worker levels are fair-class levels,
/// where a level is a weight, the thread's slice in ticks, and grants no
/// precedence (core/kernel/docs/scheduler.md § Scheduling Classes): what
/// bounds a controller's wait for the CPU it shares with a worker is the fair
/// queue's round-robin, one turn of that queue, not its level.
const CONTROLLER_PRIORITY: u8 = 12;

/// Bound, in 1 ms polls, on the wait for every controller to report done;
/// applied through [`crate::scaled_polls`].
const WAIT_POLLS: u32 = 60_000;

/// Register-file buffer, in bytes, for the settled-worker read.
const REGS_BUF: usize = 512;
const _: () = assert!(REGS_BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// A worker's stack: one page above its guard, for a spin and a yield.
type WorkerStack = GuardedStack<1>;
/// A controller's stack: two pages above its guard, for a register read.
type ControllerStack = GuardedStack<2>;

// Element c is used by worker c, or by controller c, alone; the cell's
// threads are deleted before it returns and stress cells run sequentially.
static mut WORKER_STACKS: [WorkerStack; MAX_CPUS] = [const { WorkerStack::ZERO }; MAX_CPUS];
static mut CONTROLLER_STACKS: [ControllerStack; MAX_CPUS] =
    [const { ControllerStack::ZERO }; MAX_CPUS];

/// The release flag every controller waits on.
static START: AtomicBool = AtomicBool::new(false);
/// Controllers that have reported done.
static DONE: AtomicU32 = AtomicU32::new(0);
/// The harness's memory, address-space, `CSpace` and `SchedControl` handles, which
/// a controller creates its replacement workers from.
static MEMORY: AtomicU64 = AtomicU64::new(0);
static ASPACE: AtomicU64 = AtomicU64::new(0);
static CSPACE: AtomicU64 = AtomicU64::new(0);
static SCHED: AtomicU64 = AtomicU64::new(0);
/// Each CPU's current worker Thread handle (0 for none), for the teardown.
static WORKER_TH: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Each controller's error count.
static ERRORS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Each controller's first failing step (0 for none) and its error code.
static FIRST_STEP: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static FIRST_CODE: [AtomicI64; MAX_CPUS] = [const { AtomicI64::new(0) }; MAX_CPUS];
/// What each step took during the storm, indexed by step.
static STEP_TIMES: [StepTime; STEP_COUNT] = [const { StepTime::new() }; STEP_COUNT];

/// The time every controller spent in one step during the storm.
struct StepTime
{
    /// The microseconds of every call, summed.
    total_us: AtomicU64,
    /// The microseconds of the longest call.
    longest_us: AtomicU64,
}

impl StepTime
{
    const fn new() -> Self
    {
        Self {
            total_us: AtomicU64::new(0),
            longest_us: AtomicU64::new(0),
        }
    }

    /// Forget every call.
    fn reset(&self)
    {
        self.total_us.store(0, Ordering::Release);
        self.longest_us.store(0, Ordering::Release);
    }

    /// Count a call that took `us` microseconds.
    fn add(&self, us: u64)
    {
        self.total_us.fetch_add(us, Ordering::AcqRel);
        self.longest_us.fetch_max(us, Ordering::AcqRel);
    }
}

const STEP_CREATE: u32 = 1;
const STEP_CONFIGURE: u32 = 2;
const STEP_PIN: u32 = 3;
const STEP_FIRST_START: u32 = 4;
const STEP_STOP: u32 = 5;
const STEP_READ_REGS: u32 = 6;
const STEP_SET_PRIORITY: u32 = 7;
const STEP_START: u32 = 8;
const STEP_DELETE: u32 = 9;
/// One more than the highest step.
const STEP_COUNT: usize = 10;

/// The storm's steps whose time the cell logs, with each one's name there.
const TIMED_STEPS: [(u32, &str); 9] = [
    (STEP_STOP, "stop"),
    (STEP_READ_REGS, "read_regs"),
    (STEP_SET_PRIORITY, "set_priority"),
    (STEP_START, "start"),
    (STEP_DELETE, "delete"),
    (STEP_CREATE, "create"),
    (STEP_CONFIGURE, "configure"),
    (STEP_PIN, "pin"),
    (STEP_FIRST_START, "first_start"),
];

/// A failing step and its error code (0 where the helper reports none).
type Failure = (u32, i64);

/// The failure message of `step`.
fn step_message(step: u32) -> &'static str
{
    match step
    {
        STEP_CREATE => "stress::lifecycle_storm: a controller's cap_create_thread failed",
        STEP_CONFIGURE => "stress::lifecycle_storm: a worker's SYS_THREAD_CONFIGURE failed",
        STEP_PIN => "stress::lifecycle_storm: a worker's SYS_THREAD_SET_AFFINITY failed",
        STEP_FIRST_START => "stress::lifecycle_storm: a worker's first SYS_THREAD_START failed",
        STEP_STOP => "stress::lifecycle_storm: a controller's SYS_THREAD_STOP failed",
        STEP_READ_REGS => "stress::lifecycle_storm: a controller's SYS_THREAD_READ_REGS failed",
        STEP_SET_PRIORITY =>
        {
            "stress::lifecycle_storm: a controller's SYS_THREAD_SET_PRIORITY failed"
        }
        STEP_START => "stress::lifecycle_storm: a controller's SYS_THREAD_START failed",
        STEP_DELETE => "stress::lifecycle_storm: a controller's thread delete failed",
        _ => "stress::lifecycle_storm: a controller failed in an unknown step",
    }
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::lifecycle_storm: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("stress::lifecycle_storm SKIP (need 2+ CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("stress::lifecycle_storm SKIP (need SchedControl)");
        return Ok(());
    }
    let n = usize::try_from(cpus).unwrap_or(MAX_CPUS).min(MAX_CPUS);

    START.store(false, Ordering::Release);
    DONE.store(0, Ordering::Release);
    MEMORY.store(ctx.memory_base, Ordering::Release);
    ASPACE.store(ctx.aspace_cap, Ordering::Release);
    CSPACE.store(ctx.cspace_cap, Ordering::Release);
    SCHED.store(ctx.sched_control_cap, Ordering::Release);
    for slot in &WORKER_TH
    {
        slot.store(0, Ordering::Release);
    }
    for slot in ERRORS.iter().chain(&FIRST_STEP)
    {
        slot.store(0, Ordering::Release);
    }
    for slot in &FIRST_CODE
    {
        slot.store(0, Ordering::Release);
    }

    let mut controllers = [0u64; MAX_CPUS];
    let mut created = 0usize;
    let setup_begun = crate::elapsed_us();
    let mut result = spawn_all(n, &mut controllers, &mut created).and_then(|()| {
        // The setup's creates went through the same steps.
        for step in &STEP_TIMES
        {
            step.reset();
        }
        let begun = crate::elapsed_us();
        START.store(true, Ordering::Release);
        await_done(n)?;
        let ended = crate::elapsed_us();
        crate::tally::log_cell_u64(CELL, " setup us=", begun.saturating_sub(setup_begun));
        crate::tally::log_cell_u64(CELL, " wall us=", ended.saturating_sub(begun));
        for (step, name) in TIMED_STEPS
        {
            if let Some(time) = STEP_TIMES.get(step as usize)
            {
                crate::log_args(format_args!(
                    "{CELL} {name} us={} longest_us={}",
                    time.total_us.load(Ordering::Acquire),
                    time.longest_us.load(Ordering::Acquire)
                ));
            }
        }
        Ok(())
    });

    // Controllers first, so none creates a worker after the workers go.
    for &th in controllers.iter().take(created)
    {
        if cap_delete(th).is_err() && result.is_ok()
        {
            result = Err("stress::lifecycle_storm: delete controller failed");
        }
    }
    for slot in WORKER_TH.iter().take(n)
    {
        let th = slot.swap(0, Ordering::AcqRel);
        if th != 0 && cap_delete(th).is_err() && result.is_ok()
        {
            result = Err("stress::lifecycle_storm: delete worker failed");
        }
    }
    result?;

    for (c, ((errors, step), code)) in ERRORS
        .iter()
        .zip(&FIRST_STEP)
        .zip(&FIRST_CODE)
        .enumerate()
        .take(n)
    {
        let count = errors.load(Ordering::Acquire);
        if count != 0
        {
            crate::tally::log_cell_u64(CELL, " controller error cpu=", c as u64);
            crate::tally::log_cell_u64(CELL, " errors=", u64::from(count));
            crate::tally::log_cell_u64(
                CELL,
                " first error code (absolute value)=",
                code.load(Ordering::Acquire).unsigned_abs(),
            );
            return Err(step_message(step.load(Ordering::Acquire)));
        }
    }
    Ok(())
}

/// Unmap the guard page of every stack the cell's threads use, before the
/// first of them starts. A stack's first [`GuardedStack::top`] unmaps its guard,
/// a TLB shootdown to every CPU of the harness's address space; made while
/// earlier workers spin, it would wait on each busy CPU's acknowledgement,
/// which an oversubscribed VM delays for seconds.
fn unmap_guards(n: usize) -> TestResult
{
    for c in 0..n
    {
        // SAFETY: `WORKER_STACKS` is a static array of stacks, reached only through
        // `addr_of!`.
        unsafe { WorkerStack::top_at(core::ptr::addr_of!(WORKER_STACKS), c) }
            .map_err(|_| "stress::lifecycle_storm: worker stack index out of range")?;
        // SAFETY: `CONTROLLER_STACKS` is a static array of stacks, reached only
        // through `addr_of!`.
        unsafe { ControllerStack::top_at(core::ptr::addr_of!(CONTROLLER_STACKS), c) }
            .map_err(|_| "stress::lifecycle_storm: controller stack index out of range")?;
    }
    Ok(())
}

/// Create and start every CPU's worker, then every controller, recording each
/// controller handle as it exists. Every guard is unmapped first
/// ([`unmap_guards`]).
fn spawn_all(n: usize, controllers: &mut [u64; MAX_CPUS], created: &mut usize) -> TestResult
{
    unmap_guards(n)?;
    for c in 0..n
    {
        let cpu = u32::try_from(c).map_err(|_| "stress::lifecycle_storm: cpu index overflow")?;
        create_worker(c, cpu).map_err(|(step, _)| step_message(step))?;
    }
    for c in 0..n
    {
        let next = c
            .saturating_add(1)
            .checked_rem(n)
            .ok_or("stress::lifecycle_storm: cpu count is zero")?;
        let cpu = u32::try_from(next).map_err(|_| "stress::lifecycle_storm: cpu index overflow")?;
        let th = cap_create_thread(
            MEMORY.load(Ordering::Acquire),
            ASPACE.load(Ordering::Acquire),
            CSPACE.load(Ordering::Acquire),
            SCHED.load(Ordering::Acquire),
            CONTROLLER_PRIORITY,
        )
        .map_err(|_| "stress::lifecycle_storm: create controller failed")?;
        *controllers
            .get_mut(c)
            .ok_or("stress::lifecycle_storm: controller index out of range")? = th;
        *created = c.saturating_add(1);
        // SAFETY: `CONTROLLER_STACKS` is a static array of stacks, reached only through
        // `addr_of!`.
        let top = unsafe { ControllerStack::top_at(core::ptr::addr_of!(CONTROLLER_STACKS), c) }
            .map_err(|_| "stress::lifecycle_storm: controller stack index out of range")?;
        // The guard's drop would delete the handle `controllers` holds.
        let guard = ManuallyDrop::new(spawn::SpawnedChild { th, cs: 0 });
        // SAFETY: `top` tops `CONTROLLER_STACKS[c]`, this controller's own stack, on
        // which no other live thread runs.
        unsafe { spawn::configure_and_start_pinned(&guard, controller_entry, top, c as u64, cpu) }
            .map_err(|_| "stress::lifecycle_storm: start controller failed")?;
    }
    Ok(())
}

/// Create a worker thread in the harness's `CSpace`, record its handle in
/// [`WORKER_TH`], and configure, pin to `cpu` and start it on its stack.
/// The earlier worker of slot `c`, if any, is already deleted.
fn create_worker(c: usize, cpu: u32) -> Result<u64, Failure>
{
    let th = timed(STEP_CREATE, || {
        cap_create_thread(
            MEMORY.load(Ordering::Acquire),
            ASPACE.load(Ordering::Acquire),
            CSPACE.load(Ordering::Acquire),
            SCHED.load(Ordering::Acquire),
            WORKER_PRIORITY,
        )
    })?;
    WORKER_TH
        .get(c)
        .ok_or((STEP_CREATE, 0))?
        .store(th, Ordering::Release);
    // SAFETY: `WORKER_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { WorkerStack::top_at(core::ptr::addr_of!(WORKER_STACKS), c) }
        .map_err(|_| (STEP_CONFIGURE, 0))?;
    timed(STEP_CONFIGURE, || {
        // SAFETY: `worker_entry` is an `extern "C" fn(u64) -> !`, and `top` tops
        // `WORKER_STACKS[c]`, this worker's own stack; the slot's earlier worker was
        // deleted, which drained it, before this one starts.
        unsafe { thread_configure(th, worker_entry as *const () as u64, top, 0) }
    })?;
    timed(STEP_PIN, || thread_set_affinity(th, cpu))?;
    timed(STEP_FIRST_START, || thread_start(th))?;
    Ok(th)
}

/// Poll, in 1 ms sleeps and bounded, until every controller has reported done.
fn await_done(n: usize) -> TestResult
{
    let target = u32::try_from(n).unwrap_or(u32::MAX);
    for _ in 0..crate::scaled_polls(WAIT_POLLS)
    {
        if DONE.load(Ordering::Acquire) >= target
        {
            return Ok(());
        }
        let _ = thread_sleep(1);
    }
    Err("stress::lifecycle_storm: the controllers never all reported done")
}

/// Record the first failing step of controller `c`, and count the error.
fn record(c: usize, (step, code): Failure)
{
    if let (Some(errors), Some(first), Some(first_code)) =
        (ERRORS.get(c), FIRST_STEP.get(c), FIRST_CODE.get(c))
    {
        first_code.store(code, Ordering::Release);
        let _ = first.compare_exchange(0, step, Ordering::AcqRel, Ordering::Acquire);
        errors.fetch_add(1, Ordering::AcqRel);
    }
}

/// Run `call`, one call of `step`, counting the microseconds it took in the
/// step's [`STEP_TIMES`]; its error becomes the step's failure.
fn timed<T>(step: u32, call: impl FnOnce() -> Result<T, i64>) -> Result<T, Failure>
{
    let begun = crate::elapsed_us();
    let result = call().map_err(|code| (step, code));
    if let Some(time) = STEP_TIMES.get(step as usize)
    {
        time.add(crate::elapsed_us().saturating_sub(begun));
    }
    result
}

/// Controller `c`'s rounds on its worker, then the stop and delete that end
/// them, each step's time counted in [`STEP_TIMES`]. Stops at the first failing
/// step.
fn drive(c: usize) -> Result<(), Failure>
{
    let cpu = u32::try_from(c).map_err(|_| (STEP_CREATE, 0))?;
    let sched = SCHED.load(Ordering::Acquire);
    let mut th = WORKER_TH
        .get(c)
        .ok_or((STEP_CREATE, 0))?
        .load(Ordering::Acquire);
    let mut regs = [0u8; REGS_BUF];
    for round in 0..ROUNDS
    {
        timed(STEP_STOP, || thread_stop(th))?;
        timed(STEP_READ_REGS, || thread_read_regs(th, &mut regs))?;
        let priority = if round & 1 == 0
        {
            PRIORITY_LOW
        }
        else
        {
            PRIORITY_HIGH
        };
        timed(STEP_SET_PRIORITY, || {
            thread_set_priority(th, priority, sched)
        })?;
        timed(STEP_START, || thread_start(th))?;
        if round.saturating_add(1).checked_rem(RECREATE_PERIOD) == Some(0)
        {
            // The last Thread capability, deleted while the worker runs.
            timed(STEP_DELETE, || cap_delete(th))?;
            WORKER_TH
                .get(c)
                .ok_or((STEP_CREATE, 0))?
                .store(0, Ordering::Release);
            th = create_worker(c, cpu)?;
        }
    }
    timed(STEP_STOP, || thread_stop(th))?;
    timed(STEP_DELETE, || cap_delete(th))?;
    WORKER_TH
        .get(c)
        .ok_or((STEP_CREATE, 0))?
        .store(0, Ordering::Release);
    Ok(())
}

/// Controller: wait for the release flag, run [`drive`], report done.
///
/// The wait yields rather than sleeps, which keeps the sleep path (the
/// `sleep_list_add` and the tick's expiry of the CPU's sleep list) out of the
/// measured storm.
/// The controller and the worker pinned to its CPU are both fair-class, so
/// they take turns on that CPU's fair queue until the release, and the
/// controller sees it within one turn of the worker's short spin.
extern "C" fn controller_entry(arg: u64) -> !
{
    while !START.load(Ordering::Acquire)
    {
        let _ = thread_yield();
    }
    let c = usize::try_from(arg).unwrap_or(0);
    if let Err(failure) = drive(c)
    {
        record(c, failure);
    }
    DONE.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}

/// Worker: a short spin, then a yield, forever.
extern "C" fn worker_entry(_arg: u64) -> !
{
    loop
    {
        for _ in 0..SPINS
        {
            core::hint::spin_loop();
        }
        let _ = thread_yield();
    }
}
