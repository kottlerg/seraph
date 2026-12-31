// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/cpu_stop_restart.rs

//! Integration: an application processor stops and starts again
//! (docs/power-management.md § The Sleep Entry), through the debug kernel's
//! `SystemInfoType::CpuStop` query. The sleep entry stops every such CPU with
//! nothing else running; the cells here leave one stopped while others run,
//! which is harder on the kernel, and which only that query can do.
//!
//! - [`refusals`]: the query's errors, and a release kernel's refusal of it.
//! - [`each_cpu`]: on CPU after CPU (`src/cpu_sample.rs`), four threads that
//!   wait on the CPU over its stop run after its restart, in the order their
//!   levels give, and a thread's vector registers survive.
//! - [`others_run_on`]: with one CPU stopped, unmaps end, unpinned threads and
//!   new message targets land on the other CPUs, and no watchdog reports the
//!   stopped CPU; after its restart it holds no translation from before, and an
//!   interrupt source it serves is delivered once.
//! - [`keeps_threads`]: unpinned threads queued on a stopped CPU, enough that a
//!   busy CPU would pull them, stay there and run after its restart.
//! - [`level_line`]: with every application processor stopped, a level-triggered
//!   line is delivered, by the boot CPU; one that the boot CPU has no room for and
//!   that asserts while its CPU is stopped is delivered at the restart, and again
//!   at its next assertion.
//! - [`cycles_under_wakes`]: stops and restarts among threads that wake each
//!   other on every CPU lose no thread.
//!
//! The harness thread is pinned to the boot CPU, which never stops, as the
//! query refuses the caller's own CPU. A cell that fails starts its CPU again
//! before it returns ([`Stopped`]). Skipped below 2 CPUs. A release build
//! registers [`refusals`] alone.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cap_derive_range, cpu_stop, irq_ack,
    irq_msg_alloc, irq_register, irq_route, notification_send, notification_try_wait,
    notification_wait, notification_wait_timeout, system_info, thread_exit, thread_set_affinity,
    thread_sleep,
};
use syscall_abi::{
    CPU_STOP_START, CPU_STOP_STOP, IRQ_MODE_LEVEL, PRIORITY_MAX, RIGHTS_ALL, SyscallError,
    SystemInfoType,
};

use crate::arch::serial::{UART_IRQ, quiet_tx_interrupt, raise_tx_interrupt};
use crate::frame_pool::FrameGuard;
use crate::spawn::{ArgBlock, SpawnedChild, child_args};
use crate::unit::klog;
use crate::{ChildStack, TestContext, TestResult, cpu_sample};

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
pub(super) const AFFINITY_ANY: u32 = u32::MAX;

/// Bound on each wait for a child's report (ms). Applied through
/// [`crate::scaled_bound`].
const REPORT_MS: u64 = 2_000;

/// 1 ms polls a child has to exit after its last report. Applied through
/// [`crate::scaled_polls`].
pub(super) const EXIT_POLLS: u32 = 2_000;

/// Most children alive at once.
const MAX_CHILDREN: usize = 8;

static mut STACKS: [ChildStack; MAX_CHILDREN] = [ChildStack::ZERO; MAX_CHILDREN];

/// A child's argument: its copies of two notifications and of a third capability,
/// and its index.
#[derive(Clone, Copy)]
pub(super) struct ChildArgs
{
    /// Where it reports.
    pub done: u64,
    /// What it waits on.
    pub wait: u64,
    /// A third, as its entry says.
    pub other: u64,
    /// Its index among the cell's children.
    pub index: usize,
}

static ARGS: ArgBlock<ChildArgs, MAX_CHILDREN> = ArgBlock::new(ChildArgs {
    done: 0,
    wait: 0,
    other: 0,
    index: 0,
});

/// The CPU count and the last CPU, when these cells can run: with at least 2 CPUs.
/// Only a debug kernel answers the query, and only a debug build registers the
/// cells that need the answer.
fn cpus_to_stop() -> Result<Option<(u32, u32)>, &'static str>
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "cpu_stop_restart: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("cpu_stop_restart SKIP (needs 2 CPUs)");
        return Ok(None);
    }
    u32::try_from(cpus)
        .map(|cpus| Some((cpus, cpus.saturating_sub(1))))
        .map_err(|_| "cpu_stop_restart: CPU count past u32")
}

/// The CPU the caller runs on.
pub(super) fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64)
        .ok()
        .and_then(|cpu| u32::try_from(cpu).ok())
        .unwrap_or(u32::MAX)
}

/// The harness thread on the boot CPU, until it drops.
struct OnBootCpu(u64);

impl OnBootCpu
{
    fn pin(ctx: &TestContext) -> Result<Self, &'static str>
    {
        thread_set_affinity(ctx.thread_cap, 0)
            .map_err(|_| "cpu_stop_restart: pinning the harness thread failed")?;
        let pinned = Self(ctx.thread_cap);
        syscall::thread_yield().map_err(|_| "cpu_stop_restart: yield failed")?;
        if current_cpu() == 0
        {
            Ok(pinned)
        }
        else
        {
            Err("cpu_stop_restart: the harness thread did not reach the boot CPU")
        }
    }
}

impl Drop for OnBootCpu
{
    fn drop(&mut self)
    {
        thread_set_affinity(self.0, AFFINITY_ANY).ok();
    }
}

/// A CPU this test stopped; it starts again when this drops, unless
/// [`Stopped::restart`] started it.
struct Stopped
{
    cpu: u32,
    sched_cap: u64,
    restarted: bool,
}

impl Stopped
{
    /// Stop `cpu`.
    fn stop(ctx: &TestContext, cpu: u32) -> Result<Self, &'static str>
    {
        let sched_cap = ctx.sched_control_cap;
        cpu_stop(CPU_STOP_STOP, u64::from(cpu), sched_cap)
            .inspect_err(|&error| {
                crate::log_args(format_args!("cpu_stop_restart: stop of CPU {cpu}: {error}"));
            })
            .map_err(|_| "cpu_stop_restart: a stop failed")?;
        Ok(Self {
            cpu,
            sched_cap,
            restarted: false,
        })
    }

    /// Start the CPU again.
    fn restart(mut self) -> TestResult
    {
        self.restarted = true;
        cpu_stop(CPU_STOP_START, u64::from(self.cpu), self.sched_cap)
            .map_err(|_| "cpu_stop_restart: a restart failed")
    }
}

impl Drop for Stopped
{
    fn drop(&mut self)
    {
        if !self.restarted
        {
            cpu_stop(CPU_STOP_START, u64::from(self.cpu), self.sched_cap).ok();
        }
    }
}

/// A notification this test made, deleted when this drops.
pub(super) struct Notification(pub u64);

impl Notification
{
    pub fn new(ctx: &TestContext) -> Result<Self, &'static str>
    {
        cap_create_notification(ctx.memory_base)
            .map(Self)
            .map_err(|_| "cpu_stop_restart: cap_create_notification failed")
    }

    /// Wait until every bit of `bits` was sent, taking what is sent.
    pub fn collect(&self, bits: u64) -> bool
    {
        let mut seen = 0;
        while seen & bits != bits
        {
            match notification_wait_timeout(self.0, crate::scaled_bound(REPORT_MS))
            {
                Ok(0) | Err(_) => return false,
                Ok(sent) => seen |= sent,
            }
        }
        true
    }
}

impl Drop for Notification
{
    fn drop(&mut self)
    {
        cap_delete(self.0).ok();
    }
}

/// What a child is given.
pub(super) struct ChildPlan<'a>
{
    pub entry: extern "C" fn(u64) -> !,
    /// Its level; 0 for the floor.
    pub priority: u8,
    /// Its CPU, or [`AFFINITY_ANY`].
    pub cpu: u32,
    pub done: &'a Notification,
    pub wait: &'a Notification,
    /// A capability of any type.
    pub other: u64,
}

/// Start child `index`, on stack and argument `index`, which no live child uses.
pub(super) fn start(
    ctx: &TestContext,
    index: usize,
    plan: &ChildPlan<'_>,
) -> Result<SpawnedChild, &'static str>
{
    let child = crate::spawn::new_child_at(ctx, ctx.sched_control_cap, plan.priority, 0)?;
    let copy = |cap: u64| {
        cap_copy(cap, child.cs, RIGHTS_ALL).map_err(|_| "cpu_stop_restart: cap_copy failed")
    };
    let args = ChildArgs {
        done: copy(plan.done.0)?,
        wait: copy(plan.wait.0)?,
        other: copy(plan.other)?,
        index,
    };
    if index >= MAX_CHILDREN
    {
        return Err("cpu_stop_restart: child index out of range");
    }
    // SAFETY: `index` is below MAX_CHILDREN, and no live child reads the entry
    // (contract of the callers, which wait for a child's exit before reusing it).
    let arg = unsafe { ARGS.publish(index, args) };
    // SAFETY: `STACKS` is a static array, reached only by address; `index` is in
    // range.
    let stack = unsafe { core::ptr::addr_of!(STACKS).cast::<ChildStack>().add(index) };
    // SAFETY: a static stack of this test.
    let top = unsafe { ChildStack::top(stack) };
    // SAFETY: no other live thread runs on this stack (above). A pin to no CPU
    // is the value that clears one.
    unsafe { crate::spawn::configure_and_start_pinned(&child, plan.entry, top, arg, plan.cpu) }?;
    Ok(child)
}

/// Wait for `child` to exit and delete it, so its stack can be used again.
pub(super) fn reap(mut child: SpawnedChild) -> TestResult
{
    crate::spawn::wait_until_exited(child.th, crate::scaled_polls(EXIT_POLLS))?;
    child
        .delete_thread()
        .and_then(|()| child.delete_cspace())
        .map_err(|_| "cpu_stop_restart: deleting a child failed")
}

// ── Refusals ─────────────────────────────────────────────────────────────────

/// The query refuses what it documents, and leaves the CPU as it was. A release
/// kernel answers no call of it.
pub fn refusals(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "cpu_stop_restart: system_info(CpuCount) failed")?;
    let sched = ctx.sched_control_cap;
    let expect = |word: u64, cpu: u64, cap: u64, error: SyscallError| {
        let got = cpu_stop(word, cpu, cap);
        if got == Err(error as i64)
        {
            return Ok(());
        }
        crate::log_args(format_args!(
            "cpu_stop_restart: word {word} CPU {cpu}: {got:?}, expected {}",
            error as i64
        ));
        Err("cpu_stop_restart: a call was not refused as documented")
    };

    let last = cpus.saturating_sub(1);
    if !cfg!(debug_assertions)
    {
        expect(CPU_STOP_STOP, last, sched, SyscallError::InvalidArgument)?;
        return expect(CPU_STOP_START, last, sched, SyscallError::InvalidArgument);
    }

    for word in [CPU_STOP_STOP, CPU_STOP_START]
    {
        expect(word, 0, sched, SyscallError::InvalidArgument)?;
        expect(word, cpus, sched, SyscallError::InvalidArgument)?;
        expect(word, u64::MAX, sched, SyscallError::InvalidArgument)?;
        expect(word, last, 0, SyscallError::InvalidCapability)?;
        expect(word, last, ctx.memory_base, SyscallError::InvalidCapability)?;
    }
    expect(0, last, sched, SyscallError::InvalidArgument)?;
    expect(3, last, sched, SyscallError::InvalidArgument)?;

    // A band short of the top level, and one short of the floor.
    for offset in [0, 1]
    {
        let narrow = cap_derive_range(sched, RIGHTS_ALL, offset, u64::from(PRIORITY_MAX - 1))
            .map_err(|_| "cpu_stop_restart: narrowing the SchedControl cap failed")?;
        let refused = expect(
            CPU_STOP_STOP,
            last,
            narrow,
            SyscallError::InsufficientRights,
        );
        cap_delete(narrow).ok();
        refused?;
    }

    let Some((_, last)) = cpus_to_stop()?
    else
    {
        return Ok(());
    };
    expect(
        CPU_STOP_START,
        u64::from(last),
        sched,
        SyscallError::InvalidState,
    )?;
    // The caller's own CPU.
    thread_set_affinity(ctx.thread_cap, last)
        .and_then(|()| syscall::thread_yield())
        .map_err(|_| "cpu_stop_restart: pinning the harness thread failed")?;
    let own = expect(
        CPU_STOP_STOP,
        u64::from(last),
        sched,
        SyscallError::InvalidState,
    );
    thread_set_affinity(ctx.thread_cap, AFFINITY_ANY).ok();
    own?;

    let _boot = OnBootCpu::pin(ctx)?;
    let stopped = Stopped::stop(ctx, last)?;
    expect(
        CPU_STOP_STOP,
        u64::from(last),
        sched,
        SyscallError::InvalidState,
    )?;
    stopped.restart()
}

// ── Every CPU: the threads that wait there ───────────────────────────────────

/// Level of the spinner that holds the CPU when it is stopped: an RT level.
const SPINNER_LEVEL: u8 = 26;
/// Level of the RT thread woken to the stopped CPU, above the spinner's.
const WOKEN_RT_LEVEL: u8 = 28;
/// Level of the fair threads.
pub(super) const FAIR_LEVEL: u8 = 10;

/// `done` bit of the spinner when it spins.
const SPINNING: u64 = 1 << 0;
/// `done` bit of the RT thread before it parks.
const RT_PARKS: u64 = 1 << 1;
/// First of the `done` bits of the four children after the restart, by index.
const RAN_SHIFT: usize = 8;
/// Children of [`each_cpu`]'s round.
const WAITERS: usize = 4;
/// All [`WAITERS`] `done` bits.
const ALL_RAN: u64 = ((1 << WAITERS) - 1) << RAN_SHIFT;

/// The `done` bit of child `index`.
pub(super) const fn ran_bit(index: usize) -> u64
{
    1 << RAN_SHIFT << index
}

const VECTOR: usize = 0;
const WOKEN_RT: usize = 1;
const SPINNER: usize = 2;
const QUEUED: usize = 3;

/// How long the stopped CPU's threads are watched for a run (ms).
const WATCH_MS: u64 = 20;

/// Start of the line of a CPU whose hardlockup detector did not arm on a boot
/// whose boot CPU's did (`sched::hardlockup::log_arming`).
const NOT_ARMED: &str = "hardlockup: cpu";

const PATTERN: u64 = 0x5EA1_C0DE_0F0F_A5A5;

/// Passes of the spinner's loop.
static PASSES: AtomicU64 = AtomicU64::new(0);
/// Ends the spinner's loop.
static RELEASE: AtomicBool = AtomicBool::new(false);
/// The place in the order of running the next child takes.
static NEXT_PLACE: AtomicU32 = AtomicU32::new(0);
/// Each child's place.
static PLACE: [AtomicU32; WAITERS] = [const { AtomicU32::new(0) }; WAITERS];
/// The CPU each child ran on after the restart.
pub(super) static RAN_ON: [AtomicU32; MAX_CHILDREN] = [const { AtomicU32::new(0) }; MAX_CHILDREN];
/// Registers of the vector child that did not hold their value.
pub(super) static MISMATCHES: AtomicU64 = AtomicU64::new(0);

/// Record that the child of `args` runs, report it, and exit.
pub(super) fn ran(args: &ChildArgs) -> !
{
    if let Some(place) = PLACE.get(args.index)
    {
        place.store(NEXT_PLACE.fetch_add(1, Ordering::AcqRel), Ordering::Release);
    }
    if let Some(cpu) = RAN_ON.get(args.index)
    {
        cpu.store(current_cpu(), Ordering::Release);
    }
    notification_send(args.done, ran_bit(args.index)).ok();
    thread_exit();
}

/// Fill the vector registers, report on `other`, wait on `wait`, and compare them.
pub(super) extern "C" fn vector_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the address [`start`] published.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    MISMATCHES.store(
        crate::arch::fpu::notification_rendezvous_capture(PATTERN, 1, args.other, args.wait),
        Ordering::Release,
    );
    ran(&args);
}

/// Report, and wait on `wait`.
extern "C" fn woken_rt_entry(arg: u64) -> !
{
    // SAFETY: as in vector_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    notification_send(args.done, RT_PARKS).ok();
    notification_wait(args.wait).ok();
    ran(&args);
}

/// Report, and hold the CPU until [`RELEASE`].
extern "C" fn spinner_entry(arg: u64) -> !
{
    // SAFETY: as in vector_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    notification_send(args.done, SPINNING).ok();
    while !RELEASE.load(Ordering::Acquire)
    {
        PASSES.fetch_add(1, Ordering::AcqRel);
        core::hint::spin_loop();
    }
    ran(&args);
}

/// Run once.
extern "C" fn queued_entry(arg: u64) -> !
{
    // SAFETY: as in vector_entry.
    ran(&unsafe { child_args::<ChildArgs>(arg) });
}

/// On each CPU checked, stop it while an RT thread runs there with a fair one
/// queued behind it, wake two parked threads that are pinned there, one of them
/// of a higher RT level, and start it again. None runs while the CPU is stopped;
/// after the restart all do, the woken RT thread first and the spinner next.
/// The two wakes link their threads to a CPU that stopped, as a wake does that
/// chose the CPU just before its stop. Each CPU arms its hardlockup detector
/// again, where the boot CPU has one.
pub fn each_cpu(ctx: &TestContext) -> TestResult
{
    let Some((cpus, _)) = cpus_to_stop()?
    else
    {
        return Ok(());
    };
    let _boot = OnBootCpu::pin(ctx)?;
    let log = klog::klog_cap(ctx)?;
    let from = klog::next_seq();
    for k in 1..cpu_sample::count(cpus)
    {
        let cpu = cpu_sample::checked_cpu(k, cpus)?;
        let round = waiters_round(ctx, cpu);
        // Whatever the round reached, its spinner ends.
        RELEASE.store(true, Ordering::Release);
        round.inspect_err(|_| crate::log_u64("cpu_stop_restart: CPU=", u64::from(cpu)))?;
    }
    if klog::recorded(log, from, NOT_ARMED)?
    {
        return Err("cpu_stop_restart: a restarted CPU did not arm its hardlockup detector");
    }
    Ok(())
}

/// The round of [`each_cpu`] on `cpu`.
fn waiters_round(ctx: &TestContext, cpu: u32) -> TestResult
{
    PASSES.store(0, Ordering::Release);
    RELEASE.store(false, Ordering::Release);
    NEXT_PLACE.store(0, Ordering::Release);
    MISMATCHES.store(u64::MAX, Ordering::Release);

    let done = Notification::new(ctx)?;
    let loaded = Notification::new(ctx)?;
    let resume_vector = Notification::new(ctx)?;
    let resume_rt = Notification::new(ctx)?;
    let plan = |entry, priority, wait| ChildPlan {
        entry,
        priority,
        cpu,
        done: &done,
        wait,
        other: loaded.0,
    };

    let vector = start(ctx, VECTOR, &plan(vector_entry, FAIR_LEVEL, &resume_vector))?;
    if !loaded.collect(1)
    {
        return Err("cpu_stop_restart: the vector child did not start");
    }
    let woken = start(
        ctx,
        WOKEN_RT,
        &plan(woken_rt_entry, WOKEN_RT_LEVEL, &resume_rt),
    )?;
    if !done.collect(RT_PARKS)
    {
        return Err("cpu_stop_restart: the RT child did not start");
    }
    let spinner = start(ctx, SPINNER, &plan(spinner_entry, SPINNER_LEVEL, &loaded))?;
    if !done.collect(SPINNING)
    {
        return Err("cpu_stop_restart: the spinner did not start");
    }
    let queued = start(ctx, QUEUED, &plan(queued_entry, FAIR_LEVEL, &loaded))?;

    let stopped = Stopped::stop(ctx, cpu)?;
    let passes = PASSES.load(Ordering::Acquire);
    notification_send(resume_vector.0, 1)
        .and_then(|()| notification_send(resume_rt.0, 1))
        .and_then(|()| thread_sleep(WATCH_MS))
        .map_err(|_| "cpu_stop_restart: waking the parked children failed")?;
    if PASSES.load(Ordering::Acquire) != passes || NEXT_PLACE.load(Ordering::Acquire) != 0
    {
        return Err("cpu_stop_restart: a thread ran on a stopped CPU");
    }
    RELEASE.store(true, Ordering::Release);
    stopped.restart()?;

    if !done.collect(ALL_RAN)
    {
        return Err("cpu_stop_restart: a thread that waited did not run after the restart");
    }
    let place = |index: usize| PLACE.get(index).map(|place| place.load(Ordering::Acquire));
    if place(WOKEN_RT) != Some(0) || place(SPINNER) != Some(1)
    {
        return Err("cpu_stop_restart: the RT threads did not run first, by level");
    }
    if RAN_ON
        .iter()
        .take(WAITERS)
        .any(|ran_on| ran_on.load(Ordering::Acquire) != cpu)
    {
        return Err("cpu_stop_restart: a pinned thread ran on another CPU");
    }
    if MISMATCHES.load(Ordering::Acquire) != 0
    {
        return Err("cpu_stop_restart: vector registers changed over the stop");
    }
    [vector, woken, spinner, queued]
        .into_iter()
        .try_for_each(reap)
}

// ── The other CPUs while one is stopped ──────────────────────────────────────

/// Page two CPUs read (crate docs § Scratch VAs).
const TEST_VA: u64 = 0x1_5000_0000;
/// Values of the page's two frames.
const BEFORE: u64 = 0x0BEF_0BEF_0BEF_0BEF;
const AFTER: u64 = 0xAF7E_AF7E_AF7E_AF7E;

/// How long the CPU stays stopped (ms): past the all-idle softlockup threshold
/// (3.5 s) and, up to 255 CPUs, past the heartbeat checks' grace (8 s;
/// core/kernel/docs/scheduling-internals.md § Softlockup Watchdog), by more than
/// a second. A watchdog's dump fails the boot, as in
/// `idle_past_watchdog_threshold`.
const STOPPED_MS: u64 = 9_500;

/// How long each unpinned child runs (µs): several ticks, so the balancer sees
/// it, and all are runnable at once.
const LANDER_US: u64 = 20_000;

/// Most CPUs [`others_run_on`] mints an interrupt target for.
pub(super) const MAX_TARGETS: usize = 16;

/// What the reader last read at [`TEST_VA`].
static READ: AtomicU64 = AtomicU64::new(0);

/// Read [`TEST_VA`] and report.
extern "C" fn reader_entry(arg: u64) -> !
{
    // SAFETY: as in vector_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    // SAFETY: the harness thread maps the page before it starts the reader, and
    // changes it only after the reader reported.
    let value = unsafe { (TEST_VA as *const u64).read_volatile() };
    READ.store(value, Ordering::Release);
    ran(&args);
}

/// Run for [`LANDER_US`], then report the CPU.
extern "C" fn lander_entry(arg: u64) -> !
{
    // SAFETY: as in vector_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    let now = || system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(u64::MAX);
    let end = now().saturating_add(LANDER_US);
    while now() < end
    {
        core::hint::spin_loop();
    }
    ran(&args);
}

/// Start a reader of [`TEST_VA`] pinned to `cpu`, which reports on `done`.
fn start_reader(
    ctx: &TestContext,
    cpu: u32,
    done: &Notification,
) -> Result<SpawnedChild, &'static str>
{
    start(
        ctx,
        0,
        &ChildPlan {
            entry: reader_entry,
            priority: FAIR_LEVEL,
            cpu,
            done,
            wait: done,
            other: done.0,
        },
    )
}

/// The value `reader` read, once it reported on `done`.
fn value_read(reader: SpawnedChild, done: &Notification) -> Result<u64, &'static str>
{
    if !done.collect(ran_bit(0))
    {
        return Err("cpu_stop_restart: the reader did not run");
    }
    reap(reader)?;
    Ok(READ.load(Ordering::Acquire))
}

/// A frame holding `value`, mapped at [`TEST_VA`].
fn mapped(ctx: &TestContext, value: u64) -> Result<FrameGuard, &'static str>
{
    let mut frame =
        FrameGuard::new(ctx.aspace_cap).ok_or("cpu_stop_restart: frame pool exhausted")?;
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), and no
    // reference is formed into the page.
    unsafe { frame.map(TEST_VA) }.map_err(|_| "cpu_stop_restart: mem_map failed")?;
    // SAFETY: mapped writable just above.
    unsafe { (TEST_VA as *mut u64).write_volatile(value) };
    Ok(frame)
}

/// Message targets minted from one authority, deleted when this drops.
pub(super) struct Targets
{
    authority: u64,
    pub caps: [u64; MAX_TARGETS],
}

impl Targets
{
    /// Mint `count` targets, each bound to `notification`.
    pub fn mint(
        ctx: &TestContext,
        count: usize,
        notification: &Notification,
    ) -> Result<Self, &'static str>
    {
        let mut targets = Self {
            authority: crate::unit::hw::msg_authority(ctx)?,
            caps: [0; MAX_TARGETS],
        };
        for cap in targets.caps.iter_mut().take(count)
        {
            *cap = irq_msg_alloc(targets.authority)
                .map_err(|_| "cpu_stop_restart: irq_msg_alloc failed")?;
            irq_register(*cap, notification.0, 0)
                .map_err(|_| "cpu_stop_restart: irq_register failed")?;
        }
        Ok(targets)
    }

    /// How many message addresses the targets have. An address names one CPU.
    pub fn addresses(&self) -> Result<usize, &'static str>
    {
        let mut seen = [0u64; MAX_TARGETS];
        let mut count = 0;
        for &cap in self.caps.iter().filter(|&&cap| cap != 0)
        {
            let (address, _) = crate::unit::hw::msg_of(cap)
                .map_err(|_| "cpu_stop_restart: a target has no message")?;
            if !seen.iter().take(count).any(|&known| known == address)
                && let Some(slot) = seen.get_mut(count)
            {
                *slot = address;
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }
}

impl Drop for Targets
{
    fn drop(&mut self)
    {
        for &cap in self.caps.iter().filter(|&&cap| cap != 0)
        {
            cap_delete(cap).ok();
        }
        cap_delete(self.authority).ok();
    }
}

/// Stop the last CPU for [`STOPPED_MS`] and check what the others do meanwhile
/// and what the CPU does after (module documentation).
pub fn others_run_on(ctx: &TestContext) -> TestResult
{
    let Some((cpus, cpu)) = cpus_to_stop()?
    else
    {
        return Ok(());
    };
    let _boot = OnBootCpu::pin(ctx)?;
    // One target for each CPU: a mint takes the CPUs in turn. None on a wide
    // boot, where they would be many.
    let targets_wanted = usize::try_from(cpus)
        .ok()
        .filter(|&count| count <= MAX_TARGETS)
        .unwrap_or(0);

    let interrupts = Notification::new(ctx)?;
    let targets = Targets::mint(ctx, targets_wanted, &interrupts)?;
    if targets.addresses()? != targets_wanted
    {
        return Err("cpu_stop_restart: the targets are not one for each CPU");
    }

    let page = mapped(ctx, BEFORE)?;
    let read = Notification::new(ctx)?;
    if value_read(start_reader(ctx, cpu, &read)?, &read)? != BEFORE
    {
        return Err("cpu_stop_restart: the CPU read another value before its stop");
    }

    let stopped = Stopped::stop(ctx, cpu)?;
    // The unmap names the CPU that read the page, and ends without it.
    drop(page);
    let _page = mapped(ctx, AFTER)?;
    land_elsewhere(ctx, cpu)?;
    let unbound = Notification::new(ctx)?;
    if targets_wanted != 0
        && Targets::mint(ctx, targets_wanted, &unbound)?.addresses()?
            != targets_wanted.saturating_sub(1)
    {
        return Err("cpu_stop_restart: a target was minted on the stopped CPU");
    }
    // It waits on the stopped CPU, which no watchdog may take for a stall.
    let reader = start_reader(ctx, cpu, &read)?;
    thread_sleep(STOPPED_MS).map_err(|_| "cpu_stop_restart: thread_sleep failed")?;
    if notification_try_wait(interrupts.0) != Err(SyscallError::WouldBlock as i64)
    {
        return Err("cpu_stop_restart: an interrupt came with no source");
    }

    stopped.restart()?;
    // The CPU delivers each source it serves once, for one it may have missed.
    if targets_wanted != 0 && !interrupts.collect(1)
    {
        return Err("cpu_stop_restart: the restarted CPU did not deliver its source");
    }
    if value_read(reader, &read)? != AFTER
    {
        return Err("cpu_stop_restart: the CPU kept a translation over its stop");
    }
    Ok(())
}

/// Run [`MAX_CHILDREN`] unpinned children at once: none lands on `stopped`.
fn land_elsewhere(ctx: &TestContext, stopped: u32) -> TestResult
{
    let done = Notification::new(ctx)?;
    let mut children = [const { SpawnedChild::EMPTY }; MAX_CHILDREN];
    for (index, child) in children.iter_mut().enumerate()
    {
        *child = start(
            ctx,
            index,
            &ChildPlan {
                entry: lander_entry,
                priority: FAIR_LEVEL,
                cpu: AFFINITY_ANY,
                done: &done,
                wait: &done,
                other: done.0,
            },
        )?;
    }
    if !done.collect(((1 << MAX_CHILDREN) - 1) << RAN_SHIFT)
    {
        return Err("cpu_stop_restart: an unpinned thread did not run");
    }
    if RAN_ON
        .iter()
        .any(|cpu| cpu.load(Ordering::Acquire) == stopped)
    {
        return Err("cpu_stop_restart: an unpinned thread ran on the stopped CPU");
    }
    children.into_iter().try_for_each(reap)
}

// ── What a stopped CPU keeps ─────────────────────────────────────────────────

/// Threads [`keeps_threads`] queues: past the load at which a CPU that runs one
/// thread pulls from another (core/kernel/docs/scheduler.md § Load Balancing).
const KEPT: usize = 5;

/// How long the harness thread runs on beside them (µs): many ticks, each of
/// which would pull one.
const KEPT_US: u64 = 50_000;

/// Queue [`KEPT`] threads on the stopped last CPU, free to run on any, and keep
/// the boot CPU busy: none is pulled, and all run after the restart.
pub fn keeps_threads(ctx: &TestContext) -> TestResult
{
    let Some((_, cpu)) = cpus_to_stop()?
    else
    {
        return Ok(());
    };
    let _boot = OnBootCpu::pin(ctx)?;
    let done = Notification::new(ctx)?;
    let stopped = Stopped::stop(ctx, cpu)?;
    let mut children = [const { SpawnedChild::EMPTY }; KEPT];
    for (index, child) in children.iter_mut().enumerate()
    {
        *child = start(
            ctx,
            index,
            &ChildPlan {
                entry: queued_entry,
                priority: FAIR_LEVEL,
                cpu,
                done: &done,
                wait: &done,
                other: done.0,
            },
        )?;
        // Clearing the pin of a queued thread leaves it where it is.
        thread_set_affinity(child.th, AFFINITY_ANY)
            .map_err(|_| "cpu_stop_restart: clearing a pin failed")?;
    }
    let now = || system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(u64::MAX);
    let end = now().saturating_add(KEPT_US);
    while now() < end
    {
        core::hint::spin_loop();
    }
    if notification_try_wait(done.0) != Err(SyscallError::WouldBlock as i64)
    {
        return Err("cpu_stop_restart: a thread left the stopped CPU");
    }
    stopped.restart()?;
    if !done.collect(((1 << KEPT) - 1) << RAN_SHIFT)
    {
        return Err("cpu_stop_restart: a thread the stopped CPU kept did not run");
    }
    children.into_iter().try_for_each(reap)
}

/// How long an assertion of the line has to reach a CPU that runs (ms). Applied
/// through [`crate::scaled_bound`].
const ARRIVAL_MS: u64 = 100;

/// Start of the line the kernel logs when it finds an I/O APIC entry that waits
/// for an EOI no CPU owes (x86-64, `arch::x86_64::ioapic` § Stuck entries).
const STUCK: &str = "ioapic: stuck entry recovered";

/// The UART's line; quiet and released when this drops.
struct UartLine
{
    cap: u64,
    asserted: Notification,
}

impl UartLine
{
    /// The line, not yet routed.
    fn new(ctx: &TestContext) -> Result<Self, &'static str>
    {
        Ok(Self {
            asserted: Notification::new(ctx)?,
            cap: crate::unit::hw::isolate_irq_id(ctx, UART_IRQ)
                .ok_or("cpu_stop_restart: no Interrupt cap covers the UART line")?,
        })
    }

    /// Route the line level-triggered, bind it to its notification and unmask
    /// it.
    fn route(&self) -> TestResult
    {
        irq_route(self.cap, IRQ_MODE_LEVEL)
            .and_then(|()| irq_register(self.cap, self.asserted.0, IRQ_MODE_LEVEL))
            .map_err(|_| "cpu_stop_restart: routing the UART line failed")?;
        self.acknowledge()
    }

    /// Lower the line, and unmask it.
    fn acknowledge(&self) -> TestResult
    {
        quiet_tx_interrupt();
        irq_ack(self.cap).map_err(|_| "cpu_stop_restart: irq_ack failed")
    }

    /// Assert the line over a stop of `cpu`. False when another CPU took the
    /// interrupt; otherwise `cpu` serves the line, and delivered this assertion
    /// at its restart and the next one after.
    fn lost_on(&self, ctx: &TestContext, cpu: u32) -> Result<bool, &'static str>
    {
        let stopped = Stopped::stop(ctx, cpu)?;
        raise_tx_interrupt();
        let elsewhere = notification_wait_timeout(self.asserted.0, crate::scaled_bound(ARRIVAL_MS))
            .is_ok_and(|bits| bits != 0);
        stopped.restart()?;
        if elsewhere
        {
            self.acknowledge()?;
            return Ok(false);
        }
        if !self.asserted.collect(1)
        {
            return Err("cpu_stop_restart: the restarted CPU did not deliver its line");
        }
        let log = klog::klog_cap(ctx)?;
        let from = klog::next_seq();
        self.acknowledge()?;
        raise_tx_interrupt();
        if !self.asserted.collect(1)
        {
            return Err("cpu_stop_restart: the line was not delivered after the restart");
        }
        self.acknowledge()?;
        // A line left waiting for an EOI is delivered too, but only once the
        // kernel has found it so.
        if klog::recorded(log, from, STUCK)?
        {
            return Err("cpu_stop_restart: the restart left the line waiting for an EOI");
        }
        Ok(true)
    }
}

impl Drop for UartLine
{
    fn drop(&mut self)
    {
        quiet_tx_interrupt();
        cap_delete(self.cap).ok();
    }
}

/// Every application processor, stopped; each starts again when this drops.
struct AllStopped([Option<Stopped>; MAX_TARGETS]);

impl AllStopped
{
    /// Stop every CPU but the boot CPU, of the `cpus`, at most
    /// [`MAX_TARGETS`].
    fn stop(ctx: &TestContext, cpus: u32) -> Result<Self, &'static str>
    {
        let mut all = Self([const { None }; MAX_TARGETS]);
        for (stopped, cpu) in all.0.iter_mut().zip(1..cpus)
        {
            *stopped = Some(Stopped::stop(ctx, cpu)?);
        }
        Ok(all)
    }

    /// Start them all again.
    fn restart(mut self) -> TestResult
    {
        self.0
            .iter_mut()
            .filter_map(Option::take)
            .try_for_each(Stopped::restart)
    }
}

/// Message targets that take every free slot of the boot CPU, deleted when this
/// drops.
struct BootCpuFull(u64);

impl BootCpuFull
{
    /// Mint them while every other CPU is stopped, since a mint takes the CPUs
    /// that are online.
    fn fill(ctx: &TestContext, cpus: u32) -> Result<Self, &'static str>
    {
        let full = Self(crate::unit::hw::msg_authority(ctx)?);
        let stopped = AllStopped::stop(ctx, cpus)?;
        crate::unit::hw::mint_until_exhausted(ctx, full.0)?;
        stopped.restart()?;
        Ok(full)
    }
}

impl Drop for BootCpuFull
{
    fn drop(&mut self)
    {
        // More targets than one revoke covers.
        syscall::cap_revoke_all(self.0).ok();
        cap_delete(self.0).ok();
    }
}

/// A level-triggered line and the stops of CPUs. A line goes to the boot CPU
/// while that has room, so with every other CPU stopped, as before a sleep, its
/// assertion arrives. With the boot CPU's slots taken ([`BootCpuFull`]) the line
/// goes to an application processor, and one that asserts while that CPU is
/// stopped is delivered at its restart ([`UartLine::lost_on`]). No call names
/// the CPU, so each is stopped in turn until the interrupt reaches no other.
/// Skipped on a wide boot, where the search would be long.
pub fn level_line(ctx: &TestContext) -> TestResult
{
    let Some((cpus, _)) = cpus_to_stop()?
    else
    {
        return Ok(());
    };
    if usize::try_from(cpus).map_or(true, |count| count > MAX_TARGETS)
    {
        crate::log("cpu_stop_level_line SKIP (more than 16 CPUs)");
        return Ok(());
    }
    if !crate::serial::is_ready()
    {
        return Err("cpu_stop_restart: UART not initialised");
    }
    let _boot = OnBootCpu::pin(ctx)?;

    let line = UartLine::new(ctx)?;
    line.route()?;
    let stopped = AllStopped::stop(ctx, cpus)?;
    raise_tx_interrupt();
    if !line.asserted.collect(1)
    {
        return Err("cpu_stop_restart: the boot CPU did not deliver a line routed with room there");
    }
    line.acknowledge()?;
    stopped.restart()?;
    drop(line);

    // Made before the mints, which can fill the `CSpace`.
    let line = UartLine::new(ctx)?;
    let _full = BootCpuFull::fill(ctx, cpus)?;
    line.route()?;
    for cpu in 1..cpus
    {
        if line.lost_on(ctx, cpu)?
        {
            return Ok(());
        }
    }
    Err("cpu_stop_restart: the line reached another CPU at every stop")
}

// ── Stops among wakes ────────────────────────────────────────────────────────

/// Stops and restarts of [`cycles_under_wakes`].
const CYCLES: u32 = 40;
/// Pairs of threads that wake each other.
const PAIRS: usize = MAX_CHILDREN / 2;
/// Turns each pair takes after the last restart.
const TURNS_AFTER: u64 = 100;

/// Ends the pairs.
static QUIT: AtomicBool = AtomicBool::new(false);
/// Turns each pair took.
static TURNS: [AtomicU64; PAIRS] = [const { AtomicU64::new(0) }; PAIRS];

/// Wait on `wait`, count a turn of the pair, wake the other on `other`.
extern "C" fn pair_entry(arg: u64) -> !
{
    // SAFETY: as in vector_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    while notification_wait(args.wait).is_ok()
    {
        if let Some(turns) = TURNS.get(args.index / 2)
        {
            turns.fetch_add(1, Ordering::AcqRel);
        }
        // Read before the send: a thread that leaves then sends after the flag was
        // set, so its partner, woken by that, reads it set and leaves too.
        let quit = QUIT.load(Ordering::Acquire);
        notification_send(args.other, 1).ok();
        if quit
        {
            break;
        }
    }
    thread_exit();
}

/// Stop and start CPU after CPU while [`PAIRS`] unpinned pairs wake each other,
/// so that wakes, pulls and pushes meet a stop at every step. A thread caught on
/// a stopped CPU waits for its restart; after the last one every pair goes on.
pub fn cycles_under_wakes(ctx: &TestContext) -> TestResult
{
    let Some((_, last)) = cpus_to_stop()?
    else
    {
        return Ok(());
    };
    let _boot = OnBootCpu::pin(ctx)?;
    QUIT.store(false, Ordering::Release);
    let notifications = [
        Notification::new(ctx)?,
        Notification::new(ctx)?,
        Notification::new(ctx)?,
        Notification::new(ctx)?,
        Notification::new(ctx)?,
        Notification::new(ctx)?,
        Notification::new(ctx)?,
        Notification::new(ctx)?,
    ];
    let mut children = [const { SpawnedChild::EMPTY }; MAX_CHILDREN];
    for (index, child) in children.iter_mut().enumerate()
    {
        let (Some(wait), Some(other)) = (notifications.get(index), notifications.get(index ^ 1))
        else
        {
            return Err("cpu_stop_restart: pair index out of range");
        };
        *child = start(
            ctx,
            index,
            &ChildPlan {
                entry: pair_entry,
                // One pair of the four is RT.
                priority: if index < 2 { SPINNER_LEVEL } else { FAIR_LEVEL },
                cpu: AFFINITY_ANY,
                done: wait,
                wait,
                other: other.0,
            },
        )?;
    }
    let kick = || {
        for first in notifications.iter().step_by(2)
        {
            notification_send(first.0, 1).ok();
        }
    };
    kick();

    let cycled = (0..CYCLES).try_for_each(|cycle| {
        Stopped::stop(ctx, cycle.checked_rem(last).unwrap_or(0).saturating_add(1))?.restart()
    });
    let went_on = cycled.and_then(|()| pairs_go_on());
    QUIT.store(true, Ordering::Release);
    kick();
    went_on?;
    children.into_iter().try_for_each(reap)
}

/// Whether every pair takes [`TURNS_AFTER`] more turns.
fn pairs_go_on() -> TestResult
{
    for turns in &TURNS
    {
        let goal = turns.load(Ordering::Acquire).saturating_add(TURNS_AFTER);
        let mut polls = crate::scaled_polls(EXIT_POLLS);
        while turns.load(Ordering::Acquire) < goal
        {
            polls = polls
                .checked_sub(1)
                .ok_or("cpu_stop_restart: a pair stood still after the restarts")?;
            thread_sleep(1).map_err(|_| "cpu_stop_restart: thread_sleep failed")?;
        }
    }
    Ok(())
}
