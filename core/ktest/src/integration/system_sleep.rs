// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/system_sleep.rs

//! Integration: the machine sleeps and wakes (docs/power-management.md § The Sleep
//! Entry), and a sleep that does not happen leaves it as it was.
//!
//! - [`wakes`]: the machine sleeps until its real-time clock's alarm, once with the
//!   caller on the last CPU, which the sleep stops, and once with it on the boot CPU.
//!   After each wake every CPU runs threads and ends their timed sleeps, each takes
//!   an interrupt where a user-mode write can raise one, the alarm's line is masked
//!   until its binding acknowledges it, the monotonic clock did not count the sleep,
//!   `WokeAtUs` names that clock's value at the sleep, and a thread's vector
//!   registers survive. Before them, where the machine has an operand it ignores, a
//!   sleep with that ends with `NotSupported` and leaves `WokeAtUs`.
//! - [`counters_released`]: a wake releases the boot CPU's user counters, which the
//!   firmware can keep claimed over the sleep (core/kernel/docs/perfmon.md): after as
//!   many sleeps as would use them up otherwise, they configure again.
//! - [`rival_callers`]: two threads that ask for a sleep at once get one attempt each,
//!   and a caller whose thread is deleted in one keeps no later caller out. Each
//!   attempt stops every CPU and is refused at the last check, over a line that owes
//!   an acknowledgement.
//!
//! What a wake proves is bounded by the machine: QEMU's devices and controllers keep
//! their registers over a riscv64 sleep, and are reset by an x86-64 one
//! (docs/power-management.md § What the Tests Prove).

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use pmu::client::Pmu;
use pmu::{PmuEvent, PmuMode};
use syscall::{
    cap_delete, irq_ack, irq_register, irq_route, notification_send, notification_try_wait,
    notification_wait_timeout, system_info, thread_set_affinity, thread_sleep,
};
use syscall_abi::{SyscallError, SystemInfoType};

use super::cpu_stop_restart::{
    AFFINITY_ANY, ChildArgs, ChildPlan, EXIT_POLLS, FAIR_LEVEL, MAX_TARGETS, MISMATCHES,
    Notification, RAN_ON, Targets, current_cpu, ran, ran_bit, reap, start, vector_entry,
};
use crate::arch::sleep;
use crate::spawn::child_args;
use crate::stress::msg_inject_delete_race::{Mapped, inject, map_file, unmap_file};
use crate::{TestContext, TestResult, cpu_sample};

/// Attempts at a sleep. The first alarm's distance, `Alarm::LEAD_MS`, doubles while the
/// alarm comes before the machine sleeps, which refuses the sleep, or so soon after
/// that the sleep is no longer than [`ASLEEP_MS`]; the last is over a minute away.
const ATTEMPTS: u32 = 6;

/// The least time (ms) a sleep lasts that shows whether the monotonic clock counted
/// it: over a second, which is the resolution of the x86-64 alarm's clock.
const ASLEEP_MS: u64 = 1_500;

/// How long a masked line is watched for a signal (ms).
const MASKED_MS: u64 = 50;

/// The operand of a sleep that no firmware sees: the last check refuses first.
const OPERAND: u64 = 0;

/// Children's places on the shared stacks (`cpu_stop_restart::start`).
const VECTOR: usize = 0;
const TICKER: usize = 1;
const CALLERS: usize = 2;

/// The harness thread on one CPU, until it drops.
struct Pinned(u64);

impl Pinned
{
    fn to(ctx: &TestContext, cpu: u32) -> Result<Self, &'static str>
    {
        thread_set_affinity(ctx.thread_cap, cpu)
            .map_err(|_| "system_sleep: pinning the harness thread failed")?;
        let pinned = Self(ctx.thread_cap);
        syscall::thread_yield().map_err(|_| "system_sleep: yield failed")?;
        if current_cpu() == cpu
        {
            Ok(pinned)
        }
        else
        {
            Err("system_sleep: the harness thread did not reach its CPU")
        }
    }
}

impl Drop for Pinned
{
    fn drop(&mut self)
    {
        thread_set_affinity(self.0, AFFINITY_ANY).ok();
    }
}

/// A line routed and bound to a notification, released when this drops.
struct Line
{
    cap: u64,
    raised: Notification,
}

impl Line
{
    /// Line `id` in `mode`, bound. Its binding owes an acknowledgement.
    fn bound(ctx: &TestContext, id: u32, mode: u64) -> Result<Self, &'static str>
    {
        let line = Self {
            raised: Notification::new(ctx)?,
            cap: crate::unit::hw::isolate_irq_id(ctx, id)
                .ok_or("system_sleep: no Interrupt cap covers the line")?,
        };
        irq_route(line.cap, mode)
            .and_then(|()| irq_register(line.cap, line.raised.0, mode))
            .map_err(|_| "system_sleep: routing the line failed")?;
        Ok(line)
    }

    fn acknowledge(&self) -> TestResult
    {
        irq_ack(self.cap).map_err(|_| "system_sleep: irq_ack failed")
    }
}

impl Drop for Line
{
    fn drop(&mut self)
    {
        cap_delete(self.cap).ok();
    }
}

/// The monotonic clock (ms).
fn clock_ms() -> Result<u64, &'static str>
{
    clock_us().map(|us| us / 1000)
}

/// Where the monotonic clock went on after the last sleep (us), 0 for none.
fn woke_at_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::WokeAtUs as u64)
        .map_err(|_| "system_sleep: system_info(WokeAtUs) failed")
}

/// The monotonic clock (us).
fn clock_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "system_sleep: system_info(ElapsedUs) failed")
}

/// The CPUs of the boot.
fn cpu_count() -> Result<u32, &'static str>
{
    system_info(SystemInfoType::CpuCount as u64)
        .ok()
        .and_then(|cpus| u32::try_from(cpus).ok())
        .ok_or("system_sleep: system_info(CpuCount) failed")
}

// ── The wake ─────────────────────────────────────────────────────────────────

/// Sleep until the alarm and check the machine after the wake, from the last CPU and
/// from the boot CPU.
pub fn wakes(ctx: &TestContext) -> TestResult
{
    if !sleep::can_sleep(ctx)
    {
        crate::log("system_sleep_wakes SKIP (the machine offers no sleep)");
        return Ok(());
    }
    let cpus = cpu_count()?;
    if let Some(operand) = sleep::ignored_operand(ctx)
    {
        stays_awake(ctx, cpus, operand)?;
    }
    let last = cpus.saturating_sub(1);
    if last != 0
    {
        wake_once(ctx, last, cpus)?;
    }
    wake_once(ctx, 0, cpus)
}

// ── The counters ─────────────────────────────────────────────────────────────

/// Sleep with the boot CPU's user counters configured, as many times as would use them
/// up if a wake left the configured ones claimed, and configure them again.
pub fn counters_released(ctx: &TestContext) -> TestResult
{
    if !sleep::can_sleep(ctx)
    {
        crate::log("system_sleep_counters_released SKIP (the machine offers no sleep)");
        return Ok(());
    }
    let counters = BootCounters::new(ctx)?;
    if counters.count == 0
    {
        crate::log("system_sleep_counters_released: no counters");
        return Ok(());
    }
    let authority = sleep::authority(ctx).ok_or("system_sleep: ktest holds no authority")?;
    let operand = sleep::wake_operand(ctx)?;
    for _ in 0..counters.sleeps()
    {
        counters.configure()?;
        let alarm = sleep::Alarm::new(ctx)?;
        let line = Line::bound(ctx, sleep::Alarm::LINE, sleep::Alarm::MODE)?;
        line.acknowledge()?;
        sleep_until_alarm(&alarm, &line, authority, operand)?;
        line_after_wake(&alarm, &line)?;
    }
    counters.configure()
}

/// The boot CPU's user counters, configured over the sleeps and released when this
/// drops.
struct BootCounters<'a>
{
    ctx: &'a TestContext,
    pmu: Pmu,
    /// The user counters the CPU has, 0 for none.
    counters: usize,
    /// The events configured: the first `count`, as many as the CPU counts at once.
    events: [PmuEvent; PmuEvent::ALL.len()],
    count: usize,
}

impl<'a> BootCounters<'a>
{
    /// Describe the boot CPU's counters, and find the events it counts at once.
    fn new(ctx: &'a TestContext) -> Result<Self, &'static str>
    {
        let _pinned = Pinned::to(ctx, 0)?;
        let mut boot = Self {
            ctx,
            pmu: Pmu::new(ctx.pmu_control_cap),
            counters: 0,
            events: PmuEvent::ALL,
            count: 0,
        };
        let Ok(info) = boot.pmu.info()
        else
        {
            return Ok(boot);
        };
        boot.counters = usize::from(info.counters);
        let supported = PmuEvent::ALL
            .into_iter()
            .filter(|&event| info.supports(event))
            .take(boot.counters);
        for (place, event) in boot.events.iter_mut().zip(supported)
        {
            *place = event;
            boot.count = boot.count.saturating_add(1);
        }
        // A hart can have a counter that counts only some of its events.
        while boot.count != 0 && boot.program().is_err()
        {
            boot.count = boot.count.saturating_sub(1);
        }
        Ok(boot)
    }

    /// After how many sleeps too few counters are left for the configuration, if each
    /// leaves those of the one before it claimed.
    fn sleeps(&self) -> usize
    {
        self.counters.checked_div(self.count).unwrap_or(0)
    }

    /// Configure the counters, which a configuration before the last sleep held.
    fn configure(&self) -> TestResult
    {
        let _pinned = Pinned::to(self.ctx, 0)?;
        self.program()
            .map_err(|_| "system_sleep: the boot CPU's counters did not configure again")
    }

    /// Configure the counters from the boot CPU. Nothing when `count` is 0.
    fn program(&self) -> Result<(), i64>
    {
        let Some(events) = self.events.get(..self.count).filter(|e| !e.is_empty())
        else
        {
            return Ok(());
        };
        self.pmu.configure(events, PmuMode::User).map(drop)
    }
}

impl Drop for BootCounters<'_>
{
    fn drop(&mut self)
    {
        if self.count != 0
            && let Ok(_pinned) = Pinned::to(self.ctx, 0)
        {
            self.pmu.release().ok();
        }
    }
}

/// A sleep with `operand`, which the machine ignores, ends with `NotSupported` and
/// every CPU running.
fn stays_awake(ctx: &TestContext, cpus: u32, operand: u64) -> TestResult
{
    let authority = sleep::authority(ctx).ok_or("system_sleep: ktest holds no authority")?;
    let woke = woke_at_us()?;
    if syscall::system_sleep(authority, operand) != Err(SyscallError::NotSupported as i64)
    {
        return Err("system_sleep: a sleep the machine ignored did not end with NotSupported");
    }
    if woke_at_us()? != woke
    {
        return Err("system_sleep: a sleep the machine ignored moved the time of the last wake");
    }
    every_cpu_runs(ctx, cpus, &Notification::new(ctx)?)
}

/// One sleep, called on `caller`, and the checks after it.
fn wake_once(ctx: &TestContext, caller: u32, cpus: u32) -> TestResult
{
    let authority = sleep::authority(ctx).ok_or("system_sleep: ktest holds no authority")?;
    let operand = sleep::wake_operand(ctx)?;
    let _pinned = Pinned::to(ctx, caller)?;
    let alarm = sleep::Alarm::new(ctx)?;
    let line = Line::bound(ctx, sleep::Alarm::LINE, sleep::Alarm::MODE)?;
    line.acknowledge()?;

    // One message target for each CPU, as a mint takes the CPUs in turn. None on a
    // wide boot, where they would be many.
    let wanted = usize::try_from(cpus)
        .ok()
        .filter(|&count| count <= MAX_TARGETS && crate::arch::MSG_INJECTABLE)
        .unwrap_or(0);
    let messages = Notification::new(ctx)?;
    let targets = Targets::mint(ctx, wanted, &messages)?;
    if targets.addresses()? != wanted
    {
        return Err("system_sleep: the targets are not one for each CPU");
    }

    let done = Notification::new(ctx)?;
    let loaded = Notification::new(ctx)?;
    let resume = Notification::new(ctx)?;
    MISMATCHES.store(u64::MAX, Ordering::Release);
    let vector = start(
        ctx,
        VECTOR,
        &ChildPlan {
            entry: vector_entry,
            priority: FAIR_LEVEL,
            cpu: last_of(cpus),
            done: &done,
            wait: &resume,
            other: loaded.0,
        },
    )?;
    if !loaded.collect(1)
    {
        return Err("system_sleep: the vector child did not start");
    }

    sleep_until_alarm(&alarm, &line, authority, operand)?;
    line_after_wake(&alarm, &line)?;
    every_cpu_runs(ctx, cpus, &done)?;
    every_target_arrives(ctx, &targets, &messages)?;

    notification_send(resume.0, 1).map_err(|_| "system_sleep: notification_send failed")?;
    if !done.collect(ran_bit(VECTOR))
    {
        return Err("system_sleep: the thread that waited over the sleep did not run");
    }
    if MISMATCHES.load(Ordering::Acquire) != 0
    {
        return Err("system_sleep: vector registers changed over the sleep");
    }
    reap(vector)
}

/// The last CPU of `cpus`.
const fn last_of(cpus: u32) -> u32
{
    cpus.saturating_sub(1)
}

/// Arm the alarm and sleep, until a sleep lasted [`ASLEEP_MS`] by the alarm's clock
/// that the monotonic one did not count.
fn sleep_until_alarm(alarm: &sleep::Alarm, line: &Line, authority: u64, operand: u64)
-> TestResult
{
    let mut held = None;
    let mut lead = sleep::Alarm::LEAD_MS;
    for _ in 0..ATTEMPTS
    {
        let clock = clock_ms()?;
        let asked = clock_us()?;
        if woke_at_us()? >= asked
        {
            return Err("system_sleep: the last wake is not in the past");
        }
        let wall = alarm.now_ms();
        alarm.wake_in(lead);
        match syscall::system_sleep(authority, operand)
        {
            Ok(()) =>
            {
                // The wake is the clock's value at the sleep, so between the call and
                // its return.
                if !(asked..=clock_us()?).contains(&woke_at_us()?)
                {
                    return Err("system_sleep: the time of the last wake is not this sleep's");
                }
                let counted = clock_ms()?
                    .checked_sub(clock)
                    .ok_or("system_sleep: the monotonic clock went back over the sleep")?;
                let uncounted = alarm.ms_since(wall).saturating_sub(counted);
                if uncounted >= ASLEEP_MS
                {
                    return Ok(());
                }
                held = Some(uncounted);
            }
            // The alarm came first.
            Err(error) if error == SyscallError::Interrupted as i64 =>
            {}
            Err(error) =>
            {
                crate::log_args(format_args!("system_sleep: the sleep was refused: {error}"));
                return Err("system_sleep: the machine did not sleep");
            }
        }
        alarm.quiet();
        notification_try_wait(line.raised.0).ok();
        line.acknowledge()?;
        lead = lead.saturating_mul(2);
    }
    let Some(held) = held
    else
    {
        return Err("system_sleep: the alarm came before the machine slept each time");
    };
    crate::log_u64("system_sleep: ms the clock held=", held);
    Err("system_sleep: the monotonic clock counted the sleep")
}

/// The alarm's line after the wake: its receiver is signalled once and no more, though
/// the line is asserted, until the acknowledgement unmasks it; then the line is
/// delivered, now and when it is raised again.
fn line_after_wake(alarm: &sleep::Alarm, line: &Line) -> TestResult
{
    if !line.raised.collect(1)
    {
        return Err("system_sleep: the line's receiver was not signalled after the wake");
    }
    alarm.raise();
    if notification_wait_timeout(line.raised.0, MASKED_MS).is_ok_and(|bits| bits != 0)
    {
        return Err("system_sleep: the line was delivered before its acknowledgement");
    }
    line.acknowledge()?;
    if !line.raised.collect(1)
    {
        return Err("system_sleep: an asserted line was not delivered once unmasked");
    }
    alarm.quiet();
    line.acknowledge()?;
    alarm.raise();
    let arrived = line.raised.collect(1);
    alarm.quiet();
    if !arrived
    {
        return Err("system_sleep: the line was not delivered when raised again");
    }
    line.acknowledge()
}

/// Sleep for some ticks and report.
extern "C" fn ticker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the address `start` published.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    thread_sleep(5).ok();
    ran(&args);
}

/// On each CPU checked, a thread runs and its timed sleep, which the CPU's own timer
/// ends, ends.
fn every_cpu_runs(ctx: &TestContext, cpus: u32, done: &Notification) -> TestResult
{
    for k in 0..cpu_sample::count(cpus)
    {
        let cpu = cpu_sample::checked_cpu(k, cpus)?;
        let ticker = start(
            ctx,
            TICKER,
            &ChildPlan {
                entry: ticker_entry,
                priority: FAIR_LEVEL,
                cpu,
                done,
                wait: done,
                other: done.0,
            },
        )?;
        if !done.collect(ran_bit(TICKER))
        {
            crate::log_u64("system_sleep: CPU=", u64::from(cpu));
            return Err("system_sleep: a CPU did not end a thread's timed sleep");
        }
        reap(ticker)?;
        if RAN_ON
            .get(TICKER)
            .is_none_or(|ran_on| ran_on.load(Ordering::Acquire) != cpu)
        {
            return Err("system_sleep: a pinned thread ran on another CPU");
        }
    }
    Ok(())
}

/// Raise the interrupt of each of `targets`, one for each CPU: each arrives.
fn every_target_arrives(ctx: &TestContext, targets: &Targets, messages: &Notification)
-> TestResult
{
    // Each CPU signalled its sources' receivers once at its start.
    notification_try_wait(messages.0).ok();
    let mut mapped: Option<Mapped> = None;
    let raised = targets
        .caps
        .iter()
        .filter(|&&cap| cap != 0)
        .try_for_each(|&cap| {
            let (address, data) = crate::unit::hw::msg_of(cap)
                .map_err(|_| "system_sleep: a target has no message")?;
            let identity =
                u32::try_from(data).map_err(|_| "system_sleep: message data past 32 bits")?;
            inject(map_file(ctx, &mut mapped, address)?, identity);
            if messages.collect(1)
            {
                Ok(())
            }
            else
            {
                Err("system_sleep: a CPU did not take an interrupt after the wake")
            }
        });
    unmap_file(ctx, &mut mapped);
    raised
}

// ── Rivals ───────────────────────────────────────────────────────────────────

/// Attempts each rival makes, and callers killed.
const ROUNDS: u32 = 2;

/// Attempts that ended with `Interrupted`, as the owed acknowledgement has them.
static ENDED: AtomicU32 = AtomicU32::new(0);
/// Calls that returned neither that nor `InvalidState`.
static STRAY: AtomicU32 = AtomicU32::new(0);
/// Set by a caller about to make its first call.
static CALLING: AtomicBool = AtomicBool::new(false);

/// Ask for a sleep, and again while another's is under way: whether the attempt
/// ended as the owed acknowledgement has it.
fn attempt(authority: u64) -> bool
{
    loop
    {
        match syscall::system_sleep(authority, OPERAND)
        {
            Err(error) if error == SyscallError::InvalidState as i64 =>
            {
                thread_sleep(1).ok();
            }
            result => return result == Err(SyscallError::Interrupted as i64),
        }
    }
}

/// Make [`ROUNDS`] attempts with the authority in `other`.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: as in ticker_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    for _ in 0..ROUNDS
    {
        if attempt(args.other)
        {
            ENDED.fetch_add(1, Ordering::AcqRel);
        }
        else
        {
            STRAY.fetch_add(1, Ordering::AcqRel);
        }
    }
    ran(&args);
}

/// Make attempts until killed. The pause between two is where the thread that kills this
/// one runs, whichever CPU it is on, since each attempt stops every CPU.
extern "C" fn endless_entry(arg: u64) -> !
{
    // SAFETY: as in ticker_entry.
    let args = unsafe { child_args::<ChildArgs>(arg) };
    CALLING.store(true, Ordering::Release);
    loop
    {
        attempt(args.other);
        thread_sleep(1).ok();
    }
}

/// Two callers at once, on the boot CPU and on the last, then callers killed in an
/// attempt; after each, an attempt of the harness thread is made and refused.
pub fn rival_callers(ctx: &TestContext) -> TestResult
{
    if !sleep::looks_at_lines(ctx)
    {
        crate::log("system_sleep_rival_callers SKIP (the kernel has no way to sleep)");
        return Ok(());
    }
    let authority = sleep::authority(ctx).ok_or("system_sleep: ktest holds no authority")?;
    let id = *crate::arch::ROUTABLE_HIGH_IRQ_IDS
        .first()
        .ok_or("system_sleep: no routable id")?;
    // Never acknowledged, so no attempt reaches the entry.
    let _owing = Line::bound(ctx, id, 0)?;
    let last = last_of(cpu_count()?);
    let done = Notification::new(ctx)?;
    let caller = |index: usize, entry, cpu: u32| {
        start(
            ctx,
            index,
            &ChildPlan {
                entry,
                priority: FAIR_LEVEL,
                cpu,
                done: &done,
                wait: &done,
                other: authority,
            },
        )
    };

    ENDED.store(0, Ordering::Release);
    STRAY.store(0, Ordering::Release);
    let first = caller(CALLERS, caller_entry, 0)?;
    let second = caller(CALLERS + 1, caller_entry, last)?;
    if !done.collect(ran_bit(CALLERS) | ran_bit(CALLERS + 1))
    {
        return Err("system_sleep: a rival caller did not return");
    }
    reap(first)?;
    reap(second)?;
    if STRAY.load(Ordering::Acquire) != 0 || ENDED.load(Ordering::Acquire) != 2 * ROUNDS
    {
        return Err("system_sleep: a rival's attempt did not end with Interrupted");
    }

    for round in 0..ROUNDS
    {
        CALLING.store(false, Ordering::Release);
        let cpu = if round % 2 == 0 { last } else { 0 };
        let mut killed = caller(CALLERS, endless_entry, cpu)?;
        let mut polls = crate::scaled_polls(EXIT_POLLS);
        while !CALLING.load(Ordering::Acquire)
        {
            polls = polls
                .checked_sub(1)
                .ok_or("system_sleep: the caller to be killed did not run")?;
            thread_sleep(1).map_err(|_| "system_sleep: thread_sleep failed")?;
        }
        killed
            .delete_thread()
            .and_then(|()| killed.delete_cspace())
            .map_err(|_| "system_sleep: killing a caller failed")?;
        if !attempt(authority)
        {
            return Err("system_sleep: an attempt after a killed caller's was not made");
        }
    }
    Ok(())
}
