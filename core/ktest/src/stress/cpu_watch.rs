// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/cpu_watch.rs

//! Tell a CPU the host did not run from one the kernel left with nothing done.
//!
//! A child that does not run in time looks the same to its controller whether
//! the host held its CPU or the kernel left it unscheduled. A [`CpuWatch`]
//! keeps a thread waiting on each of CPUs 0 to 2 that the machine has, from
//! before the cell's rounds. Asked, each reads what its CPU did since: its idle
//! halts, its fair ticks and its late ticks. Until it is asked a watcher takes
//! no time on its CPU, so the rounds run as without it.
//!
//! - [`CpuWatch::settle`] judges a wait whose bound has run out by the ticks
//!   the CPUs it depends on, the controller's among them, have taken. A CPU the
//!   host runs takes one every [`TICK_US`], as an idle halt when it finds
//!   nothing to run and as a fair tick when it runs a fair thread, as every
//!   child is; a CPU the host does not run takes at most one for each time the
//!   host runs it. So a wait the kernel never ends, a wake it lost or a thread
//!   it left queued, is charged all of its time and fails, and one whose CPU was
//!   held goes on, to [`HOLD_LIMIT_US`] at the latest. A thread that moves only
//!   once a watcher's wake has made its CPU schedule fails too: the ticks before
//!   the wake are charged.
//! - [`CpuWatch::report`] logs the readings of a cell that failed.
//!
//! The host part of a late tick (core/kernel/docs/scheduler.md § Late Ticks) is
//! logged and decides nothing. It is 0 for a tick that interrupted user mode at
//! the PC the CPU last resumed at, and in the short loop of a thread that spins,
//! as the cells' threads do, nearly every tick lands on one instruction.
//!
//! A CPU that takes no tick because the kernel keeps interrupts masked reads as
//! a held one: `settle` fails that wait at [`HOLD_LIMIT_US`], and the kernel's
//! hardlockup detector reports it sooner.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    RIGHTS_ALL, cap_copy, cap_create_notification, cap_delete, late_ticks, notification_send,
    notification_wait, system_info, thread_exit, thread_set_affinity, thread_sleep,
};
use syscall_abi::{LATE_TICKS_LOST, LATE_TICKS_NEXT, LATE_TICKS_SPAN, SystemInfoType};

use super::elapsed_us;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// CPUs watched: 0 to 2, those the cells that use a watch pin their threads to.
const WATCHED_CPUS: usize = 3;

/// Watcher `n` runs on `STRESS_STACKS[WATCH_STACK + n]`, the last ones: a cell
/// with a watch uses the ones below.
const WATCH_STACK: usize = super::MAX_STRESS_THREADS - WATCHED_CPUS;

/// Bound on the watchers' answers to a report, in microseconds, through
/// [`crate::scaled_bound`].
const WATCH_WAIT_US: u64 = 2_000_000;

/// How long past its start a wait may last, whatever the host took of it, in
/// microseconds, through [`crate::scaled_bound`].
const HOLD_LIMIT_US: u64 = 60_000_000;

/// The CPU of the controller, which every cell with a watch pins itself to: each
/// wait needs it, to act for the thread waited for and to see the wait end.
const CONTROLLER_CPU: u32 = 0;

/// Oldest mark a wait's ticks may count from at a round's start, in
/// microseconds. The ticks since the mark are charged to the wait as well, a
/// period and a quarter each, so this stays far under the bounds on the waits.
const MARK_AGE_US: u64 = 200_000;

/// The timer's period, in microseconds: every CPU's, idle ones included.
const TICK_US: u64 = 1000;

/// Late ticks a reading keeps: as many as a CPU's ring holds.
const LATE_TICKS: usize = 32;

/// Most late ticks one answer reads, so a CPU that is late at every tick
/// still ends it.
const LATE_TICKS_PER_ANSWER: usize = 2 * LATE_TICKS;

/// The questions the controller has asked since the watch started.
static ASKED: AtomicU32 = AtomicU32::new(0);
/// The watchers that have taken their marks.
static WATCHING: AtomicU32 = AtomicU32::new(0);

/// What a watcher read of its CPU since its mark, for the controller: a child
/// has no log of its own. Every other field is written before `answered`
/// is set to the question it answers, and read once it is.
struct Reading
{
    /// The last question answered, as [`ASKED`] counts them.
    answered: AtomicU32,
    /// When the watcher marked the CPU's counts, and when it last ran once
    /// asked, on the `ElapsedUs` clock.
    marked_us: AtomicU64,
    woke_us: AtomicU64,
    /// The CPU's idle halts and fair ticks between the two.
    halts: AtomicU64,
    fair_ticks: AtomicU64,
    /// The sum of the two at the controller's last [`CpuWatch::mark`], which the
    /// controller alone writes and reads.
    marked_ticks: AtomicU64,
    /// Late ticks between the two: how many were read, the words of
    /// `LATE_TICKS_NEXT` and `LATE_TICKS_SPAN` of the last [`LATE_TICKS`] of
    /// them (number `n` at `n % LATE_TICKS`), and how many the ring overwrote.
    late_count: AtomicU64,
    late: [[AtomicU64; 2]; LATE_TICKS],
    overwritten: AtomicU64,
}
static READINGS: [Reading; WATCHED_CPUS] = [const {
    Reading {
        answered: AtomicU32::new(0),
        marked_us: AtomicU64::new(0),
        woke_us: AtomicU64::new(0),
        halts: AtomicU64::new(0),
        fair_ticks: AtomicU64::new(0),
        marked_ticks: AtomicU64::new(0),
        late_count: AtomicU64::new(0),
        late: [const { [const { AtomicU64::new(0) }; 2] }; LATE_TICKS],
        overwritten: AtomicU64::new(0),
    }
}; WATCHED_CPUS];

impl Reading
{
    /// The ticks the CPU has taken since the watch began: its idle halts, of
    /// which an interrupt other than the tick's can add one, and its fair ticks.
    fn ticks(&self) -> u64
    {
        self.halts
            .load(Ordering::Acquire)
            .saturating_add(self.fair_ticks.load(Ordering::Acquire))
    }

    /// The late ticks kept, oldest first: due time, lateness and host part, in
    /// microseconds.
    fn late_ticks(&self) -> impl Iterator<Item = (u64, u64, u64)>
    {
        let count = usize::try_from(self.late_count.load(Ordering::Acquire)).unwrap_or(0);
        let oldest = count.saturating_sub(LATE_TICKS);
        self.late
            .iter()
            .cycle()
            .skip(oldest % LATE_TICKS)
            .take(count.min(LATE_TICKS))
            .map(|[due, span]| {
                let span = span.load(Ordering::Acquire);
                (
                    due.load(Ordering::Acquire),
                    span >> 32,
                    span & u64::from(u32::MAX),
                )
            })
    }
}

/// A watcher's argument.
#[derive(Clone, Copy)]
struct WatchArgs
{
    /// The notification that asks, in the watcher's `CSpace`.
    wake: u64,
    /// The CPU it is pinned to.
    cpu: u32,
}
static WATCH_ARGS: spawn::ArgBlock<WatchArgs, WATCHED_CPUS> =
    spawn::ArgBlock::new(WatchArgs { wake: 0, cpu: 0 });

/// One watcher. Dropping it deletes both.
struct Watcher
{
    /// The notification that asks; 0 when there is none.
    wake: u64,
    /// The thread; its drop ends it.
    child: spawn::SpawnedChild,
}

impl Drop for Watcher
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        let _ = cap_delete(self.wake);
    }
}

/// When each watcher was asked, on the `ElapsedUs` clock; `None` for a CPU
/// with none.
type AskedAt = [Option<u64>; WATCHED_CPUS];

/// The watchers of one cell, by CPU; `None` past the machine's last CPU. One
/// exists at a time, as cells run one at a time.
pub struct CpuWatch
{
    /// The cell's log name.
    cell: &'static str,
    /// When the last [`mark`](Self::mark) began, on the `ElapsedUs` clock.
    mark_us: AtomicU64,
    watchers: [Option<Watcher>; WATCHED_CPUS],
}

impl CpuWatch
{
    /// Start a watcher on each watched CPU of the machine's `cpus`, and wait
    /// until each has taken its marks and so waits, or is about to.
    pub fn start(ctx: &TestContext, cell: &'static str, cpus: u64) -> Result<Self, &'static str>
    {
        ASKED.store(0, Ordering::Release);
        WATCHING.store(0, Ordering::Release);
        let mut watch = Self {
            cell,
            mark_us: AtomicU64::new(0),
            watchers: [const { None }; WATCHED_CPUS],
        };
        let mut started = 0u32;
        for (((slot, held), reading), cpu) in watch
            .watchers
            .iter_mut()
            .enumerate()
            .zip(&READINGS)
            .zip(0u32..)
        {
            if u64::from(cpu) >= cpus
            {
                break;
            }
            for word in [
                &reading.halts,
                &reading.fair_ticks,
                &reading.marked_ticks,
                &reading.late_count,
                &reading.overwritten,
            ]
            {
                word.store(0, Ordering::Release);
            }
            reading.answered.store(0, Ordering::Release);
            let wake = cap_create_notification(ctx.memory_base)
                .map_err(|_| "cpu_watch: create a watcher's notification failed")?;
            // Held from here, so every return deletes both.
            let watcher = held.insert(Watcher {
                wake,
                child: spawn::SpawnedChild::EMPTY,
            });
            watcher.child =
                spawn::new_child(ctx).map_err(|_| "cpu_watch: spawn a watcher failed")?;
            let wake = cap_copy(wake, watcher.child.cs, RIGHTS_ALL)
                .map_err(|_| "cpu_watch: cap_copy a watcher's notification failed")?;
            // SAFETY: `slot` is below `WATCHED_CPUS`, and its last watcher was
            // deleted with the last `CpuWatch`.
            let arg = unsafe { WATCH_ARGS.publish(slot, WatchArgs { wake, cpu }) };
            let index = WATCH_STACK.saturating_add(slot);
            // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
            let stack =
                unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), index) }?;
            // SAFETY: the stack is this watcher's own `ChildStack` (`WATCH_STACK`),
            // on which no other live thread runs (`ChildStack`'s rule).
            unsafe {
                spawn::configure_and_start_pinned(&watcher.child, watch_entry, stack, arg, cpu)
            }
            .map_err(|_| "cpu_watch: start a watcher failed")?;
            started = started.saturating_add(1);
        }
        let limit_us = elapsed_us()?.saturating_add(crate::scaled_bound(HOLD_LIMIT_US));
        if !await_asleep(limit_us, || WATCHING.load(Ordering::Acquire) == started)
        {
            return Err("cpu_watch: a watcher never took its marks");
        }
        watch.mark()?;
        Ok(watch)
    }

    /// Begin the count of the ticks a wait is charged by
    /// ([`settle`](Self::settle)) again once it began more than [`MARK_AGE_US`]
    /// ago. A wait is charged the ticks between here and its start as well, so a
    /// cell calls this at each round's start and after a wait that slept.
    pub fn refresh(&self) -> TestResult
    {
        let age_us = elapsed_us()?.saturating_sub(self.mark_us.load(Ordering::Acquire));
        if age_us > MARK_AGE_US
        {
            self.mark()?;
        }
        Ok(())
    }

    /// Begin the count of the ticks a wait is charged by. A thread is woken on
    /// each CPU for it.
    fn mark(&self) -> TestResult
    {
        let mark_us = elapsed_us()?;
        self.mark_us.store(mark_us, Ordering::Release);
        let asked = self.ask();
        let limit_us = mark_us.saturating_add(crate::scaled_bound(HOLD_LIMIT_US));
        if !await_asleep(limit_us, || answered(&asked))
        {
            return Err("cpu_watch: a CPU ran no woken thread");
        }
        for reading in &READINGS
        {
            reading
                .marked_ticks
                .store(reading.ticks(), Ordering::Release);
        }
        Ok(())
    }

    /// Poll `done`, which depends on the CPUs `on`, as [`super::await_within`]
    /// does, for `bound_us` microseconds of the time those CPUs ran
    /// ([`settle`](Self::settle)). Returns whether it held in time.
    pub fn await_within(
        &self,
        on: &[u32],
        bound_us: u64,
        done: impl Fn() -> bool,
    ) -> Result<bool, &'static str>
    {
        let start_us = elapsed_us()?;
        if super::await_within(bound_us, &done)?
        {
            return Ok(true);
        }
        self.settle(on, start_us, bound_us, done)
    }

    /// Judge a wait for `done` that began at `start_us`, after the last
    /// [`mark`](Self::mark), and has lasted longer than `bound_us`: go on
    /// waiting, asleep between polls, until the wait has ended or has been charged
    /// more than `bound_us` ([`charge`]) for each of the CPUs `on` that `done`
    /// depends on, and for the controller's, [`CONTROLLER_CPU`], which each wait
    /// does. Returns whether it ended before that. A CPU that has not
    /// answered by [`HOLD_LIMIT_US`] fails it.
    pub fn settle(
        &self,
        on: &[u32],
        start_us: u64,
        bound_us: u64,
        done: impl Fn() -> bool,
    ) -> Result<bool, &'static str>
    {
        let limit_us = start_us.saturating_add(crate::scaled_bound(HOLD_LIMIT_US));
        let mut ended_us = None;
        loop
        {
            let asked = self.ask();
            // The end is noted as it is seen, so that the wait for the answers
            // is not charged to it.
            let all_answered = await_asleep(limit_us, || {
                if ended_us.is_none() && done()
                {
                    ended_us = elapsed_us().ok();
                }
                answered(&asked)
            });
            let now_us = match ended_us
            {
                Some(us) => us,
                None => elapsed_us()?,
            };
            let lasted_us = now_us.saturating_sub(start_us);
            // The CPU that ran least, since the wait needs them all.
            let ticks = (0u32..)
                .zip(&READINGS)
                .filter(|(cpu, _)| *cpu == CONTROLLER_CPU || on.contains(cpu))
                .map(|(_, reading)| {
                    reading
                        .ticks()
                        .saturating_sub(reading.marked_ticks.load(Ordering::Acquire))
                })
                .min()
                .unwrap_or(u64::MAX);
            let charged_us = charge(lasted_us, ticks);
            crate::log_args(format_args!(
                "{} wait past its bound: lasted_us={lasted_us} ticks={ticks} \
                 charged_us={charged_us} bound_us={bound_us} ended={} answered={all_answered}",
                self.cell,
                ended_us.is_some()
            ));
            if !all_answered || charged_us > bound_us || now_us > limit_us
            {
                return Ok(false);
            }
            if ended_us.is_some()
            {
                return Ok(true);
            }
            // Until what is left of the bound has passed.
            let next_us = now_us
                .saturating_add(bound_us.saturating_sub(charged_us))
                .saturating_add(TICK_US)
                .min(limit_us);
            await_asleep(next_us, &done);
        }
    }

    /// Ask every watcher; returns when each was asked. Asked again only once
    /// all have answered, except by a report after a failure, whose readings
    /// are logged and decide nothing.
    fn ask(&self) -> AskedAt
    {
        ASKED.fetch_add(1, Ordering::AcqRel);
        self.watchers.each_ref().map(|watcher| {
            let watcher = watcher.as_ref()?;
            let now = elapsed_us().ok()?;
            notification_send(watcher.wake, 1).ok().map(|()| now)
        })
    }

    /// Ask every watcher and log what each read. Every step is best-effort and
    /// bounded: the cell has its error already.
    pub fn report(&self)
    {
        let asked = self.ask();
        let from_us = elapsed_us().unwrap_or(0);
        let limit_us = from_us.saturating_add(crate::scaled_bound(WATCH_WAIT_US));
        await_asleep(limit_us, || answered(&asked));
        for ((asked_us, reading), cpu) in asked.iter().zip(&READINGS).zip(0u32..)
        {
            let Some(asked_us) = *asked_us
            else
            {
                continue;
            };
            if has_answered(reading)
            {
                self.log_reading(cpu, asked_us, reading);
            }
            else
            {
                crate::log_args(format_args!(
                    "{} cpu={cpu} ran no woken thread within {} us",
                    self.cell,
                    elapsed_us().unwrap_or(0).saturating_sub(asked_us)
                ));
            }
        }
    }

    /// Log one CPU's reading, asked for at `asked_us`.
    fn log_reading(&self, cpu: u32, asked_us: u64, reading: &Reading)
    {
        let cell = self.cell;
        let get = |word: &AtomicU64| word.load(Ordering::Acquire);
        let woke_us = get(&reading.woke_us);
        crate::log_args(format_args!(
            "{cell} cpu={cpu} woke_after_us={} over_us={} halts={} fair_ticks={}",
            woke_us.saturating_sub(asked_us),
            woke_us.saturating_sub(get(&reading.marked_us)),
            get(&reading.halts),
            get(&reading.fair_ticks)
        ));
        for (due, late, host) in reading.late_ticks()
        {
            crate::log_args(format_args!(
                "{cell} cpu={cpu} late tick due_us={due} late_us={late} host_us={host}"
            ));
        }
        crate::log_args(format_args!(
            "{cell} cpu={cpu} late ticks read={} overwritten={}",
            get(&reading.late_count),
            get(&reading.overwritten)
        ));
    }
}

/// Whether `reading` answers the last question.
fn has_answered(reading: &Reading) -> bool
{
    reading.answered.load(Ordering::Acquire) == ASKED.load(Ordering::Acquire)
}

/// Whether every watcher asked has answered.
fn answered(asked: &AskedAt) -> bool
{
    asked
        .iter()
        .zip(&READINGS)
        .all(|(asked, reading)| asked.is_none() || has_answered(reading))
}

/// What a wait that lasted `lasted_us` is charged when its CPU took `ticks`
/// ticks since the mark: a period and a quarter each, at most the time it
/// lasted. The quarter is for a CPU that runs throughout and takes its ticks
/// somewhat over a period apart, each being armed only once the one before it is
/// taken.
fn charge(lasted_us: u64, ticks: u64) -> u64
{
    lasted_us.min(ticks.saturating_mul(TICK_US.saturating_add(TICK_US / 4)))
}

/// Poll `done` every millisecond until it holds, at most until `until_us` on
/// the `ElapsedUs` clock, asleep in between: the controller outranks the
/// watcher on its own CPU, which runs only while it sleeps. Returns whether
/// `done` held in time; a clock read that fails ends the wait.
fn await_asleep(until_us: u64, mut done: impl FnMut() -> bool) -> bool
{
    while !done()
    {
        if elapsed_us().map_or(true, |now| now > until_us)
        {
            return done();
        }
        let _ = thread_sleep(1);
    }
    true
}

/// Watcher: mark this CPU's idle halts, fair ticks and late ticks (a thread
/// reads each only since its own first call on the CPU), then answer in its
/// [`READINGS`] entry each time it is asked.
extern "C" fn watch_entry(arg: u64) -> !
{
    // SAFETY: `arg` is this watcher's entry, published before its start and
    // rewritten only once it is deleted.
    let WatchArgs { wake, cpu } = unsafe { spawn::child_args(arg) };
    // Each first call sets its mark and answers `InvalidState`.
    let _ = system_info(SystemInfoType::IdleHalts as u64);
    let _ = system_info(SystemInfoType::FairTicks as u64);
    let _ = late_ticks(LATE_TICKS_NEXT);
    if let Some(reading) = usize::try_from(cpu).ok().and_then(|n| READINGS.get(n))
    {
        reading
            .marked_us
            .store(elapsed_us().unwrap_or(0), Ordering::Release);
        WATCHING.fetch_add(1, Ordering::AcqRel);
        // A refused wait is the notification's delete, which ends the watch.
        while notification_wait(wake).is_ok()
        {
            answer(reading);
        }
    }
    thread_exit()
}

/// Add what this CPU counted since the last answer to `reading`.
fn answer(reading: &Reading)
{
    let question = ASKED.load(Ordering::Acquire);
    reading
        .woke_us
        .store(elapsed_us().unwrap_or(0), Ordering::Release);
    // Each count is since the thread's previous call.
    for (total, of) in [
        (&reading.halts, SystemInfoType::IdleHalts),
        (&reading.fair_ticks, SystemInfoType::FairTicks),
    ]
    {
        total.fetch_add(system_info(of as u64).unwrap_or(0), Ordering::AcqRel);
    }
    for _ in 0..LATE_TICKS_PER_ANSWER
    {
        let due = late_ticks(LATE_TICKS_NEXT).unwrap_or(0);
        if due == 0
        {
            break;
        }
        // Refused only when the ring has overwritten the record since.
        let Ok(span) = late_ticks(LATE_TICKS_SPAN)
        else
        {
            continue;
        };
        let number = reading.late_count.load(Ordering::Relaxed);
        let slot = usize::try_from(number).unwrap_or(0) % LATE_TICKS;
        if let Some([due_word, span_word]) = reading.late.get(slot)
        {
            due_word.store(due, Ordering::Release);
            span_word.store(span, Ordering::Release);
        }
        reading
            .late_count
            .store(number.saturating_add(1), Ordering::Release);
    }
    reading.overwritten.store(
        late_ticks(LATE_TICKS_LOST).unwrap_or(u64::MAX),
        Ordering::Release,
    );
    reading.answered.store(question, Ordering::Release);
}

/// Bound of the wait [`run`] lets run out, in microseconds.
const SELF_BOUND_US: u64 = 50_000;

/// The watch's own case: a wait nothing ends runs out, so no cell that waits
/// through a watch has become one that cannot fail; a wait that has ended by its
/// first poll does not; and a wait is charged all of its time on a CPU that ran
/// and little of it on one that was held.
pub fn run(ctx: &TestContext) -> TestResult
{
    // A CPU that ran through 2 s, one that ran a tick in four, one with more
    // ticks than periods, and one that ran only before the wait, for as long as
    // a mark may be old.
    if charge(2_000_000, 1_700) != 2_000_000
        || charge(2_000_000, 500) != 625_000
        || charge(1_000, 9) != 1_000
        || charge(2_000_000, MARK_AGE_US / TICK_US) != 250_000
    {
        return Err("stress::cpu_watch: a wait was charged wrongly");
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::cpu_watch: pin controller failed")?;
    let result = waits(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::cpu_watch: restore controller affinity failed");
    result?;
    restore
}

/// The waits of [`run`]: one that has ended and one that nothing ends.
fn waits(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::cpu_watch: system_info(CpuCount) failed")?;
    let watch = CpuWatch::start(ctx, "stress::cpu_watch", cpus)?;
    if !watch.await_within(&[0], SELF_BOUND_US, || true)?
    {
        return Err("stress::cpu_watch: a wait that had ended ran out");
    }
    if watch.await_within(&[0], SELF_BOUND_US, || false)?
    {
        return Err("stress::cpu_watch: a wait nothing ended did not run out");
    }
    Ok(())
}
