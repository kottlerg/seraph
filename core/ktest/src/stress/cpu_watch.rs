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
//! - [`CpuWatch::settle`] judges a wait whose bound has run out by the time the
//!   host ran the CPUs it depends on, the controller's among them ([`charge`]).
//!   So a wait the kernel never ends, a wake it lost or a thread it left queued,
//!   is charged all of its time and fails, and one whose CPU was held goes on,
//!   to [`HOLD_LIMIT_US`] at the latest. A thread that moves only once a
//!   watcher's wake has made its CPU schedule fails too, the time before the wake
//!   being charged, unless a timer interrupt was overdue there for as much of the
//!   wait as it is past its bound.
//! - [`CpuWatch::report`] logs the readings of a cell that failed.
//!
//! Two readings tell the time the host ran a CPU:
//!
//! - **Its late ticks** (core/kernel/docs/scheduler.md § Late Ticks). A timer
//!   interrupt a period or more past its deadline leaves a record, on a CPU that
//!   runs a thread and on an idle one, whose tick is stopped (§ The Stopped
//!   Tick). A CPU the host holds is past a deadline after a period when it runs
//!   a thread, and after 500 ms at the latest when it idles. So a wait is charged
//!   the time in which no such interrupt was overdue. The whole of a record's
//!   lateness counts: its host part is 0 for a tick that interrupted user mode at
//!   the PC the CPU last resumed at, and in the short loop of a thread that
//!   spins, as the cells' threads do, nearly every tick lands on one
//!   instruction. A CPU's ring keeps 32 records, and the host can make more in
//!   one wait.
//! - **Its ticks:** an idle halt for each that finds nothing to run, a fair tick
//!   for each that finds a fair thread running, as every child is. A CPU the host
//!   does not run takes at most one for each time the host runs it, so a wait
//!   whose late ticks are not all known is charged its ticks alone.
//!
//! A CPU that takes no tick because the kernel keeps interrupts masked reads as
//! a held one: `settle` fails that wait at [`HOLD_LIMIT_US`], and the kernel's
//! hardlockup detector reports it sooner. So does an idle CPU whose timer interrupt
//! the kernel lost: the watcher's wake starts its tick again, which leaves the
//! record of a hold, and a wait which that tick ends can pass.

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

/// The tick period, in microseconds, of a CPU that runs a thread. An idle CPU's
/// tick stops, so its ticks may come far further apart, never closer.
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
/// When the wait being judged began, on the `ElapsedUs` clock: what of a late
/// tick came before it is not the wait's.
static WAIT_FROM_US: AtomicU64 = AtomicU64::new(0);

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
    /// [`overwritten`](Self::overwritten) at the controller's last
    /// [`CpuWatch::mark`], which the controller alone writes and reads.
    marked_overwritten: AtomicU64,
    /// The time of the wait being judged ([`WAIT_FROM_US`]) in which a timer
    /// interrupt of the CPU was overdue, in microseconds, by the late ticks
    /// read. The controller clears it before the first question of a wait.
    late_us: AtomicU64,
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
        marked_overwritten: AtomicU64::new(0),
        late_us: AtomicU64::new(0),
    }
}; WATCHED_CPUS];

impl Reading
{
    /// The ticks the CPU has taken since the controller's last mark.
    fn ticks_since_mark(&self) -> u64
    {
        self.ticks()
            .saturating_sub(self.marked_ticks.load(Ordering::Acquire))
    }

    /// [`late_us`](Self::late_us), or `None` when the CPU's ring has overwritten
    /// a late tick since the controller's last mark.
    fn late_in_wait(&self) -> Option<u64>
    {
        let lost = self.overwritten.load(Ordering::Acquire)
            != self.marked_overwritten.load(Ordering::Acquire);
        (!lost).then(|| self.late_us.load(Ordering::Acquire))
    }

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
                &reading.marked_overwritten,
                &reading.late_us,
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
            reading.marked_overwritten.store(
                reading.overwritten.load(Ordering::Acquire),
                Ordering::Release,
            );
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
        self.judge(on, start_us, bound_us, done)
            .map(|judged| judged.ended)
    }

    /// [`settle`](Self::settle), and what it took.
    fn judge(
        &self,
        on: &[u32],
        start_us: u64,
        bound_us: u64,
        done: impl Fn() -> bool,
    ) -> Result<Judged, &'static str>
    {
        let limit_us = start_us.saturating_add(crate::scaled_bound(HOLD_LIMIT_US));
        let mut ended_us = None;
        // Every watcher has answered the last question and so writes neither.
        WAIT_FROM_US.store(start_us, Ordering::Release);
        for reading in &READINGS
        {
            reading.late_us.store(0, Ordering::Release);
        }
        let mut asks = 0u32;
        loop
        {
            asks = asks.saturating_add(1);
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
            let (charged_us, cpu, ticks, late_us) = (0u32..)
                .zip(&READINGS)
                .filter(|(cpu, _)| *cpu == CONTROLLER_CPU || on.contains(cpu))
                .map(|(cpu, reading)| {
                    let ticks = reading.ticks_since_mark();
                    let late_us = reading.late_in_wait();
                    (charge(lasted_us, ticks, late_us), cpu, ticks, late_us)
                })
                .min()
                .unwrap_or((lasted_us, CONTROLLER_CPU, 0, Some(0)));
            crate::log_args(format_args!(
                "{} wait past its bound: lasted_us={lasted_us} cpu={cpu} ticks={ticks} \
                 late_us={late_us:?} charged_us={charged_us} bound_us={bound_us} ended={} \
                 answered={all_answered}",
                self.cell,
                ended_us.is_some()
            ));
            let failed = !all_answered || charged_us > bound_us || now_us > limit_us;
            if failed || ended_us.is_some()
            {
                return Ok(Judged {
                    ended: !failed,
                    asks,
                    held: late_us != Some(0),
                });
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
/// ticks since the mark, and a timer interrupt was overdue there for `late_us` of
/// the wait, `None` when that is not known (module docs): the time none was
/// overdue, or the ticks, whichever is more, and the ticks alone when the first is
/// not known. A tick is charged a period and a quarter, up to the time the wait
/// lasted. The quarter is for a CPU that runs throughout and takes its ticks
/// somewhat over a period apart, each being armed only once the one before it is
/// taken.
fn charge(lasted_us: u64, ticks: u64, late_us: Option<u64>) -> u64
{
    let by_ticks = lasted_us.min(ticks.saturating_mul(TICK_US.saturating_add(TICK_US / 4)));
    late_us.map_or(by_ticks, |late| {
        by_ticks.max(lasted_us.saturating_sub(late))
    })
}

/// What [`CpuWatch::judge`] made of a wait.
struct Judged
{
    /// Whether the wait ended within its bound.
    ended: bool,
    /// The times it asked the watchers.
    asks: u32,
    /// Whether the CPU that ran least had a timer interrupt overdue in the wait,
    /// or more late ticks than are known.
    held: bool,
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
        let from = due.max(WAIT_FROM_US.load(Ordering::Acquire));
        reading.late_us.fetch_add(
            due.saturating_add(span >> 32).saturating_sub(from),
            Ordering::AcqRel,
        );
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
/// first poll does not; a wait is charged all of its time on a CPU that ran
/// and little of it on one that was held; and one that needs an idle CPU, whose
/// tick is stopped, runs out as soon as it is judged.
pub fn run(ctx: &TestContext) -> TestResult
{
    // By ticks alone: a CPU that ran through 2 s, one that ran a tick in four,
    // one with more ticks than periods, and one that ran only before the wait, for
    // as long as a mark may be old. By late ticks too: a CPU that idled through
    // 2 s, one the host held for all but its first 500 ms, and one that ran a
    // thread and was held for half.
    if charge(2_000_000, 1_700, None) != 2_000_000
        || charge(2_000_000, 500, None) != 625_000
        || charge(1_000, 9, None) != 1_000
        || charge(2_000_000, MARK_AGE_US / TICK_US, None) != 250_000
        || charge(2_000_000, 5, Some(0)) != 2_000_000
        || charge(2_000_000, 2, Some(1_500_000)) != 500_000
        || charge(2_000_000, 1_000, Some(1_000_000)) != 1_250_000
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

/// The waits of [`run`]: one that has ended and two that nothing ends.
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
    if cpus < 2
    {
        return Ok(());
    }
    // Nothing runs on CPU 1 but its watcher, so its tick stops.
    let start_us = elapsed_us()?;
    if await_asleep(start_us.saturating_add(SELF_BOUND_US), || false)
    {
        return Err("stress::cpu_watch: a poll that never holds held");
    }
    let judged = watch.judge(&[1], start_us, SELF_BOUND_US, || false)?;
    if judged.ended
    {
        return Err("stress::cpu_watch: a wait on an idle CPU did not run out");
    }
    if judged.asks > 1 && !judged.held
    {
        return Err("stress::cpu_watch: a wait on an idle CPU was not charged its time");
    }
    Ok(())
}
