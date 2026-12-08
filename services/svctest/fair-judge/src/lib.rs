// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/lib.rs

//! The judgement of the `fair_load` phase's calls under a load, as pure
//! host-tested logic: which calls the host's holds of the CPUs account for,
//! whether every other call is within its bound, and whether too few calls are
//! left to judge, with the cause of the shortfall. The phase
//! (`services/svctest/src/phases/fair_load.rs`) measures; this crate decides.
//!
//! The host holds are read from the kernel's late-tick record of each CPU
//! (core/kernel/docs/scheduler.md § Late Ticks). Each record is a tick that
//! entered a tick period or more past its deadline, and the part of that
//! lateness the record shows was the host's ([`LateTick`]). That part is a
//! span in which the host held the CPU, and it holds no time the guest ran
//! with interrupts masked. A call is excused only by the host time of one CPU
//! inside it: a call past its bound that one CPU's host time inside it brings
//! within the bound is left out of the judgement, and any other call stays,
//! however much a hold overlaps it. Holds of different CPUs are never added,
//! so the holds of many CPUs, each held a little, excuse no more than the
//! longest of them. A timed call under a witness runs wholly on the probe's
//! CPU and is excused only by that CPU's holds ([`judge_timed`]). A logd call
//! waits on the probe's CPU and on the CPUs logd serves it on, which the phase
//! cannot see, so it is excused by the CPU that held the most host time
//! inside it ([`judge_calls`]). A call that guest work delayed past its bound
//! therefore fails, unless one CPU's host holds inside it are as long as its
//! excess; a hold that long of a CPU the call did not wait on is the one way
//! the host excuses guest delay.
//!
//! The calls left out are bounded: at most one in the rules'
//! `left_out_share` of the calls made, so a pass cannot rest on the few
//! calls the holds spared. Past that share the judgement is
//! [`CallVerdict::TooManyLeftOut`], which another run of the load can make up,
//! as it makes up a shortfall the host holds caused.
//!
//! The calls of several runs of one load are judged together, so that a phase
//! whose run the host holds can run the load again and judge the calls of
//! every run. Too few calls are a shortfall of the kernel's only when the probe
//! made too few, judged or left out, over the rules' `ran_for` outside host
//! holds (the window less the host time of the CPU that held the most of it),
//! summed over the runs. Calls it made that the holds excused are the host's
//! shortfall, which another run makes up.

use std::time::Duration;

/// A span of time: its start, as an offset from an origin its owner shares
/// with the spans it is compared with, and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span
{
    pub at: Duration,
    pub took: Duration,
}

impl Span
{
    /// The span's end.
    #[must_use]
    pub fn end(self) -> Duration
    {
        self.at.saturating_add(self.took)
    }

    /// Whether the two spans share a moment.
    #[must_use]
    pub fn overlaps(self, other: Span) -> bool
    {
        self.at <= other.end() && other.at <= self.end()
    }

    /// The length of the part of this span inside `window`.
    #[must_use]
    pub fn within(self, window: Span) -> Duration
    {
        self.end()
            .min(window.end())
            .saturating_sub(self.at.max(window.at))
    }
}

/// One record of a CPU's late-tick record, as `SYS_SYSTEM_INFO(LateTicks)`
/// returns it: the tick fell due at `deadline_us` on the kernel's
/// `ElapsedUs` clock, the clock `std::time::Instant` reads, and entered
/// `late_us` after that. The last `host_us` of that lateness were the host's,
/// and the rest the guest's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LateTick
{
    pub deadline_us: u64,
    pub late_us: u64,
    pub host_us: u64,
}

impl LateTick
{
    /// The record of the tick due at `deadline_us`, `LATE_TICKS_NEXT`'s answer,
    /// whose lateness and host part are `span`, `LATE_TICKS_SPAN`'s answer
    /// `(late_us << 32) | host_us`. A host part past the lateness, which the
    /// kernel never returns, is cut to the lateness.
    #[must_use]
    pub fn from_words(deadline_us: u64, span: u64) -> LateTick
    {
        let late_us = span >> 32;
        LateTick {
            deadline_us,
            late_us,
            host_us: (span & u64::from(u32::MAX)).min(late_us),
        }
    }

    /// The guest's part of the lateness.
    #[must_use]
    pub fn guest_us(self) -> u64
    {
        self.late_us.saturating_sub(self.host_us)
    }

    /// The host's hold of the CPU this record shows, as a span from
    /// `origin_us` on the same clock: the last `host_us` before the tick
    /// entered. `None` when the host held none of the lateness, or the hold
    /// ended by `origin_us`. A hold that began before `origin_us` starts at it.
    #[must_use]
    pub fn host_hold(self, origin_us: u64) -> Option<Span>
    {
        let end = self.deadline_us.saturating_add(self.late_us);
        let from = end.saturating_sub(self.host_us).max(origin_us);
        (end > from).then(|| Span {
            at: Duration::from_micros(from.saturating_sub(origin_us)),
            took: Duration::from_micros(end.saturating_sub(from)),
        })
    }
}

/// The time `holds` cover inside `window`, each moment counted once however
/// many holds cover it. The holds may come from several CPUs, in any order.
#[must_use]
pub fn host_within(holds: &[Span], window: Span) -> Duration
{
    let mut sorted = holds.to_vec();
    sorted.sort_unstable_by_key(|hold| hold.at);
    let mut covered = Duration::ZERO;
    let mut reached = window.at;
    for hold in sorted
    {
        let from = hold.at.max(reached);
        let to = hold.end().min(window.end());
        if to > from
        {
            covered = covered.saturating_add(to.saturating_sub(from));
            reached = to;
        }
    }
    covered
}

/// The most host time any one CPU's holds cover inside `window`: `holds`
/// holds each CPU's holds, and the host time of different CPUs is never
/// added.
#[must_use]
pub fn longest_host_within(holds: &[Vec<Span>], window: Span) -> Duration
{
    holds
        .iter()
        .map(|cpu| host_within(cpu, window))
        .max()
        .unwrap_or_default()
}

/// Whether `host`, host time inside `call`, excuses it past `bound`: it is
/// past `bound`, and `host` brings it within `bound`.
#[must_use]
pub fn excused(call: Span, host: Duration, bound: Duration) -> bool
{
    call.took > bound && call.took.saturating_sub(host) <= bound
}

/// The rules of a judgement of calls.
#[derive(Clone, Copy, Debug)]
pub struct CallRules
{
    /// The bound every call the host holds do not excuse is within.
    pub bound: Duration,
    /// The calls the judgement is taken over at least, those the holds
    /// excused left out.
    pub min_calls: usize,
    /// The time outside host holds in which a probe the kernel runs makes
    /// `min_calls` with room to spare. Fewer calls made, judged or left out,
    /// over at least this much are the kernel's shortfall. Fewer over less,
    /// or enough made of which the holds excused too many, are the host's,
    /// which another run of the load can make up.
    pub ran_for: Duration,
    /// The share, as a divisor, of the calls made that the holds may excuse:
    /// more than one in this many excused is [`CallVerdict::TooManyLeftOut`].
    pub left_out_share: usize,
}

/// One run of a load: the probe's calls, the host holds of each CPU over the
/// run, one list per CPU, and the probe's window, as spans from one origin of
/// the run's own.
#[derive(Clone, Copy, Debug)]
pub struct Run<'a>
{
    pub calls: &'a [Span],
    pub holds: &'a [Vec<Span>],
    pub window: Span,
}

/// What a shortfall of calls is put down to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shortfall
{
    /// The host holds left the probe less than the rules' `ran_for` to run,
    /// which one window of the phase gives with no hold, or excused calls the
    /// probe made: another run of the load can make up the calls.
    HostHolds,
    /// The probe made too few calls, judged or left out, over at least
    /// `ran_for` outside the holds: the kernel ran it too little.
    Kernel,
}

/// A judgement's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallVerdict
{
    /// The slowest of the `judged` calls is within the bound or past it.
    Judged
    {
        slowest: Duration,
        judged: usize,
        within: bool,
    },
    /// Fewer than the minimum of calls are left once the holds' excused calls
    /// are out; `host` is the host time of the CPU that held the most of each
    /// run's window, and `ran` the rest of the window, summed over the runs.
    TooFew
    {
        judged: usize,
        ran: Duration,
        host: Duration,
        cause: Shortfall,
    },
    /// Enough calls are judged, but the holds excused more than one in the
    /// rules' `left_out_share` of the `made` calls.
    TooManyLeftOut
    {
        judged: usize,
        left_out: usize,
        made: usize,
    },
}

/// Judge every call of `runs` against `rules.bound`, the calls that the host
/// time of one CPU of their run inside them excuses ([`excused`],
/// [`longest_host_within`]) left out.
///
/// With fewer than `rules.min_calls` left, the shortfall is the kernel's when
/// the runs made fewer than that many calls, judged or left out, and their
/// windows, each less the longest host time one CPU held inside it, add up to
/// `rules.ran_for` or more.
/// It is the host's otherwise. With enough left but more than one in
/// `rules.left_out_share` of the calls made left out, the judgement is
/// [`CallVerdict::TooManyLeftOut`].
#[must_use]
pub fn judge_calls(runs: &[Run<'_>], rules: &CallRules) -> CallVerdict
{
    let judged: Vec<Duration> = runs
        .iter()
        .flat_map(|run| {
            run.calls
                .iter()
                .filter(|call| {
                    !excused(**call, longest_host_within(run.holds, **call), rules.bound)
                })
                .map(|call| call.took)
        })
        .collect();
    let made = runs
        .iter()
        .map(|run| run.calls.len())
        .fold(0, usize::saturating_add);
    if judged.len() < rules.min_calls
    {
        let (ran, host) = runs
            .iter()
            .fold((Duration::ZERO, Duration::ZERO), |(ran, host), run| {
                let held = longest_host_within(run.holds, run.window);
                (
                    ran.saturating_add(run.window.took.saturating_sub(held)),
                    host.saturating_add(held),
                )
            });
        let cause = if made < rules.min_calls && ran >= rules.ran_for
        {
            Shortfall::Kernel
        }
        else
        {
            Shortfall::HostHolds
        };
        return CallVerdict::TooFew {
            judged: judged.len(),
            ran,
            host,
            cause,
        };
    }
    let left_out = made.saturating_sub(judged.len());
    if left_out.saturating_mul(rules.left_out_share) > made
    {
        return CallVerdict::TooManyLeftOut {
            judged: judged.len(),
            left_out,
            made,
        };
    }
    let slowest = quantile(&judged, 100);
    CallVerdict::Judged {
        slowest,
        judged: judged.len(),
        within: slowest <= rules.bound,
    }
}

/// The witness's rate over a probe's window: the steps the spinners pinned
/// beside the probe took over the window, and the window's length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate
{
    pub steps: u64,
    pub over: Duration,
}

impl Rate
{
    /// The steps the witness takes at this rate over `took`.
    #[must_use]
    pub fn steps_over(self, took: Duration) -> u64
    {
        let scaled = u128::from(self.steps).saturating_mul(took.as_micros());
        let steps = scaled.checked_div(self.over.as_micros()).unwrap_or(scaled);
        u64::try_from(steps).unwrap_or(u64::MAX)
    }

    /// The time the witness takes `steps` in at this rate: the spinner time
    /// a call held over which the witness advanced that many. Saturates at
    /// [`Duration::MAX`], which a rate of no step gives any step.
    #[must_use]
    pub fn time_of(self, steps: u64) -> Duration
    {
        let scaled = u128::from(steps).saturating_mul(self.over.as_nanos());
        scaled
            .checked_div(u128::from(self.steps))
            .map_or(Duration::MAX, |nanos| {
                u64::try_from(nanos).map_or(Duration::MAX, Duration::from_nanos)
            })
    }
}

/// A timed call made under a witness: its start, from the origin of the
/// host holds it is judged with, its length, and the witness's steps over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessedCall
{
    pub at: Duration,
    pub took: Duration,
    pub advanced: u64,
}

impl WitnessedCall
{
    /// The call as a span.
    #[must_use]
    pub fn span(self) -> Span
    {
        Span {
            at: self.at,
            took: self.took,
        }
    }
}

/// What delayed a call past the rules' `slow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlowCause
{
    /// The witness advanced over the call: the kernel ran a spinner while the
    /// call waited.
    KernelMiss,
    /// The witness advanced too little, and the host holds of the probe's CPU
    /// inside the call bring it within the rules' `slow`: the host stopped
    /// the CPU.
    HostStall,
    /// The witness advanced too little, and the host holds of the probe's CPU
    /// do not account for the call: the CPU ran neither the spinners nor the
    /// call, held by the kernel, by strict-priority work, or by a host hold
    /// the record does not show. Judged by its length.
    GuestStall,
}

/// A call past the rules' `slow` and what the witness and the host holds
/// say of it: the steps its length gives at the window's rate, the spinner
/// time its steps give, the host time inside it, and its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlowCall
{
    pub took: Duration,
    pub advanced: u64,
    pub expected: u64,
    pub held: Duration,
    pub host: Duration,
    pub cause: SlowCause,
}

/// The rules of a judgement of timed calls under a witness.
#[derive(Clone, Copy, Debug)]
pub struct TimedRules
{
    /// The bound nine calls in ten are within; a call past it is classed by
    /// the witness and the host holds of the probe's CPU.
    pub slow: Duration,
    /// The share, as a divisor, of a slow call's expected steps at or above
    /// which the call is a kernel miss.
    pub miss_share: u64,
    /// The spinner time a kernel miss holds at most: the turns of the
    /// spinners beside the probe that may fall due while a call waits.
    pub held: Duration,
    /// The bound on the median call.
    pub median: Duration,
    /// The host stalls the judgement tolerates.
    pub stalls_max: usize,
}

/// A judgement's outcome, its checks made in the order of the failures below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimedVerdict
{
    /// Every check held over the `judged` calls.
    Within
    {
        judged: usize,
        p90: Duration,
        median: Duration,
    },
    /// The witness took no step over the window, so it classes no call.
    WitnessStill,
    /// More slow calls than the rules' `stalls_max` were host stalls.
    TooManyStalls
    {
        stalls: usize
    },
    /// Every call was a host stall, or none was made.
    NoneJudged,
    /// The p90 of the judged calls is past the rules' `slow`.
    P90Past
    {
        p90: Duration
    },
    /// The kernel miss that held the most spinner time held more than the
    /// rules' `held`.
    HeldPast
    {
        took: Duration, held: Duration
    },
    /// The median of the judged calls is past the rules' `median`.
    MedianPast
    {
        median: Duration
    },
}

/// The CPU spinner `n` of a load is pinned to, with `beside` of them pinned
/// beside the probe on `probe_cpu`, the last CPU: the first `beside` to
/// `probe_cpu`, and the rest in turn to the CPUs below it, or to `probe_cpu`
/// too on a machine of one CPU.
#[must_use]
pub fn spinner_cpu(n: u64, beside: u64, probe_cpu: u32) -> u32
{
    if n < beside || probe_cpu == 0
    {
        return probe_cpu;
    }
    let below = n
        .saturating_sub(beside)
        .checked_rem(u64::from(probe_cpu))
        .unwrap_or(0);
    u32::try_from(below).unwrap_or(probe_cpu)
}

/// The spinners of a load of `threads` that [`spinner_cpu`] pins to
/// `probe_cpu`, with `beside` of them pinned beside the probe: the spinners
/// at the probe CPU's tail, which are the witness.
#[must_use]
pub fn spinners_beside(threads: u64, beside: u64, probe_cpu: u32) -> u64
{
    (0..threads)
        .filter(|&n| spinner_cpu(n, beside, probe_cpu) == probe_cpu)
        .fold(0, |count, _| count.saturating_add(1))
}

/// The spinner time a call the kernel delayed holds at most with `spinners`
/// at the probe CPU's tail, each of a turn of `slice`: the D term of
/// core/kernel/docs/scheduler.md § Service Call Latency, one turn of each
/// thread queued at the tail when the call's pass was made, and a quarter more
/// for the rate a call's steps are read at, the window's average, which host
/// stalls in the window lower, so that a step reads as more time than a
/// spinner took for it.
#[must_use]
pub fn held_bound(spinners: u64, slice: Duration) -> Duration
{
    let turns = slice.saturating_mul(u32::try_from(spinners).unwrap_or(u32::MAX));
    turns.saturating_add(turns.checked_div(4).unwrap_or_default())
}

/// Class `call`, past the rules' `slow`: a kernel miss when the witness's
/// steps over it are at least one in the rules' `miss_share` of the steps
/// `rate` gives its length; otherwise a host stall when the host time of
/// `holds`, the host holds of the probe's CPU, inside it excuses it past
/// `slow` ([`excused`]), and a guest stall when it does not.
#[must_use]
pub fn classify(call: WitnessedCall, rate: Rate, holds: &[Span], rules: &TimedRules) -> SlowCall
{
    let expected = rate.steps_over(call.took);
    let host = host_within(holds, call.span());
    let cause = if call.advanced.saturating_mul(rules.miss_share) >= expected
    {
        SlowCause::KernelMiss
    }
    else if excused(call.span(), host, rules.slow)
    {
        SlowCause::HostStall
    }
    else
    {
        SlowCause::GuestStall
    };
    SlowCall {
        took: call.took,
        advanced: call.advanced,
        expected,
        held: rate.time_of(call.advanced),
        host,
        cause,
    }
}

/// The calls of `calls` past the rules' `slow`, each classed against
/// `holds`, the host holds of the probe's CPU.
pub fn slow_calls<'a>(
    calls: &'a [WitnessedCall],
    rate: Rate,
    holds: &'a [Span],
    rules: &TimedRules,
) -> impl Iterator<Item = SlowCall> + 'a
{
    let rules = *rules;
    calls
        .iter()
        .filter(move |call| call.took > rules.slow)
        .map(move |&call| classify(call, rate, holds, &rules))
}

/// Judge timed calls under a witness of `rate`, `holds` the host holds of
/// the probe's CPU: the host stalls left out, the rest are judged, nine in
/// ten within the rules' `slow`, each kernel miss holding at most the rules'
/// `held` of spinner time, and their median within the rules' `median`.
///
/// A kernel miss is judged by the spinner time it held, not by its length:
/// the kernel's share of a call's wait is the spinners' turns it ran ahead of
/// the call, and a host hold that lengthens the same call adds no step. A
/// guest stall is judged by its length.
#[must_use]
pub fn judge_timed(
    calls: &[WitnessedCall],
    rate: Rate,
    holds: &[Span],
    rules: &TimedRules,
) -> TimedVerdict
{
    if rate.steps == 0
    {
        return TimedVerdict::WitnessStill;
    }
    let mut stalls = 0usize;
    let mut most_held: Option<SlowCall> = None;
    for call in slow_calls(calls, rate, holds, rules)
    {
        match call.cause
        {
            SlowCause::HostStall => stalls = stalls.saturating_add(1),
            SlowCause::GuestStall => (),
            SlowCause::KernelMiss =>
            {
                if most_held.is_none_or(|most| call.held > most.held)
                {
                    most_held = Some(call);
                }
            }
        }
    }
    if stalls > rules.stalls_max
    {
        return TimedVerdict::TooManyStalls { stalls };
    }
    let judged: Vec<Duration> = calls
        .iter()
        .filter(|call| {
            call.took <= rules.slow
                || classify(**call, rate, holds, rules).cause != SlowCause::HostStall
        })
        .map(|call| call.took)
        .collect();
    if judged.is_empty()
    {
        return TimedVerdict::NoneJudged;
    }
    let p90 = quantile(&judged, 90);
    if p90 > rules.slow
    {
        return TimedVerdict::P90Past { p90 };
    }
    if let Some(most) = most_held
        && most.held > rules.held
    {
        return TimedVerdict::HeldPast {
            took: most.took,
            held: most.held,
        };
    }
    let median = quantile(&judged, 50);
    if median > rules.median
    {
        return TimedVerdict::MedianPast { median };
    }
    TimedVerdict::Within {
        judged: judged.len(),
        p90,
        median,
    }
}

/// The `percent` quantile of `took`, by the nearest rank; zero when empty.
#[must_use]
pub fn quantile(took: &[Duration], percent: usize) -> Duration
{
    let mut sorted = took.to_vec();
    sorted.sort_unstable();
    let rank = sorted.len().saturating_mul(percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
