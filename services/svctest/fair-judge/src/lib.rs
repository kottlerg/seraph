// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/lib.rs

//! The judgement of the `fair_load` phase's calls under a load, as pure
//! host-tested logic: which calls a host stall overlapped, whether every one of
//! the rest is within the per-call bound, and whether too few calls are left
//! to judge, with the cause of the shortfall. The phase
//! (`services/svctest/src/phases/fair_load.rs`) measures; this crate decides.
//!
//! The stalls are the spans over which a sleeping thread that outranks every
//! fair thread on its CPU did not run, one such thread pinned to each CPU: the
//! kernel runs it at its wake whatever fair work the CPU holds, and the tick of
//! the CPU it slept on makes its timed wake, so a wake that came late is the
//! host holding that CPU, not the kernel running something else there. A hold
//! of the probe's CPU delays the probe; a hold of another CPU delays a call
//! whose server or its callers run there. A call slower than the rules' `slow`
//! that a stall of any CPU overlaps is left out of the judgement, a call the
//! kernel delayed as well when a stall overlaps it; one that no stall overlaps
//! stays, however slow. The probe CPU's stalls count out of the time the probe
//! ran, and so do the parts of another CPU's stalls inside the probe's calls,
//! over which it waited on a server or caller held there; a hold of another
//! CPU between its calls does not stop it.
//!
//! The calls left out are bounded, so that stalls cannot leave the judgement
//! to the few calls they spared: at most one in the rules' `left_out_share` of
//! the calls made is left out, and past that the judgement is
//! [`CallVerdict::TooManyLeftOut`], which another run of the load can make up
//! as it makes up a shortfall the host stalls caused.
//!
//! The calls of several runs of one load are judged together, so that a phase
//! whose run the host stalls can run the load again and judge the calls of
//! every run: too few calls are a shortfall of the kernel's only when the
//! probe made too few, judged or left out, over the rules' `ran_for` outside
//! host stalls, summed over the runs. Calls it made that the stalls left out
//! are the host's shortfall, which another run makes up.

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

/// The rules of a judgement of calls.
#[derive(Clone, Copy, Debug)]
pub struct CallRules
{
    /// The bound every call outside host stalls is within.
    pub bound: Duration,
    /// The calls, outside host stalls, the judgement is taken over at least.
    pub min_calls: usize,
    /// The length past which a call a host stall overlaps is left out.
    pub slow: Duration,
    /// The time outside host stalls in which a probe the kernel runs makes
    /// `min_calls` with room to spare: fewer calls made, judged or left out,
    /// over at least this much are the kernel's shortfall; fewer over less,
    /// or enough made of which the stalls left out too many, are the host's,
    /// which another run of the load can make up.
    pub ran_for: Duration,
    /// The share, as a divisor, of the calls made that stalls may leave out:
    /// more left out is [`CallVerdict::TooManyLeftOut`].
    pub left_out_share: usize,
}

/// One run of a load: the probe's calls, the host stalls the watchers saw,
/// and the probe's window, as spans from one origin of the run's own.
#[derive(Clone, Copy, Debug)]
pub struct Run<'a>
{
    pub calls: &'a [Span],
    /// The stalls of the probe's CPU, which stop the probe: they leave out a
    /// slow call they overlap and count out of the time the probe ran.
    pub stalls: &'a [Span],
    /// The stalls of every other CPU, which hold a server or its callers
    /// there: they leave out a slow call they overlap, and their parts inside
    /// the probe's calls, over which it waited on what they held, count out of
    /// the time the probe ran. Between its calls the probe runs on through
    /// them.
    pub other_stalls: &'a [Span],
    pub window: Span,
}

/// What a shortfall of calls is put down to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shortfall
{
    /// The stalls left the probe less than the rules' `ran_for` to run, which
    /// one window of the phase gives with no stall, or left out of the
    /// judgement calls the probe made: the host held the CPUs, and another run
    /// of the load can make up the calls.
    HostStalls,
    /// The probe made too few calls, judged or left out, over at least
    /// `ran_for` outside the stalls: the kernel ran it too little.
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
    /// Fewer than the minimum of calls are left outside host stalls; `ran`
    /// is the time outside them, `stalled` the time inside, over every run.
    TooFew
    {
        judged: usize,
        ran: Duration,
        stalled: Duration,
        cause: Shortfall,
    },
    /// Enough calls are left outside host stalls, but the stalls left out
    /// more than one in the rules' `left_out_share` of the `made` calls.
    TooManyLeftOut
    {
        judged: usize,
        left_out: usize,
        made: usize,
    },
}

/// The time the stalls cover inside `window`, overlaps between stalls counted
/// once. `stalls` are in order of their starts, as a watcher records them.
#[must_use]
pub fn stalled_within(stalls: &[Span], window: Span) -> Duration
{
    let mut covered = Duration::ZERO;
    let mut reached = window.at;
    for stall in stalls
    {
        let from = stall.at.max(reached);
        let to = stall.end().min(window.end());
        if to > from
        {
            covered = covered.saturating_add(to.saturating_sub(from));
            reached = to;
        }
    }
    covered
}

/// The time the stalls held the probe inside `run`'s window: its own CPU's
/// stalls, and the parts of the other CPUs' stalls inside its calls, over
/// which it waited on a server or caller held there, overlaps counted once.
fn probe_held(run: &Run<'_>) -> Duration
{
    let mut held: Vec<Span> = run.stalls.to_vec();
    for call in run.calls
    {
        for stall in run.other_stalls
        {
            let at = stall.at.max(call.at);
            let end = stall.end().min(call.end());
            if end > at
            {
                held.push(Span {
                    at,
                    took: end.saturating_sub(at),
                });
            }
        }
    }
    held.sort_unstable_by_key(|span| span.at);
    stalled_within(&held, run.window)
}

/// Judge every call of `runs` against `rules.bound`, the calls slower than
/// `rules.slow` that a stall of their run, of any CPU, overlaps left out.
///
/// With fewer than `rules.min_calls` left, the shortfall is the kernel's when
/// the runs made fewer than that many calls, judged or left out, and their
/// windows, less the time the stalls held the probe in them (`probe_held`),
/// add up to `rules.ran_for` or more; it is the host's otherwise. With enough left but more than one in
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
                    call.took <= rules.slow
                        || !run
                            .stalls
                            .iter()
                            .chain(run.other_stalls)
                            .any(|s| s.overlaps(**call))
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
        let (ran, stalled) =
            runs.iter()
                .fold((Duration::ZERO, Duration::ZERO), |(ran, stalled), run| {
                    let held = probe_held(run);
                    (
                        ran.saturating_add(run.window.took.saturating_sub(held)),
                        stalled.saturating_add(held),
                    )
                });
        let cause = if made < rules.min_calls && ran >= rules.ran_for
        {
            Shortfall::Kernel
        }
        else
        {
            Shortfall::HostStalls
        };
        return CallVerdict::TooFew {
            judged: judged.len(),
            ran,
            stalled,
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

/// A timed call made under a witness: its length, and the witness's steps
/// over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessedCall
{
    pub took: Duration,
    pub advanced: u64,
}

/// What delayed a call past the rules' `slow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlowCause
{
    /// The witness advanced over the call: the kernel ran a spinner while the
    /// call waited.
    KernelMiss,
    /// The witness advanced too little: the host stopped the probe's CPU.
    HostStall,
}

/// A call past the rules' `slow` and what the witness says of it: the steps
/// its length gives at the window's rate, the spinner time its steps give,
/// and its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlowCall
{
    pub took: Duration,
    pub advanced: u64,
    pub expected: u64,
    pub held: Duration,
    pub cause: SlowCause,
}

/// The rules of a judgement of timed calls under a witness.
#[derive(Clone, Copy, Debug)]
pub struct TimedRules
{
    /// The bound nine calls in ten are within; a call past it is classed by
    /// the witness.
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

/// Class `call`, past the rules' `slow`, by the witness's steps over it
/// against the steps `rate` gives its length.
#[must_use]
pub fn classify(call: WitnessedCall, rate: Rate, miss_share: u64) -> SlowCall
{
    let expected = rate.steps_over(call.took);
    let cause = if call.advanced.saturating_mul(miss_share) >= expected
    {
        SlowCause::KernelMiss
    }
    else
    {
        SlowCause::HostStall
    };
    SlowCall {
        took: call.took,
        advanced: call.advanced,
        expected,
        held: rate.time_of(call.advanced),
        cause,
    }
}

/// The calls of `calls` past the rules' `slow`, each classed.
pub fn slow_calls<'a>(
    calls: &'a [WitnessedCall],
    rate: Rate,
    rules: &TimedRules,
) -> impl Iterator<Item = SlowCall> + 'a
{
    let (slow, miss_share) = (rules.slow, rules.miss_share);
    calls
        .iter()
        .filter(move |call| call.took > slow)
        .map(move |&call| classify(call, rate, miss_share))
}

/// Judge timed calls under a witness of `rate`: the host stalls left out,
/// the rest are judged, nine in ten within the rules' `slow`, each kernel
/// miss holding at most the rules' `held` of spinner time, and their median
/// within the rules' `median`.
///
/// A kernel miss is judged by the spinner time it held, not by its length:
/// the kernel's share of a call's wait is the spinners' turns it ran ahead of
/// the call, and a host stall that lengthens the same call adds no step.
#[must_use]
pub fn judge_timed(calls: &[WitnessedCall], rate: Rate, rules: &TimedRules) -> TimedVerdict
{
    if rate.steps == 0
    {
        return TimedVerdict::WitnessStill;
    }
    let mut stalls = 0usize;
    let mut most_held: Option<SlowCall> = None;
    for call in slow_calls(calls, rate, rules)
    {
        match call.cause
        {
            SlowCause::HostStall => stalls = stalls.saturating_add(1),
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
                || classify(**call, rate, rules.miss_share).cause == SlowCause::KernelMiss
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
