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
//! fair thread on the probe's CPU did not run: the kernel runs such a thread at
//! its wake whatever fair work the CPU holds, and CPU 0's tick makes every
//! timed wake, so a wake that came late is the host holding the probe's CPU or
//! CPU 0, not the kernel running something else there. Either hold delays the
//! probe's calls. A call slower than the rules' `slow` that overlaps a stall is
//! left out of the judgement, a call the kernel delayed as well when a stall
//! overlaps it; one that no stall overlaps stays, however slow.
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
}

/// One run of a load: the probe's calls, the host stalls the watcher saw,
/// and the probe's window, as spans from one origin of the run's own.
#[derive(Clone, Copy, Debug)]
pub struct Run<'a>
{
    pub calls: &'a [Span],
    pub stalls: &'a [Span],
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

/// Judge every call of `runs` against `rules.bound`, the calls slower than
/// `rules.slow` that a stall of their run overlaps left out.
///
/// With fewer than `rules.min_calls` left, the shortfall is the kernel's when
/// the runs made fewer than that many calls, judged or left out, and their
/// windows, less the stalls in them, add up to `rules.ran_for` or more; it is
/// the host's otherwise.
#[must_use]
pub fn judge_calls(runs: &[Run<'_>], rules: &CallRules) -> CallVerdict
{
    let judged: Vec<Duration> = runs
        .iter()
        .flat_map(|run| {
            run.calls
                .iter()
                .filter(|call| {
                    call.took <= rules.slow || !run.stalls.iter().any(|s| s.overlaps(**call))
                })
                .map(|call| call.took)
        })
        .collect();
    if judged.len() < rules.min_calls
    {
        let (ran, stalled) =
            runs.iter()
                .fold((Duration::ZERO, Duration::ZERO), |(ran, stalled), run| {
                    let held = stalled_within(run.stalls, run.window);
                    (
                        ran.saturating_add(run.window.took.saturating_sub(held)),
                        stalled.saturating_add(held),
                    )
                });
        let made = runs
            .iter()
            .map(|run| run.calls.len())
            .fold(0, usize::saturating_add);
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
    let slowest = quantile(&judged, 100);
    CallVerdict::Judged {
        slowest,
        judged: judged.len(),
        within: slowest <= rules.bound,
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
