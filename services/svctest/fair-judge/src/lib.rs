// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/lib.rs

//! The judgement of the `fair_load` phase's median call under a load, as pure
//! host-tested logic: which calls a host stall overlapped,
//! the median of the rest, and whether too few calls are left to take one,
//! with the cause of the shortfall. The phase
//! (`services/svctest/src/phases/fair_load.rs`) measures; this crate decides.
//!
//! The stalls are the spans over which a sleeping thread that outranks every
//! fair thread on the probe's CPU did not run: the kernel runs such a thread at
//! its wake whatever fair work the CPU holds, and CPU 0's tick makes every
//! timed wake, so a wake that came late is the host holding the probe's CPU or
//! CPU 0, not the kernel running something else there. Either hold delays the
//! probe's calls. A call slower than the rules' `slow` that overlaps a stall is
//! left out of the median, a call the kernel delayed as well when a stall
//! overlaps it; one that no stall overlaps stays, however slow.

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

/// The rules of a median judgement.
#[derive(Clone, Copy, Debug)]
pub struct MedianRules
{
    /// The median's bound.
    pub bound: Duration,
    /// The calls, outside host stalls, the median is taken over at least.
    pub min_calls: usize,
    /// The length past which a call a host stall overlaps is left out.
    pub slow: Duration,
}

/// What a shortfall of calls is put down to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shortfall
{
    /// The probe made its calls, with the one the window's end cut off, at a
    /// rate over the time outside the stalls that gives the minimum over the
    /// whole window: the host held the CPUs.
    HostStalls,
    /// The probe made too few calls even over the time outside the stalls:
    /// the kernel ran it too little.
    Kernel,
}

/// A median judgement's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MedianVerdict
{
    /// The median of the `judged` calls is within the bound or past it.
    Judged
    {
        median: Duration,
        judged: usize,
        within: bool,
    },
    /// Fewer than the minimum of calls are left outside host stalls.
    TooFew
    {
        judged: usize,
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

/// Judge the median of `calls` made over `window`, the calls slower than
/// `rules.slow` that a stall overlaps left out, by `rules`.
///
/// With fewer than `rules.min_calls` left, the shortfall is the host's when
/// the probe's calls over the time outside the stalls, the window less the
/// stalls in it, come at a rate that gives the minimum over the whole window,
/// the call the window's end cut off counted with them, and the kernel's
/// otherwise.
#[must_use]
pub fn judge_median(
    calls: &[Span],
    stalls: &[Span],
    window: Span,
    rules: &MedianRules,
) -> MedianVerdict
{
    let judged: Vec<Duration> = calls
        .iter()
        .filter(|call| call.took <= rules.slow || !stalls.iter().any(|s| s.overlaps(**call)))
        .map(|call| call.took)
        .collect();
    if judged.len() < rules.min_calls
    {
        let stalled = stalled_within(stalls, window);
        let ran = window.took.saturating_sub(stalled);
        // The call the window's end cut off counts: a probe kept out of all
        // but a few microseconds of its window made none, and its rate over
        // what it ran is then no evidence against the host.
        let at_rate = u128::try_from(calls.len().saturating_add(1))
            .unwrap_or(u128::MAX)
            .saturating_mul(window.took.as_micros());
        let needed = u128::try_from(rules.min_calls)
            .unwrap_or(u128::MAX)
            .saturating_mul(ran.as_micros());
        let cause = if at_rate >= needed
        {
            Shortfall::HostStalls
        }
        else
        {
            Shortfall::Kernel
        };
        return MedianVerdict::TooFew {
            judged: judged.len(),
            stalled,
            cause,
        };
    }
    let median = quantile(&judged, 50);
    MedianVerdict::Judged {
        median,
        judged: judged.len(),
        within: median <= rules.bound,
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
