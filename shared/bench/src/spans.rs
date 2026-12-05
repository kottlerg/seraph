// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/bench/src/spans.rs

//! Concurrent spans: a benchmark whose k workers run one window at once, each
//! timing its own part of it on a clock every CPU shares, rates the window by
//! what each worker did in its own span (`shared/bench/README.md` § Concurrent
//! spans).
//!
//! The window an observer times from its start signal to the last worker's
//! answer also holds the workers' wakes and the wait for the slowest; a span
//! holds neither. [`SpanTally`] sums each worker's spans over a row's windows,
//! and gives the row's rate as the sum of the workers' own rates, and the
//! spread of their starts, the part of a span in which fewer than k workers
//! ran.

/// Microseconds in a second.
const MICROS_PER_SECOND: u128 = 1_000_000;

/// One worker's part of one window, on the shared clock, in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span
{
    /// When the worker started its part.
    pub start_us: u64,
    /// When the worker finished it.
    pub end_us: u64,
}

/// Why [`SpanTally::record`] refused a window's spans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanError
{
    /// The window gave a span count other than the tally's workers.
    Workers,
    /// A span ends before it starts.
    Backwards,
}

/// The spans of every window of one row, summed per worker, for at most `N`
/// workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanTally<const N: usize>
{
    /// Each worker's microseconds over the recorded windows; the first
    /// `workers` count.
    busy_us: [u64; N],
    /// Workers per window.
    workers: usize,
    /// The spread of the starts, summed over the recorded windows.
    spread_us: u64,
    /// Windows recorded.
    windows: u64,
}

impl<const N: usize> SpanTally<N>
{
    /// A tally of windows of `workers` workers; `None` for none, or for more
    /// than `N`.
    #[must_use]
    pub const fn new(workers: usize) -> Option<Self>
    {
        if workers == 0 || workers > N
        {
            return None;
        }
        Some(Self {
            busy_us: [0; N],
            workers,
            spread_us: 0,
            windows: 0,
        })
    }

    /// Add one window's spans, one per worker in a fixed order. A refused
    /// window adds nothing.
    ///
    /// # Errors
    /// [`SpanError::Workers`] when `spans` does not hold one span per worker,
    /// [`SpanError::Backwards`] when a span ends before it starts.
    pub fn record(&mut self, spans: &[Span]) -> Result<(), SpanError>
    {
        if spans.len() != self.workers
        {
            return Err(SpanError::Workers);
        }
        if spans.iter().any(|s| s.end_us < s.start_us)
        {
            return Err(SpanError::Backwards);
        }
        let first = spans.iter().map(|s| s.start_us).min().unwrap_or(0);
        let last = spans.iter().map(|s| s.start_us).max().unwrap_or(0);
        for (busy, span) in self.busy_us.iter_mut().zip(spans)
        {
            *busy = busy.saturating_add(span.end_us.wrapping_sub(span.start_us));
        }
        self.spread_us = self.spread_us.saturating_add(last.wrapping_sub(first));
        self.windows = self.windows.saturating_add(1);
        Ok(())
    }

    /// The row's rate, operations per second: the sum over the workers of
    /// `ops` per window over the worker's mean span. `None` before a window
    /// is recorded, or when a worker's spans sum to no microsecond, whose rate
    /// the clock cannot resolve.
    #[must_use]
    pub fn rate_per_s(&self, ops: u64) -> Option<u64>
    {
        if self.windows == 0
        {
            return None;
        }
        let done = u128::from(ops)
            .saturating_mul(u128::from(self.windows))
            .saturating_mul(MICROS_PER_SECOND);
        let mut rate = 0u128;
        for &busy in self.busy_us.iter().take(self.workers)
        {
            rate = rate.saturating_add(done.checked_div(u128::from(busy))?);
        }
        Some(u64::try_from(rate).unwrap_or(u64::MAX))
    }

    /// The mean over the recorded windows of the latest start less the
    /// earliest; `None` before a window is recorded.
    #[must_use]
    pub const fn mean_spread_us(&self) -> Option<u64>
    {
        self.spread_us.checked_div(self.windows)
    }

    /// The mean span of one worker in one window; `None` before a window is
    /// recorded.
    #[must_use]
    pub fn mean_span_us(&self) -> Option<u64>
    {
        let total = self
            .busy_us
            .iter()
            .take(self.workers)
            .fold(0u64, |sum, &busy| sum.saturating_add(busy));
        let workers = u64::try_from(self.workers).ok()?;
        total.checked_div(self.windows.checked_mul(workers)?)
    }
}

#[cfg(test)]
mod tests
{
    use super::{Span, SpanError, SpanTally};

    fn span(start_us: u64, end_us: u64) -> Span
    {
        Span { start_us, end_us }
    }

    #[test]
    fn a_tally_takes_between_one_worker_and_its_bound()
    {
        assert_eq!(SpanTally::<8>::new(0), None);
        assert!(SpanTally::<8>::new(1).is_some());
        assert!(SpanTally::<8>::new(8).is_some());
        assert_eq!(SpanTally::<8>::new(9), None);
    }

    #[test]
    fn the_rate_sums_each_workers_own_rate_not_the_slowest_span()
    {
        let mut tally = SpanTally::<4>::new(2).unwrap();
        // Worker 0 does 16 operations in 100 us, worker 1 in 200 us, in
        // both windows: 160000 + 80000 per second, where the window to the
        // slowest would give 32 per 200 us, 160000.
        tally.record(&[span(10, 110), span(15, 215)]).unwrap();
        tally.record(&[span(1000, 1100), span(1000, 1200)]).unwrap();
        assert_eq!(tally.rate_per_s(16), Some(240_000));
        assert_eq!(tally.mean_span_us(), Some(150));
    }

    #[test]
    fn the_spread_is_the_mean_gap_between_the_first_and_last_start()
    {
        let mut tally = SpanTally::<4>::new(3).unwrap();
        assert_eq!(tally.mean_spread_us(), None);
        tally
            .record(&[span(20, 90), span(10, 90), span(14, 90)])
            .unwrap();
        tally
            .record(&[span(100, 190), span(100, 190), span(104, 190)])
            .unwrap();
        // (20 - 10 + 104 - 100) / 2.
        assert_eq!(tally.mean_spread_us(), Some(7));
    }

    #[test]
    fn a_window_of_the_wrong_width_or_a_backwards_span_is_refused_whole()
    {
        let mut tally = SpanTally::<4>::new(2).unwrap();
        assert_eq!(tally.record(&[span(0, 10)]), Err(SpanError::Workers));
        assert_eq!(
            tally.record(&[span(0, 10), span(20, 19)]),
            Err(SpanError::Backwards)
        );
        assert_eq!(tally.rate_per_s(16), None);
        assert_eq!(tally.mean_span_us(), None);
    }

    #[test]
    fn a_worker_whose_spans_sum_to_no_microsecond_gives_no_rate()
    {
        let mut tally = SpanTally::<4>::new(2).unwrap();
        tally.record(&[span(5, 5), span(5, 105)]).unwrap();
        assert_eq!(tally.rate_per_s(16), None);
    }
}
