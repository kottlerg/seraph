// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/bench/src/threshold.rs

//! Threshold rows: a benchmark that times an event it cannot start times
//! windows back to back and keeps those the event fell in
//! (`shared/bench/README.md` § Threshold rows).
//!
//! A window past the threshold is a candidate, not yet a sample: on hardware
//! something else, such as a host that holds the vCPU, lengthens windows too.
//! The benchmark therefore reads a count of the events after each stretch of
//! its loop that ran long, and [`ThresholdLoop::observe`] says whether the
//! event that count shows fell in the window or in the untimed gap before it.

/// The threshold is this many times the shortest calibration window.
pub const THRESHOLD_FACTOR: u64 = 2;

/// What one window, and the gap since the window before it, show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observed
{
    /// Neither ran long, so no event fell in either.
    Quiet,
    /// The window alone ran past the threshold: a sample if the count of
    /// events since the last read of it is one.
    Window,
    /// The gap ran long, so an event counted since the last read may have
    /// fallen there: no sample, whatever the window's length.
    Gap,
}

/// The shortest window and the shortest gap of a calibration pass, whose loop
/// has the measured loop's shape.
#[derive(Clone, Copy, Debug)]
pub struct ThresholdCalibration
{
    window: u64,
    gap: u64,
    closed: Option<u64>,
}

impl ThresholdCalibration
{
    /// A calibration that has seen no window.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            window: u64::MAX,
            gap: u64::MAX,
            closed: None,
        }
    }

    /// Take one window, read from `open` to `close`.
    pub fn observe(&mut self, open: u64, close: u64)
    {
        self.window = self.window.min(close.wrapping_sub(open));
        if let Some(closed) = self.closed
        {
            self.gap = self.gap.min(open.wrapping_sub(closed));
        }
        self.closed = Some(close);
    }

    /// The measured loop these windows calibrate: a window runs long past
    /// [`THRESHOLD_FACTOR`] times the shortest, and a gap when it exceeds the
    /// shortest by more than that threshold.
    #[must_use]
    pub const fn finish(self) -> ThresholdLoop
    {
        let threshold = self.window.saturating_mul(THRESHOLD_FACTOR);
        ThresholdLoop {
            threshold,
            gap_limit: self.gap.saturating_add(threshold),
            closed: None,
        }
    }
}

impl Default for ThresholdCalibration
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// The measured loop of a threshold row.
#[derive(Clone, Copy, Debug)]
pub struct ThresholdLoop
{
    threshold: u64,
    gap_limit: u64,
    /// The closing read of the last window, when the event count has not been
    /// read since.
    closed: Option<u64>,
}

impl ThresholdLoop
{
    /// The threshold, which the line reports as `THRESHOLD_KEY`.
    #[must_use]
    pub const fn threshold(&self) -> u64
    {
        self.threshold
    }

    /// Judge the window read from `open` to `close`. After any answer but
    /// [`Observed::Quiet`] the caller reads its count of events, which starts
    /// the count anew, before the next window; the gap that read lies in is
    /// not judged.
    pub fn observe(&mut self, open: u64, close: u64) -> Observed
    {
        let gap = self.closed.map_or(0, |closed| open.wrapping_sub(closed));
        let observed = if gap > self.gap_limit
        {
            Observed::Gap
        }
        else if close.wrapping_sub(open) > self.threshold
        {
            Observed::Window
        }
        else
        {
            Observed::Quiet
        };
        self.closed = (observed == Observed::Quiet).then_some(close);
        observed
    }
}

#[cfg(test)]
mod tests
{
    use super::{Observed, ThresholdCalibration, ThresholdLoop};

    /// Shortest window 10 and shortest gap 5: threshold 20, gap limit 25.
    fn calibrated() -> ThresholdLoop
    {
        let mut calibration = ThresholdCalibration::new();
        for (open, close) in [(100, 112), (119, 129), (134, 190)]
        {
            calibration.observe(open, close);
        }
        calibration.finish()
    }

    #[test]
    fn the_threshold_is_twice_the_shortest_window()
    {
        assert_eq!(calibrated().threshold(), 20);
    }

    #[test]
    fn a_window_past_the_threshold_is_a_candidate_and_one_at_it_is_not()
    {
        let mut row = calibrated();
        assert_eq!(row.observe(1000, 1020), Observed::Quiet);
        assert_eq!(row.observe(1025, 1046), Observed::Window);
    }

    // Defect guarded: an event that fell between two windows credited to a
    // later window that something else lengthened.
    #[test]
    fn a_long_gap_disqualifies_the_window_after_it()
    {
        let mut row = calibrated();
        assert_eq!(row.observe(1000, 1010), Observed::Quiet);
        assert_eq!(row.observe(1036, 1046), Observed::Gap);

        let mut row = calibrated();
        assert_eq!(row.observe(1000, 1010), Observed::Quiet);
        assert_eq!(row.observe(1036, 1100), Observed::Gap);
    }

    // The caller's read of its event count lies in the gap after a window
    // that ran long, so that gap says nothing.
    #[test]
    fn the_gap_that_holds_the_count_read_is_not_judged()
    {
        let mut row = calibrated();
        assert_eq!(row.observe(1000, 1100), Observed::Window);
        assert_eq!(row.observe(5000, 5010), Observed::Quiet);
        assert_eq!(row.observe(5015, 5025), Observed::Quiet);
        assert_eq!(row.observe(5051, 5061), Observed::Gap);
    }

    #[test]
    fn a_counter_that_wraps_inside_a_window_or_a_gap_is_read_across_the_wrap()
    {
        let mut row = calibrated();
        assert_eq!(row.observe(u64::MAX - 4, 5), Observed::Quiet);
        let mut row = calibrated();
        assert_eq!(row.observe(u64::MAX - 12, u64::MAX - 2), Observed::Quiet);
        assert_eq!(row.observe(2, 12), Observed::Quiet);
    }
}
