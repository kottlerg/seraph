// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/bench/src/rate.rs

//! The check that a window's cycle count covered all of its elapsed time.
//!
//! A thread reads the cycle counter of the CPU it is pinned to. A window in
//! which that CPU may halt (its reader blocks while other threads do the
//! window's work elsewhere) counts its elapsed time only if the counter runs
//! through a halt, which riscv64 leaves to the implementation (README.md
//! § Window rate check). The reader therefore also reads a clock that runs
//! through halts, the kernel's elapsed microseconds, around each window, and
//! measures the counter's rate against that clock over spans in which the
//! CPU did not halt ([`calibrate`]). It reads the counter once more on the
//! outer side of each clock read ([`ClockedSpan`]), so that the cycles it
//! judges a window by cover the clock's reads, whatever those take. A window
//! whose covering cycles fall short of its elapsed time at that rate, by more
//! than the check's tolerance, did not count all of it, unless its CPU did not
//! halt in it, when its counter ran throughout.

use core::cmp::Ordering;
use core::fmt;

/// The percentage by which a window's covering cycles may fall short of its
/// elapsed time at the measured rate: the rate's own error, and a virtual CPU
/// moved in the window between CPUs whose counters differ.
pub const RATE_TOLERANCE_PERCENT: u64 = 5;

/// The percentage of the elapsed time at the rate a window's cycles must reach.
const FLOOR_PERCENT: u64 = 100 - RATE_TOLERANCE_PERCENT;

/// The microseconds of a window's elapsed time the check does not require the
/// covering cycles to cover: two elapsed reads, each truncated to a whole
/// microsecond, differ by at most one more than the time between them.
pub const RATE_SLACK_MICROS: u64 = 1;

/// The result line's extra that counts the windows left out because their
/// counter did not count their elapsed time. A row that carries it reads each
/// of its windows as a [`ClockedSpan`], four counter reads, and reports the
/// cycles between the inner two.
pub const CLOCK_STOPPED_KEY: &str = "clock_stopped";

/// The spans [`calibrate`] measures: an odd number, so that one is the middle
/// one, and a fixed one, whatever the spans measure, so that every row reads
/// the same number of windows before its samples, as
/// `cargo xtask path-account` needs to divide a program's windows among its
/// rows (`xtask/README.md` § `cargo xtask path-account`).
pub const CALIBRATION_SPANS: usize = 5;

/// One span of a reader that checks its counter against the elapsed clock,
/// from six reads in this order: the counter, the clock, the counter, then
/// after the measured region the counter, the clock, the counter.
///
/// The clock's reads take time, and a host can stall a virtual CPU between any
/// two reads. That time can lie in `micros` and not in `cycles`, but `covering`
/// holds all of `micros`: a counter that ran throughout leaves `covering` never
/// short of it, and `cycles` never past it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockedSpan
{
    /// The cycles between the inner two counter reads, around the region
    /// alone: the sample.
    pub cycles: u64,
    /// The cycles between the outer two counter reads, around both clock reads.
    pub covering: u64,
    /// The microseconds between the two clock reads.
    pub micros: u64,
}

/// Why [`calibrate`] measured no rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uncalibrated<E>
{
    /// A read of the clock or the counter failed, with its error.
    Read(E),
    /// A span advanced the counter by `cycles` and the clock by `micros`, one
    /// of them zero.
    NoRate
    {
        /// The cycles the counter advanced.
        cycles: u64,
        /// The microseconds the clock advanced.
        micros: u64,
    },
}

impl<E: fmt::Display> fmt::Display for Uncalibrated<E>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Read(e) => write!(f, "calibration read: {e}"),
            Self::NoRate { cycles, micros } =>
            {
                write!(f, "no counter rate: {cycles} cycles in {micros} us")
            }
        }
    }
}

/// The counter's rate against the elapsed-time clock: the middle one of the
/// rates of [`CALIBRATION_SPANS`] spans.
///
/// `span` keeps the calling CPU busy over one span and returns it. One rate
/// judges every window of a row, so a rate too high leaves out all of them:
/// each span's rate is its inner cycles over its microseconds, which the
/// clock's reads, or a stall of the CPU beside one, make low and never high. A
/// host that moves a virtual CPU between CPUs whose counters differ makes a
/// span's rate high or low; the middle rate is right as long as fewer than
/// half the spans are disturbed.
///
/// # Errors
/// [`Uncalibrated::Read`] when `span` fails, and [`Uncalibrated::NoRate`] when
/// a span measures no rate.
pub fn calibrate<E>(
    mut span: impl FnMut() -> Result<ClockedSpan, E>,
) -> Result<CycleRate, Uncalibrated<E>>
{
    let mut rates = [CycleRate {
        cycles: 1,
        micros: 1,
    }; CALIBRATION_SPANS];
    for rate in &mut rates
    {
        let ClockedSpan { cycles, micros, .. } = span().map_err(Uncalibrated::Read)?;
        *rate = CycleRate::new(cycles, micros).ok_or(Uncalibrated::NoRate { cycles, micros })?;
    }
    rates.sort_unstable_by(CycleRate::cmp_speed);
    Ok(rates[CALIBRATION_SPANS / 2])
}

/// A cycle counter's rate against the elapsed-time clock: `cycles` over
/// `micros`, measured over a span in which the counter's CPU did not halt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CycleRate
{
    /// Cycles the counter advanced over the measured span.
    cycles: u64,
    /// Microseconds the elapsed clock advanced over the same span.
    micros: u64,
}

impl CycleRate
{
    /// The rate of `cycles` over `micros`, or `None` when either is zero,
    /// which measures no rate.
    #[must_use]
    pub const fn new(cycles: u64, micros: u64) -> Option<Self>
    {
        if cycles == 0 || micros == 0
        {
            return None;
        }
        Some(Self { cycles, micros })
    }

    /// The order of two rates, the slower first.
    fn cmp_speed(&self, other: &Self) -> Ordering
    {
        // A product of two u64 values fits a u128.
        let ours = u128::from(self.cycles).saturating_mul(u128::from(other.micros));
        ours.cmp(&u128::from(other.cycles).saturating_mul(u128::from(self.micros)))
    }

    /// Whether `cycles`, read around two reads of the elapsed clock `micros`
    /// apart, counted that time: `false` when they fall short of `micros`, less
    /// [`RATE_SLACK_MICROS`], at this rate by more than
    /// [`RATE_TOLERANCE_PERCENT`], as a counter that stopped while its CPU
    /// halted leaves them.
    #[must_use]
    pub fn counted(&self, cycles: u64, micros: u64) -> bool
    {
        let covered = u128::from(micros.saturating_sub(RATE_SLACK_MICROS));
        // A product of two u64 values fits a u128, and `new` refused a zero
        // divisor; the floor's product saturates only above every u64 count.
        let expected = covered
            .saturating_mul(u128::from(self.cycles))
            .checked_div(u128::from(self.micros))
            .unwrap_or(0);
        let floor = expected.saturating_mul(u128::from(FLOOR_PERCENT)) / 100;
        u128::from(cycles) >= floor
    }

    /// The nanoseconds `cycles` of the counter take at this rate, rounded
    /// down; `u64::MAX` for a count past it.
    #[must_use]
    pub fn nanos(&self, cycles: u64) -> u64
    {
        // The product saturates only for a rate measured over more than 2^54
        // microseconds, and `new` refused a zero divisor.
        let nanos = u128::from(cycles)
            .saturating_mul(u128::from(self.micros))
            .saturating_mul(1000)
            .checked_div(u128::from(self.cycles))
            .unwrap_or(0);
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }

    /// Whether `window`, over which its CPU halted `halts` times, counted its
    /// elapsed time. A counter stops only while its CPU halts, so a window
    /// whose CPU did not halt (`Some(0)`) counted it whatever its rate; one
    /// whose CPU halted, or whose halts were not read (`None`), is judged by
    /// its covering cycles ([`CycleRate::counted`]).
    #[must_use]
    pub fn window_counted(&self, window: &ClockedSpan, halts: Option<u64>) -> bool
    {
        halts == Some(0) || self.counted(window.covering, window.micros)
    }
}

#[cfg(test)]
mod tests
{
    use super::{
        CALIBRATION_SPANS, ClockedSpan, CycleRate, RATE_SLACK_MICROS, Uncalibrated, calibrate,
    };

    /// A span whose clock reads took no time.
    fn clocked((cycles, micros): (u64, u64)) -> ClockedSpan
    {
        ClockedSpan {
            cycles,
            covering: cycles,
            micros,
        }
    }

    /// The outcome of a calibration whose spans measure `spans` in turn.
    fn calibrated(spans: &[(u64, u64)]) -> Result<CycleRate, Uncalibrated<i64>>
    {
        let mut next = spans.iter().copied();
        let rate = calibrate(|| next.next().map(clocked).ok_or(-1));
        assert!(rate.is_err() || next.next().is_none(), "spans left over");
        rate
    }

    // Defect guarded: one span that measured the counter fast by more than the
    // tolerance made the rate, and every window of the row, whose counter ran
    // throughout, was left out as one whose counter had stopped.
    #[test]
    fn a_disturbed_span_does_not_make_the_rate()
    {
        // 3000 cycles per microsecond; one span 8% fast, one 50% slow.
        let steady = (6_000_000, 2_000);
        let mut spans = [
            (6_480_000, 2_000),
            steady,
            (6_000_000, 4_000),
            (6_001_000, 2_000),
            steady,
        ];
        let window = |rate: CycleRate| rate.window_counted(&clocked((289 * 3_000, 289)), Some(1));
        for _ in 0..spans.len()
        {
            spans.rotate_left(1);
            let rate = calibrated(&spans).unwrap();
            assert_eq!(rate, CycleRate::new(6_000_000, 2_000).unwrap());
            assert!(window(rate));
        }
        // The rate of the fast span alone leaves the window out.
        assert!(!window(CycleRate::new(6_480_000, 2_000).unwrap()));
    }

    // Defect guarded: a window judged by the cycles between its clock reads,
    // so that the time those reads took, or a stall beside one, left out a
    // window whose counter ran throughout.
    #[test]
    fn the_time_of_the_clock_reads_does_not_leave_a_window_out()
    {
        // 3000 cycles per microsecond, clock reads that take 20 us each, and
        // calibration spans that lose the same time.
        let read = 20;
        let rate = calibrate(|| {
            Ok::<_, i64>(ClockedSpan {
                cycles: 2_000 * 3_000,
                covering: (2_000 + 2 * read) * 3_000,
                micros: 2_000 + read,
            })
        })
        .unwrap();
        let ran = ClockedSpan {
            cycles: 280 * 3_000,
            covering: (280 + 2 * read) * 3_000,
            micros: 280 + read,
        };
        assert!(rate.window_counted(&ran, Some(1)));
        // The inner cycles alone fall short of the clock.
        assert!(!rate.counted(ran.cycles, ran.micros));
        // A counter that stopped for 100 us of the window is still caught.
        let stopped = ClockedSpan {
            cycles: ran.cycles - 100 * 3_000,
            covering: ran.covering - 100 * 3_000,
            ..ran
        };
        assert!(!rate.window_counted(&stopped, Some(1)));
    }

    #[test]
    fn a_calibration_ends_at_a_failed_read_and_at_a_span_without_a_rate()
    {
        assert_eq!(calibrated(&[(10, 1); 2]), Err(Uncalibrated::Read(-1)));
        let mut spans = [(10, 1); CALIBRATION_SPANS];
        spans[3] = (0, 7);
        assert_eq!(
            calibrated(&spans),
            Err(Uncalibrated::NoRate {
                cycles: 0,
                micros: 7
            })
        );
    }

    // Defect guarded: rates compared by their cycles or by a truncated
    // quotient, or a product that overflows.
    #[test]
    fn rates_are_ordered_by_cycles_per_microsecond()
    {
        let mut spans = [(u64::MAX, 1); CALIBRATION_SPANS];
        spans[0] = (10, 10);
        spans[1] = (11, 10);
        spans[2] = (5, 4);
        assert_eq!(calibrated(&spans).unwrap(), CycleRate::new(5, 4).unwrap());
    }

    // Defect guarded: the rate applied inverted, or a product that overflows
    // a u64 for a count of a few seconds at a GHz counter.
    #[test]
    fn nanos_converts_cycles_at_the_rate()
    {
        // 3000 cycles per microsecond.
        let rate = CycleRate::new(3_000_000, 1_000).unwrap();
        assert_eq!(rate.nanos(4_500), 1_500);
        assert_eq!(rate.nanos(30_000_000_000), 10_000_000_000);
        assert_eq!(rate.nanos(u64::MAX), u64::MAX / 3);
    }

    #[test]
    fn a_rate_needs_cycles_and_micros()
    {
        assert_eq!(CycleRate::new(0, 10), None);
        assert_eq!(CycleRate::new(10, 0), None);
    }

    #[test]
    fn a_window_at_the_rate_counts_and_one_whose_counter_stopped_for_half_does_not()
    {
        // 1000 cycles per microsecond.
        let rate = CycleRate::new(2_000_000, 2_000).unwrap();
        assert!(rate.counted(100_000, 100));
        // Short by the tolerance and the slack: still counted.
        assert!(rate.counted(94_100, 100));
        // The counter stopped for half the window.
        assert!(!rate.counted(50_000, 100));
        // Just under the floor: (100 - 1) * 1000 * 95 / 100 = 94_050.
        assert!(!rate.counted(94_049, 100));
        assert!(rate.counted(94_050, 100));
    }

    #[test]
    fn a_window_within_the_slack_always_counts()
    {
        let rate = CycleRate::new(1_000, 1).unwrap();
        assert!(rate.counted(0, RATE_SLACK_MICROS));
        assert!(!rate.counted(0, RATE_SLACK_MICROS + 1));
    }

    #[test]
    fn a_window_whose_cpu_did_not_halt_counts_whatever_its_rate()
    {
        // 1000 cycles per microsecond; 90_000 cycles in 100 us is below the
        // floor (94_050).
        let rate = CycleRate::new(2_000_000, 2_000).unwrap();
        let short = clocked((90_000, 100));
        let whole = clocked((100_000, 100));
        assert!(rate.window_counted(&short, Some(0)));
        assert!(!rate.window_counted(&short, Some(1)));
        assert!(!rate.window_counted(&short, None));
        assert!(rate.window_counted(&whole, Some(3)));
        assert!(rate.window_counted(&whole, None));
    }

    #[test]
    fn the_largest_values_do_not_overflow()
    {
        let rate = CycleRate::new(u64::MAX, 1).unwrap();
        assert!(!rate.counted(u64::MAX, u64::MAX));
        assert!(rate.counted(u64::MAX, RATE_SLACK_MICROS + 1));
    }
}
