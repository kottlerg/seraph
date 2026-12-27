// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/bench/src/lib.rs

//! What every Seraph benchmark shares: the counters it reads around a
//! measured operation ([`Counters`], and with the `pmu` feature the hardware
//! event counters, `EventCounters`), the samples it records and their
//! summary ([`Samples`], [`Summary`]), and the one result line it reports,
//! with the parser a comparison reads it back with ([`Report`],
//! [`parse_line`]), the windows of a window row ([`WindowShape`]), and the
//! check that a window whose CPU may halt counted its elapsed time
//! ([`CycleRate`], measured by [`calibrate`]), the rate of concurrent workers' own spans
//! ([`SpanTally`]), the windows of a threshold row ([`ThresholdLoop`]), and
//! the settle of a CPU before a measured loop
//! ([`settle`]). `shared/bench/README.md` specifies the line.
//!
//! `no_std`, no allocation. The architecture-specific counter reads live under
//! `arch/`, built with the default `counters` feature, which adds the
//! dependency on `shared/pmu` for the event columns; a reader of result lines
//! on any host builds without it, and with no dependency.

#![cfg_attr(not(test), no_std)]

#[cfg(feature = "counters")]
mod arch;
#[cfg(feature = "counters")]
mod counters;
#[cfg(feature = "counters")]
mod events;
mod line;
mod rate;
mod settle;
mod spans;
mod stats;
mod threshold;
mod window;

#[cfg(feature = "counters")]
pub use arch::current::ARCH;
#[cfg(feature = "counters")]
pub use counters::{Counters, EVENT_SLOTS, Reading};
#[cfg(feature = "pmu")]
pub use events::EventCounters;
#[cfg(feature = "counters")]
pub use events::{Column, ColumnPlan, EVENT_COUNTERS};
pub use line::{
    IDLE_HALTS, LineError, MEAN, ParseError, Parsed, RESERVED_KEYS, Report, TAG, THRESHOLD_KEY,
    Unit, Value, parse_line,
};
pub use rate::{
    CALIBRATION_SPANS, CLOCK_STOPPED_KEY, ClockedSpan, CycleRate, RATE_SLACK_MICROS,
    RATE_TOLERANCE_PERCENT, Uncalibrated, calibrate,
};
pub use settle::{SETTLE_SLEEP_MS, SETTLE_SLEEPS, Unsettled, settle};
pub use spans::{Span, SpanError, SpanTally};
pub use stats::{Samples, Summary, mean, summarize};
pub use threshold::{Observed, THRESHOLD_FACTOR, ThresholdCalibration, ThresholdLoop};
pub use window::{HALTED, MOVED, WINDOW_OPS, WINDOW_OPS_KEY, WindowEnd, WindowShape, WindowTally};
