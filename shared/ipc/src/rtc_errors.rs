// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/rtc_errors.rs

//! Error replies from RTC chip drivers.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// Driver could not read the underlying hardware (transient or
/// permanent device failure). The caller may retry. `timed` does not: it
/// reads the RTC once, at its startup, and after this reply answers
/// `timed_errors::WALL_CLOCK_UNAVAILABLE` for the life of that instance, so
/// a driver makes its own bounded retry of a transient failure before it
/// replies this.
pub const READ_FAILED: u64 = 1;
