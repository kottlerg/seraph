// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/rtc_errors.rs

//! Error replies from RTC chip drivers.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// Driver could not read the underlying hardware (transient or
/// permanent device failure). Caller may retry; `timed` treats this
/// as "wall-clock unavailable" until a subsequent query succeeds.
pub const READ_FAILED: u64 = 1;
