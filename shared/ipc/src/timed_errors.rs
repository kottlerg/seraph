// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/timed_errors.rs

//! Error replies from the wall-clock service.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// timed has no wall clock. Either devmgr has not yet answered its query of the
/// `rtc` class ([`devmgr_labels::QUERY_DEVICE`]), and a later request is
/// answered once it has; or no RTC was reachable through the class or none gave
/// its time, and the offset is never computed. Boards without
/// an RTC (some real RISC-V hardware) stay in this state: seeding the
/// offset out of band (an operator or NTP path) is design intent; not
/// yet implemented.
pub const WALL_CLOCK_UNAVAILABLE: u64 = 1;
