// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/sleeps.rs

//! What procmgr's threads know of the device phases of system sleeps, during
//! which no filesystem driver can read its disk (docs/power-management.md
//! § Devices).
//!
//! procmgr asks devmgr only once a bound on a file server has passed
//! (`process_table::app_read::call_through_phases`), for at most
//! `held_disk::ANSWER_TIMEOUT_MS` a question, one question for all of its
//! threads. The thread that asks serves a request that already counts as one
//! that waits on a server (`process_table::client_waits`), so the worker those
//! leave free answers devmgr's own calls meanwhile.

use std::sync::OnceLock;
use std::time::Instant;

use held_disk::Sleeps;

static SLEEPS: OnceLock<Sleeps> = OnceLock::new();

/// Take the SEND of procmgr's bootstrap that carries `PHASE_QUERY`, before any
/// request is served.
pub fn start(phase_query: u64)
{
    let _ = SLEEPS.set(Sleeps::counted_from(phase_query, clock_start()));
}

/// The shared knowledge, on the clock of [`crate::now_ns`].
pub fn known() -> &'static Sleeps
{
    // Set by `start` before any request; with no SEND each question fails, so a
    // server is given up at its bound.
    SLEEPS.get_or_init(|| Sleeps::counted_from(0, clock_start()))
}

/// The start of procmgr's monotonic clock.
pub fn clock_start() -> Instant
{
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}
