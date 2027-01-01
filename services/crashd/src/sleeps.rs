// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/src/sleeps.rs

//! What crashd knows of the device phases of system sleeps, during which no
//! filesystem driver can write its disk (docs/power-management.md § Devices): a
//! core's writes wait one out ([`crate::dump::written`]).

use std::sync::OnceLock;
use std::time::Duration;

use held_disk::{Sleeps, Wait};

static SLEEPS: OnceLock<Sleeps> = OnceLock::new();

/// Take the `devmgr.phase` seed, before the first fault is served; 0 when svcmgr
/// did not resolve it: a core is then cut off at its bound whatever holds the
/// disk.
pub fn learn(phase_query: u64)
{
    if phase_query == 0
    {
        std::os::seraph::log!(warn: "no devmgr.phase: a sleep cuts a core off");
    }
    let _ = SLEEPS.set(Sleeps::new(phase_query));
}

/// The wait of a dump that begins now and may last `bound`, a device phase not
/// counted.
pub fn wait(bound: Duration) -> Wait<'static>
{
    // Set at the start of `main`; until then no phase is known of.
    Wait::start(SLEEPS.get_or_init(|| Sleeps::new(0)), bound)
}
