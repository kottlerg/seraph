// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/logd_handover.rs

//! logd takes the log service over from init-logd while a sender floods
//! init-logd (`services/logd/docs/handover-protocol.md`).
//!
//! The `initflood` fixture (`services/fixtures/service-modes/README.md` §
//! initflood) starts before logd and floods the log endpoint from sixteen
//! threads until logd answers there. The phase requires, in logd's history:
//!
//! - the fixture's line, which it writes once logd has answered every one of
//!   its threads, so the flood ran until init-logd stopped serving, with
//!   messages refused: init-logd held the flood to its budget;
//! - logd's line of what it took over, with at least [`ENTRIES_MIN`] history
//!   entries. Each entry is one call of the handover, so a handover whose
//!   calls wait behind the flood's messages ends, at the first that runs out
//!   of its bound, with fewer.
//!
//! `procmgr`'s `init_cspace_released` phase requires init-logd's exit.

use svctest_fixtures::Fixture;

use super::fixtures;
use super::logd_restart::{await_line_after, oldest_after};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The least history entries logd takes over in a complete handover. A boot
/// logs more lines than that before logd starts, and init-logd's 16 KiB of
/// history holds more than that of the lines a boot writes, the flood's
/// 512-byte ones beside them.
const ENTRIES_MIN: u64 = 32;

/// The start of the fixture's line.
const FLOOD_LINE: &[u8] = b"flooded init-logd until the handover: taken=";

/// The start of logd's line.
const HANDOVER_LINE: &[u8] = b"handover complete: ";

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "logd_handover",
        run: logd_handover_phase,
    }]
}

/// The check of this module.
fn logd_handover_phase(caps: &Caps)
{
    let phase = "logd_handover";
    if !fixtures::staged(Fixture::InitFlood)
    {
        fixtures::skip(phase, Fixture::InitFlood);
        return;
    }
    let query = caps.logd_query;
    assert_ne!(query, 0, "{phase}: no logd.query seed");

    let flooded_us = await_line_after(query, FLOOD_LINE, 0, phase);
    let (_, (taken, refused)) = oldest_after(query, flooded_us, phase, |line| {
        let counts = line.strip_prefix(FLOOD_LINE)?;
        let (taken, refused) = std::str::from_utf8(counts).ok()?.split_once(" refused=")?;
        Some((taken.parse::<u64>().ok()?, refused.parse::<u64>().ok()?))
    })
    .unwrap_or_else(|| panic!("{phase}: initflood's line gives no counts"));
    assert!(
        taken > 0 && refused > 0,
        "{phase}: init-logd took {taken} of the flood's messages and refused {refused}"
    );

    let (_, entries) = oldest_after(query, 0, phase, |line| {
        let counts = std::str::from_utf8(line.strip_prefix(HANDOVER_LINE)?).ok()?;
        let entries = counts.split_once(" slots, ")?.1;
        entries
            .strip_suffix(" history entries")?
            .parse::<u64>()
            .ok()
    })
    .unwrap_or_else(|| panic!("{phase}: logd's history holds no line of its handover"));
    assert!(
        entries >= ENTRIES_MIN,
        "{phase}: logd took over {entries} history entries, less than {ENTRIES_MIN}"
    );
    std::os::seraph::log!(
        "{phase}: logd took over {entries} history entries beside a flood of {taken} messages \
         taken and {refused} refused"
    );
}
