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
//!   its threads, so the flood ran until init-logd stopped serving, with a
//!   line of control characters taken, and no more of them than init-logd's
//!   console budget lets one sender write by the time it had taken the flood's
//!   last message ([`most_taken_in`]). A flood too short, or on a host too
//!   slow, to spend the budget has nothing refused, and keeps to it all the
//!   same;
//! - logd's line of what it took over, with at least [`ENTRIES_MIN`] history
//!   entries. Each entry is one call of the handover, so a handover whose
//!   calls wait behind the flood's messages ends, at the first that runs out
//!   of its bound, with fewer.
//!
//! `procmgr`'s `init_cspace_released` phase requires init-logd's exit.

use init_sender_table::console::most_taken_in;
use svctest_fixtures::Fixture;

use super::fixtures;
use super::logd_restart::{await_line_after, oldest_after};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The least history entries logd takes over in a complete handover. A boot
/// logs more lines than that before logd starts, and init-logd's 32 KiB of
/// history holds more than that of the lines a boot writes, beside a flood
/// that drops only its own.
const ENTRIES_MIN: u64 = 32;

/// The least console bytes one of the flood's messages of control characters
/// costs init-logd: each byte but the newline as a four-byte escape, its line's
/// prefix left out.
const ESCAPES_CONSOLE_BYTES: u64 = 4 * (syscall_abi::MSG_DATA_WORDS_MAX as u64 * 8 - 1);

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
    let (_, [taken, escapes, refused, us]) = oldest_after(query, flooded_us, phase, |line| {
        let counts = std::str::from_utf8(line.strip_prefix(FLOOD_LINE)?).ok()?;
        let (taken, rest) = counts.split_once(" escapes=")?;
        let (escapes, rest) = rest.split_once(" refused=")?;
        let (refused, us) = rest.split_once(" us=")?;
        Some([
            taken.parse::<u64>().ok()?,
            escapes.parse().ok()?,
            refused.parse().ok()?,
            us.parse().ok()?,
        ])
    })
    .unwrap_or_else(|| panic!("{phase}: initflood's line gives no counts"));
    assert!(
        escapes > 0,
        "{phase}: init-logd took {taken} of the flood's messages, none of them of control \
         characters, and refused {refused}"
    );
    let written = escapes.saturating_mul(ESCAPES_CONSOLE_BYTES);
    let most = most_taken_in(us);
    assert!(
        written <= most,
        "{phase}: init-logd took {escapes} messages of control characters, at least {written} \
         console bytes, in {us} us, where its budget lets one sender write {most}, and refused \
         {refused}"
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
         taken, at least {written} console bytes of the {most} its {us} us allow, and {refused} \
         refused"
    );
}
