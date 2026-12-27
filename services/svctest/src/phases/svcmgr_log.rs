// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/svcmgr_log.rs

//! svcmgr serves requests while its log sink answers nothing
//! (`services/svcmgr/README.md` § Log sender).
//!
//! The phase stops every thread of logd's through the debug authority and has
//! svcmgr log a line for each of a few requests, which svcmgr answers on the
//! one thread that also serves its deaths and timers. Each must be answered well
//! inside the bound a log call to a receiver that does not answer waits out
//! (`log::LOG_CALL_TIMEOUT_MS`), and once logd runs again its history must hold
//! each line once, in the order svcmgr logged them, each but the first stamped
//! with the time of its request rather than of its receipt. The first is the one
//! svcmgr's log sender is sending while logd is stopped, and a message's age
//! leaves out the time its call waits for logd (`ipc::stream_labels`). A later
//! line's call waits too, for the running logd, so no exact stamp is required:
//! the phase holds logd stopped for [`HOLD`] after the last request, and a line
//! must be stamped before logd ran again, as one stamped at its receipt is not.

use std::time::{Duration, Instant};

use crate::bootstrap::Caps;
use crate::runner::Phase;
use crate::suspend::Suspended;

/// The phase, which runs after the svcmgr phases.
pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: log_sink_stopped_phase,
    }]
}

/// The phase's name.
const PHASE: &str = "svcmgr_log_sink_stopped";

/// The table slot the first key names, far past svcmgr's table: svcmgr
/// refuses a stop of it and logs the key and the slot before it replies
/// (`services/svcmgr/src/stop.rs` `handle_stop_candidate`). No other phase
/// names these slots, so each line in logd's history is this phase's.
const FIRST_SLOT: u64 = 7000;

/// The slots of the requests made while logd is stopped: a log call that
/// waited would hold the first, and the later ones show that svcmgr goes on.
const SLOTS: [u64; 4] = [7001, 7002, 7003, 7004];

/// The slot of the first of them, whose line svcmgr's log sender sends while
/// logd is stopped.
const FIRST_SENT: u64 = SLOTS[0];

/// How long logd stays stopped after the last request: far longer than a
/// queued line can be stamped late, by its age's rounding
/// (`ipc::stream_labels::AGE_UNIT_SHIFT`) and its call's wait for a running
/// logd, and, with the requests, inside the bound of the first line's call.
const HOLD: Duration = Duration::from_secs(1);

/// How long svcmgr may take to answer one request with logd stopped: well
/// below the time one log call to a silent receiver takes, and well above
/// what a loaded host takes to schedule svcmgr. A test wait bound.
const ANSWER_BOUND: Duration = Duration::from_millis(2000);

/// See the module documentation.
fn log_sink_stopped_phase(caps: &Caps)
{
    let (authority, stop_cap) = (caps.debug_authority, caps.stop_authority);
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    assert_ne!(stop_cap, 0, "{PHASE}: no stop authority");
    assert_ne!(caps.logd_query, 0, "{PHASE}: no logd.query seed");
    let logd = super::crash::badge_named(authority, b"logd")
        .unwrap_or_else(|| panic!("{PHASE}: LIST_PROCESSES lists no logd"));

    // One line logd answers first, so svcmgr's next log call has the whole
    // bound to wait: calls after an unanswered one are cut short.
    let answered_us = super::oom::elapsed_us();
    refused_stop(stop_cap, FIRST_SLOT);
    super::logd_restart::await_line_after(
        caps.logd_query,
        &refusal_line(FIRST_SLOT),
        answered_us,
        PHASE,
    );

    let (threads, _) = super::logd_restart::attach(authority, logd, PHASE);
    // svctest logs nothing until logd runs again: its own line would wait too.
    let suspended = Suspended::new(&threads, PHASE);
    let made = SLOTS.map(|slot| {
        let from_us = super::oom::elapsed_us();
        let asked = Instant::now();
        refused_stop(stop_cap, slot);
        (from_us, asked.elapsed(), super::oom::elapsed_us())
    });
    std::thread::sleep(HOLD);
    let resumed_us = super::oom::elapsed_us();
    drop(suspended);
    super::logd_restart::detach(authority, logd, threads, PHASE);

    for (slot, (_, took, _)) in SLOTS.iter().zip(&made)
    {
        assert!(
            *took < ANSWER_BOUND,
            "{PHASE}: svcmgr answered the stop of slot {slot} after {} ms with logd stopped, not \
             within {} ms",
            took.as_millis(),
            ANSWER_BOUND.as_millis()
        );
    }
    for (&slot, &(from_us, _, to_us)) in SLOTS.iter().zip(&made)
    {
        let us = super::logd_restart::await_line_after(
            caps.logd_query,
            &refusal_line(slot),
            from_us,
            PHASE,
        );
        assert!(
            slot == FIRST_SENT || us < resumed_us,
            "{PHASE}: svcmgr's line for slot {slot}, whose request was answered at {to_us} us, is \
             stamped at {us} us, after logd ran again at {resumed_us} us"
        );
    }
    // Every line is there, so one read holds them all, in receipt order.
    let mut received: Vec<u64> = Vec::new();
    super::procmgr::logd_history_each(caps.logd_query, None, |entry| {
        received.extend(SLOTS.iter().filter(|&&slot| {
            let line = refusal_line(slot);
            entry.bytes.windows(line.len()).any(|w| w == line)
        }));
        true
    });
    received.reverse();
    assert_eq!(
        received, SLOTS,
        "{PHASE}: svcmgr's lines reached logd in another order, or not once each"
    );
    let longest = made.iter().map(|(_, took, _)| took.as_millis()).max();
    std::os::seraph::log!(
        "{PHASE}: svcmgr answered {} requests with logd stopped, longest={} ms",
        SLOTS.len(),
        longest.unwrap_or(0)
    );
}

/// Have svcmgr refuse a stop of the first instance in table slot `slot`.
fn refused_stop(stop_cap: u64, slot: u64)
{
    let label = super::svcmgr::stop_candidate(stop_cap, super::svcmgr::service_key(slot, 0));
    assert_eq!(
        label,
        ipc::stop_labels::NO_CANDIDATE,
        "{PHASE}: STOP_CANDIDATE of slot {slot}, past svcmgr's table, replied {label:#x}"
    );
}

/// The part of svcmgr's line for that refusal that names `slot`.
fn refusal_line(slot: u64) -> Vec<u8>
{
    format!("refused: no service in slot {slot}").into_bytes()
}
