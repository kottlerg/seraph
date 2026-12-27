// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/svcmgr_log.rs

//! svcmgr and procmgr serve requests while logd answers nothing
//! (`services/svcmgr/README.md` § Log sender, `services/procmgr/README.md`
//! § Log sender).
//!
//! Each phase stops every thread of logd's through the debug authority and has
//! its server log a line for each of a few requests before the reply: svcmgr,
//! which answers on the one thread that also serves its deaths and timers, and
//! procmgr, whose creates and ends a restart of logd waits on. Each request must
//! be answered well inside the bound a log call to a receiver that does not
//! answer waits out (`log::LOG_CALL_TIMEOUT_MS`), and once logd runs again its
//! history must hold each line once, in the order the server logged them, each
//! but the first stamped with the time of its request rather than of its
//! receipt. The first is the one the server's log sender is sending while logd is
//! stopped, and a message's age leaves out the time its call waits for logd
//! (`ipc::stream_labels`). A later line's call waits too, for the running logd,
//! so no exact stamp is required: the phase holds logd stopped for [`HOLD`] after
//! the last request, and a line must be stamped before logd ran again, as one
//! stamped at its receipt is not.

use std::time::{Duration, Instant};

use ipc::procmgr_labels;

use crate::bootstrap::Caps;
use crate::runner::Phase;
use crate::suspend::Suspended;

/// The phases, which run after the svcmgr phases.
pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: SVCMGR.phase,
            run: |caps| log_sink_stopped(caps, &SVCMGR),
        },
        Phase {
            name: PROCMGR.phase,
            run: |caps| log_sink_stopped(caps, &PROCMGR),
        },
    ]
}

/// A server that must answer while logd is stopped.
struct Server
{
    /// Its phase's name.
    phase: &'static str,
    /// Its name in the phase's messages.
    name: &'static str,
    /// Make the request `n`, which the server refuses with a line logged
    /// before its reply.
    refused: fn(&Caps, u64),
    /// The part of that line that names `n`.
    line: fn(u64) -> String,
}

/// svcmgr refuses a stop of a table slot far past its table, `n`, and logs the
/// key and the slot (`services/svcmgr/src/stop.rs` `handle_stop_candidate`).
const SVCMGR: Server = Server {
    phase: "svcmgr_log_sink_stopped",
    name: "svcmgr",
    refused: refused_stop,
    line: |slot| format!("refused: no service in slot {slot}"),
};

/// procmgr refuses a create of an object `n` bytes past the largest it reads,
/// and logs the length (`services/procmgr/src/main.rs`
/// `check_create_request`).
const PROCMGR: Server = Server {
    phase: "procmgr_log_sink_stopped",
    name: "procmgr",
    refused: refused_create,
    line: |over| format!("create of an object of {} bytes refused", oversize(over)),
};

/// The number of the request made before logd is stopped. No other phase
/// names it or [`REQUESTS`], so each line in logd's history is this phase's.
const BEFORE: u64 = 7000;

/// The numbers of the requests made while logd is stopped: a log call that
/// waited would hold the first, and the later ones show that the server goes
/// on.
const REQUESTS: [u64; 4] = [7001, 7002, 7003, 7004];

/// The first of them, whose line the server's log sender sends while logd is
/// stopped.
const FIRST_SENT: u64 = REQUESTS[0];

/// How long logd stays stopped after the last request: far longer than a
/// queued line can be stamped late, by its age's rounding
/// (`ipc::stream_labels::AGE_UNIT_SHIFT`) and its call's wait for a running
/// logd, and, with the requests, inside the bound of the first line's call.
const HOLD: Duration = Duration::from_secs(1);

/// How long the server may take to answer one request with logd stopped: well
/// below the time one log call to a silent receiver takes, and well above
/// what a loaded host takes to schedule it. A test wait bound.
const ANSWER_BOUND: Duration = Duration::from_millis(2000);

/// See the module documentation.
fn log_sink_stopped(caps: &Caps, server: &Server)
{
    let &Server {
        phase,
        name,
        refused,
        line,
    } = server;
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    assert_ne!(caps.stop_authority, 0, "{phase}: no stop authority");
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let logd = super::crash::badge_named(authority, b"logd")
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no logd"));

    // One line logd answers first, so the server's next log call has the whole
    // bound to wait: calls after an unanswered one are cut short.
    let answered_us = super::oom::elapsed_us();
    refused(caps, BEFORE);
    super::logd_restart::await_line_after(
        caps.logd_query,
        line(BEFORE).as_bytes(),
        answered_us,
        phase,
    );

    let (threads, _) = super::logd_restart::attach(authority, logd, phase);
    // svctest logs nothing until logd runs again: its own line would wait too.
    let suspended = Suspended::new(&threads, phase);
    let made = REQUESTS.map(|n| {
        let from_us = super::oom::elapsed_us();
        let asked = Instant::now();
        refused(caps, n);
        (from_us, asked.elapsed(), super::oom::elapsed_us())
    });
    std::thread::sleep(HOLD);
    let resumed_us = super::oom::elapsed_us();
    drop(suspended);
    super::logd_restart::detach(authority, logd, threads, phase);

    for (n, (_, took, _)) in REQUESTS.iter().zip(&made)
    {
        assert!(
            *took < ANSWER_BOUND,
            "{phase}: {name} answered request {n} after {} ms with logd stopped, not within {} ms",
            took.as_millis(),
            ANSWER_BOUND.as_millis()
        );
    }
    for (&n, &(from_us, _, to_us)) in REQUESTS.iter().zip(&made)
    {
        let us = super::logd_restart::await_line_after(
            caps.logd_query,
            line(n).as_bytes(),
            from_us,
            phase,
        );
        assert!(
            n == FIRST_SENT || us < resumed_us,
            "{phase}: {name}'s line for request {n}, answered at {to_us} us, is stamped at {us} \
             us, after logd ran again at {resumed_us} us"
        );
    }
    // Every line is there, so one read holds them all, in receipt order.
    let mut received: Vec<u64> = Vec::new();
    super::procmgr::logd_history_each(caps.logd_query, None, |entry| {
        received.extend(REQUESTS.iter().filter(|&&n| {
            let line = line(n);
            entry
                .bytes
                .windows(line.len())
                .any(|w| w == line.as_bytes())
        }));
        true
    });
    received.reverse();
    assert_eq!(
        received, REQUESTS,
        "{phase}: {name}'s lines reached logd in another order, or not once each"
    );
    let longest = made.iter().map(|(_, took, _)| took.as_millis()).max();
    std::os::seraph::log!(
        "{phase}: {name} answered {} requests with logd stopped, longest={} ms",
        REQUESTS.len(),
        longest.unwrap_or(0)
    );
}

/// Have svcmgr refuse a stop of the first instance in table slot `slot`.
fn refused_stop(caps: &Caps, slot: u64)
{
    let key = super::svcmgr::service_key(slot, 0);
    let label = super::svcmgr::stop_candidate(caps.stop_authority, key);
    assert_eq!(
        label,
        ipc::stop_labels::NO_CANDIDATE,
        "STOP_CANDIDATE of slot {slot}, past svcmgr's table, replied {label:#x}"
    );
}

/// The length of an object `over` bytes past the largest procmgr reads.
fn oversize(over: u64) -> u64
{
    procmgr_labels::READ_VERIFIED_IMAGE_MAX.saturating_add(over)
}

/// Have procmgr refuse a create of an object [`oversize`] of `over` bytes long.
/// It refuses the length before it uses a capability, so spare ones stand in for the file and
/// the creator endpoint.
fn refused_create(_caps: &Caps, over: u64)
{
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let spare = || {
        syscall::cap_derive(procmgr, syscall::RIGHTS_EP_SEND)
            .unwrap_or_else(|e| panic!("deriving a spare cap failed ({e})"))
    };
    let reply = super::procmgr::create_call(
        procmgr,
        procmgr_labels::CREATE_FROM_FILE,
        &[oversize(over)],
        "/system/tests/fixtures/programs/spawn-target",
        &[spare(), spare()],
    )
    .unwrap_or_else(|e| panic!("CREATE_FROM_FILE of an oversize object failed, err={e}"));
    assert_eq!(
        reply.label,
        ipc::procmgr_errors::INVALID_ARGUMENT,
        "CREATE_FROM_FILE of an object of {} bytes",
        oversize(over)
    );
}
