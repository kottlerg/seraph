// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/svcmgr_log.rs

//! svcmgr, procmgr and the `stopsrc` fixture serve requests while logd answers
//! nothing (`services/svcmgr/README.md` § Log sender,
//! `services/procmgr/README.md` § Log sender,
//! `services/fixtures/service-modes/README.md` § stopsrc).
//!
//! Each phase stops every thread of logd's through the debug authority.
//!
//! Two have their server log a line for each of a few requests before the
//! reply: svcmgr's stop thread, the one thread that serves its stops, and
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
//!
//! The third has svcmgr's main thread, which serves its deaths, clients and
//! timers and logs no line for a client's request, route the death of a
//! fixture, which it logs before and after the restart, and then requires it to
//! answer a client.
//!
//! The fourth makes the calls oomd's acts make of the `stopsrc` fixture while
//! its gate is set. A phase that holds memory critical across a restart of logd
//! relies on their answers (`super::oom::critical_window`): a source that does
//! not answer is passed over, and oomd stops the `memhog` fixture past it.

use std::time::{Duration, Instant};

use ipc::{procmgr_labels, stopsrc_labels as src};
use svctest_fixtures::Fixture;

use super::fixtures;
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
            name: DEATH_PHASE,
            run: death_with_log_sink_stopped,
        },
        Phase {
            name: PROCMGR.phase,
            run: |caps| log_sink_stopped(caps, &PROCMGR),
        },
        Phase {
            name: GATE_PHASE,
            run: gate_with_log_sink_stopped,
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
/// key and the slot (`services/svcmgr/src/stop.rs` `refuse`).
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

/// The phase of svcmgr's main thread.
const DEATH_PHASE: &str = "svcmgr_log_sink_stopped_death";

/// The fixture whose death the phase has svcmgr route. Its instance takes its
/// bootstrap round, which svcmgr's main thread serves, before its first log
/// call, so the restart does not wait on logd through it.
const DEATH_FIXTURE: &str = "crasher-worker";

/// How long svcmgr's main thread may take, from the reply to the stop, to
/// restart the fixture and answer a client with logd stopped: less than one log
/// call to a silent receiver takes (`log::LOG_CALL_TIMEOUT_MS`, 5 s), and
/// otherwise as long as can be, since a restart waits on procmgr and vfsd. A
/// test wait bound.
const DEATH_BOUND: Duration = Duration::from_millis(4500);

/// How often the phase looks for the restarted instance.
const DEATH_POLL: Duration = Duration::from_millis(10);

/// With logd stopped, have a stop end [`DEATH_FIXTURE`]: svcmgr's main thread
/// must restart it, logging the death first and the restart last, and then
/// answer a client, within [`DEATH_BOUND`]. The restarted instance's key in
/// `LIST_CANDIDATES`, which the stop thread answers, shows that the main thread
/// is past the first line, and the answer that it is past the last.
fn death_with_log_sink_stopped(caps: &Caps)
{
    let phase = DEATH_PHASE;
    if !fixtures::staged(Fixture::CrasherWorker)
    {
        fixtures::skip(phase, Fixture::CrasherWorker);
        return;
    }
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    assert_ne!(caps.stop_authority, 0, "{phase}: no stop authority");
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let logd = super::crash::badge_named(authority, b"logd")
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no logd"));
    let listed_key = || {
        super::svcmgr::list_candidates(caps.stop_authority, phase)
            .iter()
            .find(|c| c.name == DEATH_FIXTURE)
            .map(|c| c.key)
    };
    let key =
        listed_key().unwrap_or_else(|| panic!("{phase}: LIST_CANDIDATES lists no {DEATH_FIXTURE}"));

    // As in `log_sink_stopped`.
    let answered_us = super::oom::elapsed_us();
    refused_stop(caps, BEFORE);
    super::logd_restart::await_line_after(
        caps.logd_query,
        (SVCMGR.line)(BEFORE).as_bytes(),
        answered_us,
        phase,
    );

    let (threads, _) = super::logd_restart::attach(authority, logd, phase);
    let suspended = Suspended::new(&threads, phase);
    let from_us = super::oom::elapsed_us();
    let label = super::svcmgr::stop_candidate(caps.stop_authority, key);
    let stopped = Instant::now();
    let mut restarted = false;
    while !restarted && stopped.elapsed() < DEATH_BOUND
    {
        std::thread::sleep(DEATH_POLL);
        restarted = listed_key().is_some_and(|now| now != key);
    }
    let left = DEATH_BOUND.saturating_sub(stopped.elapsed()).as_millis();
    let answered = super::svcmgr::answers_query(u32::try_from(left).unwrap_or(u32::MAX).max(1));
    let took = stopped.elapsed();
    drop(suspended);
    super::logd_restart::detach(authority, logd, threads, phase);

    assert_eq!(
        label,
        ipc::stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE({DEATH_FIXTURE}) replied {label:#x}"
    );
    assert!(
        restarted && answered,
        "{phase}: with logd stopped, svcmgr's main thread did not restart {DEATH_FIXTURE} \
         ({restarted}) and answer a client ({answered}) within {} ms, took={} ms",
        DEATH_BOUND.as_millis(),
        took.as_millis()
    );
    for line in ["service died: ", "service restarted: "]
    {
        super::logd_restart::await_line_after(
            caps.logd_query,
            format!("{line}{DEATH_FIXTURE}").as_bytes(),
            from_us,
            phase,
        );
    }
    std::os::seraph::log!(
        "{phase}: svcmgr's main thread restarted {DEATH_FIXTURE} and answered with logd stopped, \
         took={} ms",
        took.as_millis()
    );
}

/// The phase of the `stopsrc` fixture's gate.
const GATE_PHASE: &str = "stopsrc_log_sink_stopped";

/// How many acts of oomd's the phase makes the calls of: a log call that waited
/// would hold the first, and the second shows that the fixture goes on.
const ACTS: usize = 2;

/// What the fixture answered to the two calls of one act, a list of its
/// candidates and a stop of the gate, and how long each took.
struct Act
{
    listed: bool,
    list_took: Duration,
    label: u64,
    stop_took: Duration,
}

/// With logd stopped and the `stopsrc` fixture's gate set, make the calls of
/// [`ACTS`] acts of oomd's: each list must name the gate and each stop of it be
/// refused, each within [`ANSWER_BOUND`], as long as oomd waits for a source
/// (`services/oomd/src/source.rs` `CALL_TIMEOUT_MS`).
fn gate_with_log_sink_stopped(caps: &Caps)
{
    let phase = GATE_PHASE;
    if !fixtures::staged(Fixture::Stopsrc)
    {
        fixtures::skip(phase, Fixture::Stopsrc);
        return;
    }
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    assert_ne!(caps.stop_authority, 0, "{phase}: no stop authority");
    let logd = super::crash::badge_named(authority, b"logd")
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no logd"));
    let mut source = 0;
    for (name, _, cap) in super::svcmgr::list_stop_sources(caps.stop_authority, phase)
    {
        if name == "stopsrc"
        {
            source = cap;
        }
        else
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    assert_ne!(source, 0, "{phase}: LIST_STOP_SOURCES lists no stopsrc");
    let gate_key = || {
        super::svcmgr::list_candidates(source, phase)
            .iter()
            .find(|c| c.name.as_bytes() == src::GATE_NAME)
            .map(|c| c.key)
    };
    // The fixture logs the gate it sets to a running logd, so its next log call
    // would have the whole bound to wait: calls after an unanswered one are cut
    // short.
    let fixture = super::svcmgr::provided_endpoint(src::NAME, phase);
    let _ = super::oom::src_call(fixture, src::GATE, &[1], phase, "stopsrc GATE set");
    let key = gate_key().unwrap_or_else(|| panic!("{phase}: stopsrc lists no gate"));

    let (threads, _) = super::logd_restart::attach(authority, logd, phase);
    // As in `log_sink_stopped`.
    let suspended = Suspended::new(&threads, phase);
    let acts = [(); ACTS].map(|()| {
        let asked = Instant::now();
        let listed = gate_key() == Some(key);
        let list_took = asked.elapsed();
        let asked = Instant::now();
        let label = super::svcmgr::stop_candidate(source, key);
        Act {
            listed,
            list_took,
            label,
            stop_took: asked.elapsed(),
        }
    });
    drop(suspended);
    super::logd_restart::detach(authority, logd, threads, phase);
    let _ = super::oom::src_call(fixture, src::GATE, &[0], phase, "stopsrc GATE withdrawn");
    let _ = syscall::cap_delete(fixture);
    let _ = syscall::cap_delete(source);

    for (n, act) in acts.iter().enumerate()
    {
        assert!(
            act.listed && act.label == ipc::stop_labels::UNAVAILABLE,
            "{phase}: with logd stopped, act {n} found the gate listed={}, and its stop replied \
             {:#x}",
            act.listed,
            act.label
        );
        assert!(
            act.list_took < ANSWER_BOUND && act.stop_took < ANSWER_BOUND,
            "{phase}: with logd stopped, stopsrc answered act {n}'s list after {} ms and its stop \
             of the gate after {} ms, not each within {} ms: oomd would pass the gate by",
            act.list_took.as_millis(),
            act.stop_took.as_millis(),
            ANSWER_BOUND.as_millis()
        );
    }
    let longest = acts
        .iter()
        .map(|act| act.list_took.max(act.stop_took).as_millis())
        .max();
    std::os::seraph::log!(
        "{phase}: stopsrc held its gate through {ACTS} acts with logd stopped, longest={} ms",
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
