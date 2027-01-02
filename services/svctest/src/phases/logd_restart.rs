// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/logd_restart.rs

//! logd's restart end to end (`docs/supervision.md` § Restart Shapes).
//!
//! The phase kills logd through the debug authority svctest holds: it finds
//! logd by name (`LIST_PROCESSES`), attaches to it (`ATTACH_PROCESS`), checks
//! that the attach reports logd on the core path (`ATTACH_FLAG_NO_CORE`), so
//! the crash service writes no core of it
//! (`services/crashd/docs/operation.md` § Core Dump), and sends its main
//! thread to an unmapped address
//! ([`Suspender::fault`](crate::suspend::Suspender::fault)). The thread
//! faults there, and the fault takes the
//! path any fault of logd takes: memmgr forwards it to the exception class,
//! which procmgr bound to its crash endpoint, where crashd, when the boot
//! stages it, reports it and declines it, and procmgr's own receiver declines
//! it otherwise. logd dies of the fault, and svcmgr restarts it under its
//! recipe's `restart = on_failure`. The phase waits until the new instance's
//! history holds svcmgr's lines about the death, which svcmgr writes once the
//! instance's gate is open, and logs how long the restart took, from the kill to
//! the next instance's creation. The kill is made with logd's serial sink held,
//! and crashd's report of it must be whole in the new instance's history
//! (`super::crash_block`), whose own phase, `logd_crash_block`, runs after this
//! one and restarts logd once more: with `logd_reserve`'s that is the three
//! restarts svcmgr makes in one window (`shared/restart-budget/README.md`). The history must
//! also hold svcmgr's open line of the new instance (`log sink open: logd ...`, `svcmgr_defs::sink_watch`),
//! which svcmgr logs once it reads the instance's gate bit, so the bit reached
//! svcmgr; the `logd_reserve` phase requires it too. It then runs the
//! `logd_death_forward` check again against the new instance: a child's line
//! arrives, and its death, which procmgr forwards to the death queue the new
//! instance registered, retires its slot. That check finds exactly one slot
//! of the child's name, so the instance it reads holds a fresh table, not the
//! one the earlier run of the check left a retired slot in.
//!
//! sessiond opens its sessions again on the new instance: before its wait ends ([`Progress`]), the
//! history must hold sessiond's line `logd ended: <opened> of <held> sessions opened again on the
//! next logd` with the two counts equal, so every session sessiond held at logd's end, apart from
//! one whose `END_SESSION` was in flight, has its endpoint served by the next instance
//! ([`await_sessions_reopened`]). A session svctest opened before the kill, of the operator
//! profile, stays live across the restart: its leader, the leader fixture, logs a line before the
//! kill and one after the new instance serves, and each must reach the history of the instance it
//! was written to in a slot of the session's origin, with the operator profile and the leader's app
//! identity (`QUERY_SLOT_IDENTITY`, [`session_line`]).
//!
//! The new instance reads the wall clock again: before that wait ends, its
//! history must hold its notice
//! `wall clock <RFC 3339 UTC to the second> at uptime <sec.usfrac>`
//! (`services/logd/docs/sinks.md` § Wall time), whose wall time is the one
//! `SystemTime::now()` gives for that uptime, within [`WALL_CLOCK_SLACK_US`].
//! The check reads the notice right after the restart, while logd's slot in
//! the fresh table holds few entries, so no eviction can have taken it.
//!
//! The phase writes no log line between the kill and the new instance's
//! service: a line written while no logd receives waits out its bound. The
//! new instance's table holds no sender's name, and svctest registered its
//! own once, at startup. Its first line after the restart carries
//! `SENDER_NAMED`, which the new instance refuses with `NAME_UNKNOWN` until
//! the name is sent again, so the phase checks that the line is retained once,
//! in a slot named `svctest`
//! (`services/logd/docs/ipc-interface.md` § `stream_labels::STREAM_REGISTER_NAME`).
//! A child then sends the new instance raw stream messages. It first registers
//! an empty name, so its live slot holds none, as a slot a sender created
//! before registering does; then a line without the bit, which no receiver
//! refuses; then a line and a record with the bit, which must be refused and
//! not retained; then, once it has registered a name, a line with the bit,
//! which is accepted.
//!
//! The `logd_reserve` phase before it requires logd's budget node to be a
//! system-reserve node (`services/svcmgr/docs/service-definitions.md`
//! § `reserve`), on the running instance and on the next: each attach must
//! report `ATTACH_FLAG_RESERVE`, so the phase fails whenever logd's recipe
//! leaves it outside the reserve. Between the two it kills logd in the same way
//! while the `memhog` fixture holds memory at the system reserve, and requires
//! the next instance to run and serve before the level falls. While the
//! fixture holds the pool there, memmgr refuses every page to a budget node
//! outside the reserve (`services/memmgr/docs/memory-pool.md` § Distribution
//! policy), and the create of a new process and every first touch of its heap
//! and stacks take fresh pages. The kill frees the old instance's frames,
//! though, and the fixture takes back what others free only at its next tick
//! (`mem_fill::TICK_MS`), so a create that falls in that gap is served from
//! them whatever its node: the restart check shows that a logd in the reserve
//! restarts while memory is critical, and the attach flags are what fail for a
//! logd outside it. The phase attaches to logd before the fill, faults it once
//! the level reads `CRITICAL` and the cold walks and creates of
//! `super::critical_creates` are done, and, still inside the window, waits until the new instance's
//! history holds svcmgr's lines about the death stamped after the kill, which
//! svcmgr writes once it reads the instance's gate bit, so the instance serves
//! ([`serves`], which allocates nothing and writes no log line). The
//! window ends only then (`super::oom::critical_window`): `stopsrc`'s gate
//! holds every act of oomd's off the fixture until svctest withdraws it,
//! however long the restart takes, since svcmgr's stop thread lists `stopsrc`
//! to oomd whatever its main thread does, and `stopsrc` answers oomd for the
//! gate while no logd receives (the `stopsrc_log_sink_stopped` phase,
//! `super::svcmgr_log`). svctest stops the fixture itself when no oomd stops
//! it. The restart thus comes before the stop however slow the host is and
//! however long crashd's report of the fault takes, which logd's death reaches
//! svcmgr only after (its `FAULT_BOUND`, 2 s,
//! `services/crashd/docs/operation.md` § Bounds). oomd's own stop, its grace
//! after the level reads `CRITICAL`, would race that report: a stop svcmgr
//! served first would let the level fall before the restart.
//!
//! The wait inside the window ends on what svcmgr and procmgr do, not on a
//! time the restart must fit in. svcmgr restarts logd on its main thread as
//! soon as it reads the death, and answers no query until that attempt is
//! over. An attempt whose create failed puts the restart in the log sink's
//! memory wait, which counts its retries at `CRITICAL` too and leaves logd down
//! once they are spent (`svcmgr_defs::memory_wait::LOG_SINK_RETRY_LIMIT`). So
//! once procmgr has torn the killed instance down, a svcmgr that answers
//! [`FREE_ANSWERS`] queries over [`FREE_FOR`] while procmgr lists no next
//! instance has not restarted logd ([`next_instance`]), and the window ends
//! with most of the retries left for a restart once the level has fallen. A
//! next instance that ends unserved ends the window as soon as procmgr no
//! longer lists it ([`serves`]); no retry is spent while one runs. In both
//! cases the phase fails once the level has fallen. [`WAIT_BOUND`] after the
//! kill ends a wait that nothing else ends, on a svcmgr that hangs or an
//! instance that never serves. The phase reports the time from the kill to the
//! next instance's creation and sets it no limit. crashd's bounds are times,
//! though, so once the level has fallen the phase judges the report of logd's
//! fault as `logd_restart` does (`super::crash_block`), and logs when a restart
//! that outlasted them left it unchecked.
//!
//! The phase checks that order inside the window: as soon as procmgr lists the
//! next instance ([`next_instance`]), the instance of the fixture that filled
//! memory must still answer that it holds its pages (`super::oom::Hog::holds`).
//! svcmgr stops the fixture by procmgr's destroy of it, which ends it, so an
//! answer after the create shows the restart made before the destroy, whoever
//! asks for the stop. No line of svcmgr's shows it: its log
//! sender keeps a line it logged while no logd received and sends it to the new
//! instance (`services/svcmgr/README.md` § Log sender), and a queued line's
//! stamp is late by the time its own call waits. Once the level has fallen, the
//! phase requires the new instance's history to hold svcmgr's line for its stop
//! of the fixture, stamped after the kill, whose stamp it reports. A create of
//! the next instance that fails in any way, procmgr's refusal for want of
//! memory or any other failure, moves logd's restart into the log sink's
//! memory wait (`svcmgr_defs::memory_wait`), whose timed retry at `CRITICAL`
//! can restart logd inside the window, and whose retry once the level has
//! fallen restarts it after a wait that ran past the window and the stop.
//! Before the order check, the phase therefore fails naming the wait when the
//! new instance's history holds svcmgr's line for a restart the wait made
//! (`svcmgr_defs::memory_wait::WaitedLine`) stamped after the kill: the line
//! names the failure of the create that entered the wait, which the phase
//! reports with the stamp of the stop line. The phase's report dates the
//! restart by the instance's creation, svcmgr's open line's stamp less its
//! gate time ([`await_open_line`]).
//!
//! Before the kill, in the same window, the phase makes the cold walks of
//! `super::critical_creates`, which precede every step that frees frames,
//! and its creates (svctest's own, refused `OUT_OF_MEMORY`, and a reserve
//! creator's, which succeeds); after the kill it faults the `crasher-worker`
//! fixture's worker, whose restart must be held until the level falls and
//! then made, through a call bounded by the time left to [`WAIT_BOUND`] after
//! the kill. Nothing unbounded thus runs between the kill and the window's
//! end. The window is shared
//! because svcmgr restarts memhog at most three times a window and the boot's
//! other memhog windows spend them. crashd logs nothing after its decline of logd's fault
//! until procmgr has torn the old instance down, so the worker's block, when
//! crashd reports it after logd's, reaches logd's next instance whole
//! (`services/crashd/docs/operation.md` § Per Fault).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipc::log_badges::LOG_BADGE_LOGD;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use svcmgr_defs::memory_wait::CreateFailure;

use crate::bootstrap::Caps;
use crate::phases::progress::{Progress, WAIT_BOUND};
use crate::phases::session_servers::ServersUp;
use crate::runner::Phase;
use crate::suspend::Suspender;

/// The logd restart checks, in memory critical and not; see [`super::all`]
/// for their place.
pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "logd_call_bound",
            run: logd_call_bound_phase,
        },
        Phase {
            name: "logd_reserve",
            run: logd_reserve_phase,
        },
        Phase {
            name: "logd_restart",
            run: logd_restart_phase,
        },
        Phase {
            name: "logd_crash_block",
            run: super::crash_block::logd_crash_block_phase,
        },
    ]
}

/// logd's process name: the first word of its recipe's `argv`.
pub(super) const LOGD_NAME: &[u8] = b"logd";

/// The interval at which the phase looks for the restart.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// svcmgr's first and last lines about the death, which it writes once the
/// next instance takes them (`services/svcmgr/src/main.rs`
/// `log_gate_lines`).
const SVCMGR_LINES: [&[u8]; 2] = [b"service died: logd", b"service restarted: logd"];

/// svcmgr's line for its stop of the `memhog` fixture, which it writes once
/// procmgr has stopped the fixture's process (`services/svcmgr/src/stop.rs` `stop`).
const MEMHOG_STOP_LINE: &[u8] = b"stop memhog: stopped for a stop-authority holder";

/// The queries svcmgr's main thread must have answered, each sent with logd's
/// dead instance torn down and followed by a walk that lists no next one, for
/// [`next_instance`] to take logd's restart as not made. svcmgr makes the
/// restart on that thread as soon as it reads the death, and its wait set
/// returns ready members in the order they became ready, so a query sent once
/// the death is posted to svcmgr is answered only after the attempt. One answer
/// would thus do, were the death posted to svcmgr before procmgr's teardown: the
/// kernel posts it to each process that watches the thread in turn, so a query
/// may overtake the post to svcmgr. The count and [`FREE_FOR`] cover that gap and
/// nothing else, and both are required, so a stall of the whole guest between
/// two answers does not pass for a free svcmgr. A test wait bound.
const FREE_ANSWERS: u32 = 20;

/// How long, from the first to the last, the answers of [`FREE_ANSWERS`] must
/// span at least: the time of two of the ten timed retries of the log sink's
/// memory wait (`svcmgr_defs::memory_wait::LOG_SINK_RETRY_LIMIT`), so most are
/// left for a restart once the level has fallen. A test wait bound.
const FREE_FOR: Duration =
    Duration::from_millis(svcmgr_defs::memory_wait::MEMORY_RETRY_MS).saturating_mul(2);

/// How much later than `super::procmgr::LOGD_CALL_BOUND` the
/// `logd_call_bound` phase lets its call return: the kernel's timeout tick and
/// the phase's own scheduling. A test wait bound.
const CALL_BOUND_SLACK: Duration = Duration::from_millis(1000);

/// Require svctest's logd query call (`super::procmgr::try_logd_query_call`)
/// to fail within its bound, `super::procmgr::LOGD_CALL_BOUND`, against an
/// endpoint svctest holds the receive side of and never receives on, as the
/// master log endpoint is while no logd instance receives: the restart phases'
/// waits poll a restarting logd through it, so an unbounded call there would
/// hold svctest from its failure line and its shutdown request.
fn logd_call_bound_phase(_: &Caps)
{
    let phase = "logd_call_bound";
    let endpoint =
        std::os::seraph::create_endpoint().unwrap_or_else(|| panic!("{phase}: an endpoint"));
    let bound = super::procmgr::LOGD_CALL_BOUND;
    let start = Instant::now();
    let result =
        super::procmgr::try_logd_query_call(endpoint, &ipc::log_query::slots_request(None));
    let took = start.elapsed();
    let _ = syscall::cap_delete(endpoint);
    let Err(failure) = result
    else
    {
        panic!("{phase}: a query no one received was answered");
    };
    assert!(
        took >= bound.saturating_sub(CALL_BOUND_SLACK),
        "{phase}: the query failed after {} ms, before its {} ms bound ({failure})",
        took.as_millis(),
        bound.as_millis()
    );
    assert!(
        took < bound.saturating_add(CALL_BOUND_SLACK),
        "{phase}: the query failed after {} ms, not within its {} ms bound and {} ms ({failure})",
        took.as_millis(),
        bound.as_millis(),
        CALL_BOUND_SLACK.as_millis()
    );
    std::os::seraph::log!(
        "logd_call_bound: an unanswered query failed after {} ms",
        took.as_millis()
    );
}

/// Kill logd while memory is critical and require its next instance to run
/// and serve before the level falls (see the module documentation).
pub fn logd_reserve_phase(caps: &Caps)
{
    let phase = "logd_reserve";
    if !super::fixtures::staged(svctest_fixtures::Fixture::Memhog)
    {
        super::fixtures::skip(phase, svctest_fixtures::Fixture::Memhog);
        return;
    }
    if !super::oom::gate_staged(phase)
    {
        return;
    }
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let up = ServersUp::await_all(caps, phase);
    let killed = super::crash::badge_named(authority, LOGD_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no logd"));
    let (threads, flags) = attach(authority, killed, phase);
    require_reserve(flags, phase, "the running");
    let mut creates = super::critical_creates::Checks::prepare(phase, authority);
    let suspender = Suspender::new(phase);
    let memhog = super::oom::Hog::find(phase);
    let mut killed_us = 0;
    let mut teardown = Teardown::of(threads.first().copied().unwrap_or(0));
    let mut next = None;
    let mut held = false;
    let mut served = Served::default();
    super::oom::critical_window(caps, up, phase, || {
        creates.cold_walks();
        creates.creates();
        killed_us = super::oom::elapsed_us();
        teardown.ran_us = killed_us;
        fault_main(&suspender, &threads, phase);
        creates.fault_worker(ms_left(killed_us));
        next = next_instance(authority, killed, killed_us, &mut teardown);
        if let Some(next) = &next
        {
            held = memhog.holds(ms_left(killed_us));
            served = serves(authority, caps.logd_query, (killed, killed_us), next);
        }
    });
    drop(memhog);
    // The level has fallen, so memhog has been stopped by now.
    let fallen_us = super::oom::elapsed_us();
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
    await_restart(caps.logd_query, authority, killed, phase);
    reject_waited_restart(caps.logd_query, killed_us, phase);
    assert!(
        served.restarted,
        "{phase}: logd was killed at {killed_us} us and, while memhog held memory critical, \
         svcmgr made no next instance, or the one it made ended or never served (first listed at \
         {:?} us, the level read fallen by {fallen_us} us)",
        next.map(|next| next.listed_us)
    );
    let report = super::crash_block::await_report(
        caps.logd_query,
        &super::crash_block::Killed {
            badge: killed,
            at_us: killed_us,
            listed_for: teardown.listed_for,
            answered_us: served.answered_us,
        },
        phase,
    );
    let created_us = await_open_line(caps.logd_query, killed_us, phase);
    let stopped_us =
        line_after(caps.logd_query, MEMHOG_STOP_LINE, killed_us).unwrap_or_else(|why| {
            panic!(
                "{phase}: logd's next instance, created at {created_us} us, holds no {:?} line \
                 stamped after {killed_us} us (the level read fallen by {fallen_us} us): {why}",
                String::from_utf8_lossy(MEMHOG_STOP_LINE)
            )
        });
    assert!(
        held,
        "{phase}: memhog no longer held its pages once procmgr listed logd's next instance, \
         created at {created_us} us, so the restart was not made while memory was critical \
         (svcmgr's stop of memhog is stamped {stopped_us} us, and the level read fallen by \
         {fallen_us} us)"
    );
    let next = super::crash::badge_named(authority, LOGD_NAME)
        .filter(|&badge| badge != killed)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no next logd"));
    let (threads, flags) = attach(authority, next, phase);
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
    require_reserve(flags, phase, "the restarted");
    let took = created_us.saturating_sub(killed_us) / 1000;
    let lead = stopped_us.saturating_sub(created_us) / 1000;
    std::os::seraph::log!(
        "logd_reserve: logd restarted at critical memory, took={took} ms lead={lead} ms"
    );
    std::os::seraph::log!("logd_reserve: the report of logd's fault {report}");
    creates.finish(phase);
}

/// Fail `phase` naming the log sink's memory wait when logd's history, read
/// through `query`, holds svcmgr's line for a restart of logd the wait made
/// (`svcmgr_defs::memory_wait::WaitedLine`) stamped at or after `killed_us`:
/// the failure of the create that entered the wait, and the stamp of the stop of
/// memhog (see the module documentation).
fn reject_waited_restart(query: u64, killed_us: u64, phase: &str)
{
    let waited = oldest_after(query, killed_us, phase, |bytes| {
        svcmgr_defs::memory_wait::read_waited(bytes, LOGD_NAME)
    });
    if let Some((waited_us, waited)) = waited
    {
        let stop = oldest_after(query, killed_us, phase, |bytes| {
            contains(bytes, MEMHOG_STOP_LINE).then_some(())
        })
        .map_or_else(
            || String::from("the history holds no stop of memhog"),
            |(stopped_us, ())| format!("svcmgr's stop of memhog is stamped {stopped_us} us"),
        );
        let class = match waited.first_cause.failure()
        {
            CreateFailure::OutOfMemory => "procmgr refused it for want of memory",
            CreateFailure::NotRead => "logd's binary was not read",
            CreateFailure::NotReleased => "the last logd was not torn down",
            CreateFailure::Other => "it failed other than for want of memory",
        };
        panic!(
            "{phase}: svcmgr restarted logd through the log sink's memory wait, after {} timed \
             retries (its line stamped at {waited_us} us), entered when the create of logd's next \
             instance failed: {class} ({}); {stop}",
            waited.timed_retries, waited.first_cause
        );
    }
}

/// Kill logd, wait for its next instance, and check the new instance's
/// history and its death forward (see the module documentation).
pub fn logd_restart_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "logd_restart: no debug authority");
    assert_ne!(caps.logd_query, 0, "logd_restart: no logd.query seed");
    let killed = super::crash::badge_named(authority, LOGD_NAME)
        .expect("logd_restart: LIST_PROCESSES lists no logd");
    let operator = super::sessiond::operator(caps, "logd_restart");
    let mut session = super::sessiond::Session::open(operator, "logd_restart");
    session_line(
        caps.logd_query,
        &mut session,
        SESSION_LINES[0],
        "logd_restart",
    );
    let (killed_us, report) = super::crash_block::kill_logd(caps, killed, "logd_restart");
    await_restart(caps.logd_query, authority, killed, "logd_restart");
    let created_us = await_open_line(caps.logd_query, killed_us, "logd_restart");
    let took = created_us.saturating_sub(killed_us) / 1000;
    std::os::seraph::log!("logd_restart: logd restarted in {took} ms");
    std::os::seraph::log!("logd_restart: the report of logd's fault {report}");
    await_sessions_reopened(caps.logd_query, killed_us, "logd_restart");
    check_first_line_named(caps.logd_query);
    check_wall_clock_notice(caps.logd_query);
    std::os::seraph::log!("logd_restart: the new instance's wall clock notice agrees with timed");
    check_name_probe(caps.logd_query);
    session_line(
        caps.logd_query,
        &mut session,
        SESSION_LINES[1],
        "logd_restart",
    );
    session.close("logd_restart");
    std::os::seraph::log!("logd_restart: a live session's lines arrive across the restart");
    super::procmgr::logd_death_forward_phase(caps);
}

/// The lines the `logd_restart` phase's session leader logs, before the kill
/// and after the restart.
const SESSION_LINES: [&str; 2] = [
    "logd_restart: a session line before the restart",
    "logd_restart: a session line after the restart",
];

/// Have `session`'s leader log `line` (the leader fixture's `log`) and
/// require logd's history, read through `query`, to hold it before
/// [`Progress`] ends the wait, in a slot of a session's origin whose profile is the
/// session's, the operator profile, and whose app identity, once logd has
/// asked procmgr, is the leader fixture's app and entry
/// (`services/logd/docs/sinks.md` § Session origin, § Sender identity).
/// After the restart, the slot is the next instance's: sessiond opened the
/// session's endpoint again on it, and the leader's line reaches it there.
fn session_line(query: u64, session: &mut super::sessiond::Session, line: &str, phase: &str)
{
    session.send(&format!("log {line}"), phase);
    session.expect("log: sent", phase);
    let mut progress = Progress::new(query);
    let serial = loop
    {
        let mut found = None;
        progress.read(|entry| {
            if entry.origin == ipc::log_query::ORIGIN_LIVE && contains(entry.bytes, line.as_bytes())
            {
                found = Some(entry.serial);
            }
        });
        if let Some(serial) = found
        {
            break serial;
        }
        if let Some(why) = progress.ended()
        {
            panic!("{phase}: logd's history holds no session line {line:?}: {why}");
        }
        std::thread::sleep(POLL_INTERVAL);
    };
    let slot = super::logd_sessions::slots(query, phase)
        .into_iter()
        .find(|entry| entry.serial == serial)
        .unwrap_or_else(|| panic!("{phase}: QUERY_SLOTS lists no slot of serial {serial}"));
    assert_ne!(
        slot.session, 0,
        "{phase}: the session leader's line {line:?} is of the system's origin"
    );
    let reply =
        super::procmgr::logd_query_call(query, &ipc::log_query::origin_request(slot.session));
    let origin = ipc::log_query::origin_entry(&reply).unwrap_or_else(|| {
        panic!(
            "{phase}: QUERY_ORIGIN of the leader's session replied {:#x}",
            reply.label
        )
    });
    assert_eq!(
        origin.profile(),
        super::sessiond::OPERATOR_PROFILE,
        "{phase}: the leader's slot is of another session's origin"
    );
    check_leader_identity(query, serial, phase);
}

/// Require `QUERY_SLOT_IDENTITY` of the slot `serial`, through `query`, to
/// answer the leader fixture's app and entry before [`Progress`] ends the
/// wait, pending until logd's asker has had procmgr's answer.
fn check_leader_identity(query: u64, serial: u64, phase: &str)
{
    use ipc::log_query::{SlotIdentity, slot_identity_request};
    use svctest_fixtures::apps::{LEADER_APP, LEADER_ENTRY};
    let mut progress = Progress::new(query);
    loop
    {
        let reply = super::procmgr::logd_query_call(query, &slot_identity_request(serial));
        progress.look();
        match SlotIdentity::decode(&reply)
        {
            Some(SlotIdentity::Pending) if progress.ended().is_none() =>
            {
                std::thread::sleep(POLL_INTERVAL);
            }
            Some(SlotIdentity::Recorded {
                identifier, entry, ..
            }) =>
            {
                assert_eq!(
                    (identifier, entry),
                    (LEADER_APP.as_bytes(), LEADER_ENTRY.as_bytes()),
                    "{phase}: the leader's slot carries another app's identity"
                );
                return;
            }
            other => panic!(
                "{phase}: QUERY_SLOT_IDENTITY of the leader's slot answered {other:?} (label {:#x}), \
                 not the leader's app",
                reply.label
            ),
        }
    }
}

/// The text sessiond's line about the logd it saw end starts with.
const SESSIONS_REOPENED_PREFIX: &[u8] = b"logd ended: ";

/// The two counts of a sessiond line `logd ended: <opened> of <held> sessions
/// ...` in `bytes`: `None` when `bytes` holds no such line or its counts are no
/// numbers.
fn reopened_counts(bytes: &[u8]) -> Option<(u64, u64)>
{
    let start = bytes
        .windows(SESSIONS_REOPENED_PREFIX.len())
        .position(|w| w == SESSIONS_REOPENED_PREFIX)?;
    let text =
        core::str::from_utf8(bytes.get(start.saturating_add(SESSIONS_REOPENED_PREFIX.len())..)?)
            .ok()?;
    let mut words = text.split_whitespace();
    let opened = words.next()?.parse().ok()?;
    (words.next()? == "of").then_some(())?;
    let held = words.next()?.parse().ok()?;
    Some((opened, held))
}

/// Wait, until [`Progress`] ends the wait, for the history of logd's instance
/// after the kill at `killed_us`, read through `query`, to hold sessiond's
/// line that it opened its sessions again on the next logd, and assert that
/// it opened every session it held. `phase` names the phase in a failure.
fn await_sessions_reopened(query: u64, killed_us: u64, phase: &str)
{
    let mut progress = Progress::new(query);
    loop
    {
        let mut counts = Vec::new();
        progress.read(|entry| {
            if entry.us >= killed_us
                && entry.origin == ipc::log_query::ORIGIN_LIVE
                && let Some(found) = reopened_counts(entry.bytes)
            {
                counts.push(found);
            }
        });
        if !counts.is_empty()
        {
            for (opened, held) in counts
            {
                assert_eq!(
                    opened, held,
                    "{phase}: sessiond opened {opened} of its {held} sessions again on the next \
                     logd"
                );
            }
            return;
        }
        if let Some(why) = progress.ended()
        {
            panic!(
                "{phase}: logd's history holds no sessiond line \"logd ended: \" stamped after \
                 {killed_us} us: {why}"
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// The text every wall clock notice of logd's starts with.
const WALL_CLOCK_PREFIX: &[u8] = b"wall clock ";

/// How far the wall time of logd's notice may be from the one svctest
/// reckons for its uptime: the notice is to the second, and svctest reads
/// timed's wall time and the uptime in two calls. An offset read wrong, or a
/// notice whose uptime is not its wall time's, is off by the uptime, a
/// minute and more by this phase.
const WALL_CLOCK_SLACK_US: u64 = 2_000_000;

/// Wait, until [`Progress`] ends the wait, for the new instance's history,
/// read through `query`, to hold its wall clock notice, and check the notice
/// against the wall time `SystemTime::now()` gives for the uptime it names
/// (see the module documentation).
fn check_wall_clock_notice(query: u64)
{
    let mut progress = Progress::new(query);
    let mut last = None;
    let notice = loop
    {
        let mut notice = None;
        let read = super::procmgr::try_logd_history_of(query, Some(LOG_BADGE_LOGD), |entry| {
            if entry.bytes.starts_with(WALL_CLOCK_PREFIX)
            {
                notice = Some(String::from_utf8_lossy(entry.bytes).trim_end().to_owned());
                return false;
            }
            true
        });
        match (read, notice)
        {
            (Ok(()), Some(notice)) => break notice,
            (Ok(()), None) =>
            {}
            (Err(e), _) => last = Some(e),
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "logd_restart: the new instance logged no wall clock notice: {why}{}",
                last_failure(last.as_deref())
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    };
    let uptime = notice
        .rsplit_once(" at uptime ")
        .and_then(|(_, up)| up.split_once('.'))
        .and_then(|(secs, frac)| {
            let secs = secs.parse::<u64>().ok()?;
            let frac = frac.parse::<u64>().ok().filter(|_| frac.len() == 6)?;
            secs.checked_mul(1_000_000)?.checked_add(frac)
        })
        .unwrap_or_else(|| panic!("logd_restart: logd's notice {notice:?} names no uptime"));
    let up_now = super::oom::elapsed_us();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_micros()).ok())
        .filter(|&us| us > up_now)
        .expect("logd_restart: SystemTime::now() gives no wall time");
    // The wall time svctest reckons for the notice's uptime.
    let reckoned = now.saturating_sub(up_now).saturating_add(uptime);
    let lowest = reckoned.saturating_sub(WALL_CLOCK_SLACK_US);
    let agrees = (0..=2 * WALL_CLOCK_SLACK_US / 1_000_000).any(|s| {
        let wall = lowest.saturating_add(s.saturating_mul(1_000_000));
        logd_codec::wall::wall_clock_text(wall, uptime).as_str() == notice
    });
    assert!(
        agrees,
        "logd_restart: logd's notice {notice:?} is not {:?} within {WALL_CLOCK_SLACK_US} us",
        logd_codec::wall::wall_clock_text(reckoned, uptime).as_str()
    );
}

/// The start of svctest's first line after the restart.
const FIRST_LINE: &[u8] = b"logd_restart: logd restarted in ";

/// svctest's own display name, which it registered at startup.
const SVCTEST_NAME: &[u8] = b"svctest";

/// Check that svctest's first line after the restart ([`FIRST_LINE`]), sent
/// with `SENDER_NAMED` to a table that held no name for svctest, is retained
/// once, in the history of svctest's live slot, which holds svctest's name: the
/// new instance refused the line until svctest's log client sent the name
/// again, and retained it once resent.
fn check_first_line_named(query: u64)
{
    use ipc::log_query::SLOT_LIVE;

    let first_lines = |history: Vec<(u8, Vec<u8>)>| {
        history
            .iter()
            .filter(|(_, bytes)| bytes.starts_with(FIRST_LINE))
            .count()
    };
    let retained = first_lines(super::procmgr::logd_history(query, None));
    assert_eq!(
        retained, 1,
        "logd_restart: the first line after the restart is retained {retained} times, not once"
    );
    let named: Vec<u64> = super::procmgr::logd_slots(query)
        .into_iter()
        .filter(|(_, state, _, name)| *state == SLOT_LIVE && name == SVCTEST_NAME)
        .map(|(badge, _, _, _)| badge)
        .collect();
    let &[badge] = named.as_slice()
    else
    {
        panic!(
            "logd_restart: {} live slots named svctest, not one",
            named.len()
        );
    };
    assert_eq!(
        first_lines(super::procmgr::logd_history(query, Some(badge))),
        1,
        "logd_restart: the first line after the restart is not in svctest's named slot"
    );
}

/// Role token of [`name_probe_child_main`].
const NAME_PROBE_ROLE: &str = "logd-name-probe-child";

/// The name [`name_probe_child_main`] registers once its refused messages are
/// sent.
const NAME_PROBE_NAME: &[u8] = b"svctest-logd-name-probe";

/// The probe child's exit code once every reply was the one expected; a
/// failed check panics, so the exit code differs.
const NAME_PROBE_EXIT_CODE: i32 = 0x2b;

/// The probe child's line without `SENDER_NAMED`, which logd accepts.
const PROBE_UNNAMED: &[u8] = b"name probe: a line without the named-sender bit\n";

/// The probe child's line with `SENDER_NAMED` and no name registered, which
/// logd refuses.
const PROBE_REFUSED: &[u8] = b"name probe: a refused line\n";

/// The probe child's line with `SENDER_NAMED` once its name is registered,
/// which logd accepts.
const PROBE_NAMED: &[u8] = b"name probe: a line after the registration\n";

/// Child mode of the [`logd_restart_phase`]: send logd raw stream messages and
/// require each reply (see the module documentation), then exit with
/// [`NAME_PROBE_EXIT_CODE`].
fn name_probe_child_main() -> !
{
    use ipc::stream_labels::{
        LEVEL_INFO, NAME_UNKNOWN, SENDER_NAMED, STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME,
        length_bits, level_bits,
    };

    let cap = std::os::seraph::log::acquire();
    let send = |id: u64, bytes: &[u8]| {
        let label = id | length_bits(bytes.len()) | level_bits(LEVEL_INFO);
        let msg = ipc::IpcMessage::builder(label).bytes(0, bytes).build();
        super::procmgr::logd_child_send(cap, &msg, "logd name probe").label
    };
    // svctest's `main` registered `svctest` for this child before the role
    // dispatch: an empty name leaves its slot holding none.
    assert_eq!(
        send(STREAM_REGISTER_NAME, b""),
        0,
        "logd name probe: the empty name was not acknowledged"
    );
    assert_eq!(
        send(STREAM_BYTES, PROBE_UNNAMED),
        0,
        "logd name probe: a line without the named-sender bit was not accepted"
    );
    assert_eq!(
        send(STREAM_BYTES | SENDER_NAMED, PROBE_REFUSED),
        NAME_UNKNOWN,
        "logd name probe: a named line from a sender with no name held was not refused"
    );
    let record = log::build_record(format_args!("name probe: a refused record"), &[]);
    assert_eq!(
        send(STREAM_RECORD | SENDER_NAMED, record.as_bytes()),
        NAME_UNKNOWN,
        "logd name probe: a named record from a sender with no name held was not refused"
    );
    std::os::seraph::log::register_name(NAME_PROBE_NAME);
    assert_eq!(
        send(STREAM_BYTES | SENDER_NAMED, PROBE_NAMED),
        0,
        "logd name probe: a named line after the registration was not accepted"
    );
    std::process::exit(NAME_PROBE_EXIT_CODE)
}

/// Run [`name_probe_child_main`] and check its exit code, then that logd
/// retained exactly its two accepted lines, newest first, under the badge of
/// the slot named [`NAME_PROBE_NAME`].
fn check_name_probe(query: u64)
{
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(NAME_PROBE_ROLE)
        .status()
        .expect("logd_restart: spawning the name probe failed");
    assert_ne!(
        status.code(),
        Some(super::procmgr::LOGD_UNANSWERED_EXIT_CODE),
        "logd_restart: logd did not answer the name probe's send within {} ms",
        super::procmgr::logd_call_bound_ms()
    );
    assert_eq!(
        status.code(),
        Some(NAME_PROBE_EXIT_CODE),
        "logd_restart: the name probe failed: {status}"
    );
    let badge = super::procmgr::logd_slots(query)
        .into_iter()
        .find(|(_, _, _, name)| name == NAME_PROBE_NAME)
        .map(|(badge, _, _, _)| badge)
        .expect("logd_restart: no slot holds the name probe's name");
    let lines: Vec<Vec<u8>> = super::procmgr::logd_history(query, Some(badge))
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    let line = |text: &[u8]| text.strip_suffix(b"\n").unwrap_or(text).to_vec();
    assert_eq!(
        lines,
        [line(PROBE_NAMED), line(PROBE_UNNAMED)],
        "logd_restart: logd retained other than the name probe's two accepted lines"
    );
    std::os::seraph::log!("logd_restart: named-sender refusals and resends checked");
}

/// Child-mode dispatch for this module's role ([`crate::reentry`]).
pub fn reentry_main(role: &str)
{
    if role == NAME_PROBE_ROLE
    {
        name_probe_child_main();
    }
}

/// Kill the process `process` through an attach, which must report it on the
/// core path: its main thread takes a fault no handler resolves (see the
/// module documentation). `what` names the phase and the process in
/// a failure. Returns what the attach reported (`ATTACH_WORD_FLAGS`).
pub(crate) fn kill(authority: u64, process: u64, what: &str) -> u64
{
    let (threads, flags) = attach(authority, process, what);
    fault_main(&Suspender::new(what), &threads, what);
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
    flags
}

/// Attach to the process `process`, which must report it on the core path:
/// the caps of all its threads, its main thread's first, which the caller
/// deletes, and the reply's `ATTACH_WORD_FLAGS`. `what` names the phase and
/// the process in a failure.
pub(super) fn attach(authority: u64, process: u64, what: &str) -> (Vec<u64>, u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let attach = IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
        .word(0, process)
        .word(1, 0)
        .build();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(authority, &attach, ipc_buf) }
        .unwrap_or_else(|e| panic!("{what}: ATTACH_PROCESS ipc_call failed ({e})"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{what}: ATTACH_PROCESS refused ({:#x})",
        reply.label
    );
    let flags = reply.word(procmgr_labels::ATTACH_WORD_FLAGS);
    assert_ne!(
        flags & procmgr_labels::ATTACH_FLAG_NO_CORE,
        0,
        "{what}: the process is not on the core path (no DECLARE_NO_CORE)"
    );
    let mut threads = reply.caps().to_vec();
    assert!(
        !threads.is_empty(),
        "{what}: the attach returned no main thread"
    );
    // A reply carries `ATTACH_THREADS_PAGE` of them.
    super::vfsd_sessions::list_threads_after(authority, process, &mut threads, what);
    (threads, flags)
}

/// Let go of `process`, which [`attach`] attached (`DETACH_PROCESS`), and
/// delete its `threads` caps. `what` names the phase in a failure.
pub(super) fn detach(authority: u64, process: u64, threads: Vec<u64>, what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::builder(procmgr_labels::DETACH_PROCESS)
        .word(0, process)
        .build();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(authority, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{what}: DETACH_PROCESS ipc_call failed ({e})"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{what}: DETACH_PROCESS refused ({:#x})",
        reply.label
    );
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Require the attach `flags` of the logd instance `which` names to report
/// a system-reserve budget node (`ATTACH_FLAG_RESERVE`).
fn require_reserve(flags: u64, phase: &str, which: &str)
{
    assert_ne!(
        flags & procmgr_labels::ATTACH_FLAG_RESERVE,
        0,
        "{phase}: {which} logd's budget node is outside the system reserve (reserve = yes)"
    );
}

/// Send the main thread of an attached process, the first of `threads`, to its
/// fault ([`Suspender::fault`]). Allocates nothing until it fails.
fn fault_main(suspender: &Suspender, threads: &[u64], what: &str)
{
    let Some(&main) = threads.first()
    else
    {
        panic!("{what}: the attach returned no main thread");
    };
    suspender.fault(main, what);
}

/// The bound of one call of a wait of the `logd_reserve` phase's window: the
/// time the log sink's memory wait takes to spend one retry. A test wait bound.
fn call_ms(killed_us: u64) -> u32
{
    let retry_ms = u32::try_from(svcmgr_defs::memory_wait::MEMORY_RETRY_MS).unwrap_or(u32::MAX);
    ms_left(killed_us).min(retry_ms)
}

/// The uptime, in microseconds, at which the waits of the `logd_reserve`
/// phase's window end whatever they saw: [`WAIT_BOUND`] after the kill at
/// `killed_us`.
fn window_deadline_us(killed_us: u64) -> u64
{
    killed_us.saturating_add(u64::try_from(WAIT_BOUND.as_micros()).unwrap_or(u64::MAX))
}

/// The milliseconds left until [`window_deadline_us`], at least 1, so a call
/// bounded by it is bounded (a bound of 0 waits without one) and a step that
/// begins past the deadline still makes its call once.
fn ms_left(killed_us: u64) -> u32
{
    let left_ms = window_deadline_us(killed_us).saturating_sub(super::oom::elapsed_us()) / 1000;
    u32::try_from(left_ms.max(1)).unwrap_or(u32::MAX)
}

/// How long procmgr lists the killed logd once its main thread has ended, as
/// [`next_instance`] sees it. Allocates nothing.
struct Teardown
{
    /// The phase's cap of that thread.
    main: u64,
    /// When the thread was last seen not ended, or the kill when that is later,
    /// in microseconds since boot.
    ran_us: u64,
    /// The time from there to the first walk that no longer listed the process,
    /// no shorter than the time it was listed after the thread's end.
    listed_for: Option<Duration>,
}

impl Teardown
{
    fn of(main: u64) -> Self
    {
        Self {
            main,
            ran_us: 0,
            listed_for: None,
        }
    }

    /// Look whether the thread has ended, before a walk.
    fn look(&mut self)
    {
        let now = super::oom::elapsed_us();
        if super::crash_block::runs(self.main)
        {
            self.ran_us = now;
        }
    }

    /// Take what the walk after that look listed.
    fn walked(&mut self, logds: Logds)
    {
        if !logds.killed && self.listed_for.is_none()
        {
            let for_us = super::oom::elapsed_us().saturating_sub(self.ran_us);
            self.listed_for = Some(Duration::from_micros(for_us));
        }
    }
}

/// logd's next instance, as [`next_instance`] first saw it.
struct Next
{
    /// Its badge.
    badge: u64,
    /// When it was first seen listed, in microseconds since boot.
    listed_us: u64,
}

/// The logd other than `killed` that procmgr, asked through `authority` every
/// [`POLL_INTERVAL`], first lists: the next instance, which a create lists
/// before it replies. `None` when svcmgr made none as it read the death: its main
/// thread, which makes the restart, has answered [`FREE_ANSWERS`] queries over
/// [`FREE_FOR`], each sent after a walk that no longer listed `killed`, and a
/// walk made after the last answer lists no next instance. The restart is then in the log sink's
/// memory wait, or svcmgr has given it up. `None` too once
/// [`window_deadline_us`] has passed. A walk or a query not answered within
/// [`call_ms`] shows nothing. `teardown` takes what each walk shows of
/// `killed`. Allocates nothing and writes no log line, as [`serves`].
fn next_instance(
    authority: u64,
    killed: u64,
    killed_us: u64,
    teardown: &mut Teardown,
) -> Option<Next>
{
    // svcmgr's answers with `killed` torn down: how many, and when the first
    // and the last came.
    let mut answers: u32 = 0;
    let (mut first_us, mut last_us): (u64, u64) = (0, 0);
    loop
    {
        teardown.look();
        let walk = walk_logds(authority, killed, killed_us);
        if let Ok(logds) = walk
        {
            teardown.walked(logds);
        }
        if let Ok(Logds {
            next: Some(badge), ..
        }) = walk
        {
            return Some(Next {
                badge,
                listed_us: super::oom::elapsed_us(),
            });
        }
        let free = answers >= FREE_ANSWERS
            && u128::from(last_us.saturating_sub(first_us)) >= FREE_FOR.as_micros();
        if (walk.is_ok() && free) || super::oom::elapsed_us() >= window_deadline_us(killed_us)
        {
            return None;
        }
        if walk.is_ok_and(|logds| !logds.killed) && super::svcmgr::answers_query(call_ms(killed_us))
        {
            last_us = super::oom::elapsed_us();
            if answers == 0
            {
                first_us = last_us;
            }
            answers = answers.saturating_add(1);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// A walk of `LIST_PROCESSES` that shows nothing ([`walk_logds`]).
struct Unanswered;

/// The logd processes a walk of `LIST_PROCESSES` listed ([`walk_logds`]).
#[derive(Clone, Copy)]
struct Logds
{
    /// Whether it listed the killed instance.
    killed: bool,
    /// The badge of the first logd it listed other than the killed one.
    next: Option<u64>,
}

/// One walk of `LIST_PROCESSES`, each call bounded by [`call_ms`]: the logd
/// processes it lists, up to the first other than `killed`.
///
/// # Errors
/// [`Unanswered`] when a call is not answered, or answered with no list.
fn walk_logds(authority: u64, killed: u64, killed_us: u64) -> Result<Logds, Unanswered>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut cursor: Option<u64> = None;
    let mut logds = Logds {
        killed: false,
        next: None,
    };
    loop
    {
        let msg = IpcMessage::builder(procmgr_labels::LIST_PROCESSES)
            .word(0, u64::from(cursor.is_some()))
            .word(1, cursor.unwrap_or(0))
            .build();
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call_timeout(authority, &msg, ipc_buf, call_ms(killed_us)) };
        let reply = reply.map_err(|_| Unanswered)?;
        if reply.label != procmgr_errors::SUCCESS
        {
            return Err(Unanswered);
        }
        let words = reply.words();
        let count = usize::try_from(words.first().copied().unwrap_or(0)).unwrap_or(0);
        let mut name = [0u8; ipc::svcmgr_labels::NAME_MAX];
        for index in 0..count
        {
            let (badge, len) =
                procmgr_labels::unpack_list_entry(words, index, &mut name).ok_or(Unanswered)?;
            if badge == killed
            {
                logds.killed = true;
            }
            else if name.get(..len) == Some(LOGD_NAME)
            {
                logds.next = Some(badge);
                return Ok(logds);
            }
            cursor = Some(badge);
        }
        if count < procmgr_labels::LIST_PROCESSES_PAGE
        {
            return Ok(logds);
        }
    }
}

/// What [`serves`] saw of logd's next instance.
#[derive(Default)]
struct Served
{
    /// Whether its history came to hold svcmgr's lines about the restart.
    restarted: bool,
    /// When it first answered a read, in microseconds since boot.
    answered_us: Option<u64>,
}

/// Whether logd's history, read through `query` every [`POLL_INTERVAL`],
/// comes to hold every line of [`SVCMGR_LINES`] stamped at or after
/// `killed_us` by the instance that retained it
/// (`ipc::log_query::ORIGIN_LIVE`): svcmgr writes them only once it has
/// restarted logd and read the new instance's gate bit, so they show that
/// instance serving, and when that instance first answered a read. A read that
/// fails, one not answered within [`call_ms`]
/// included, is made again, until procmgr, asked through `authority` after
/// each read, no longer lists `next`: that instance has ended, and the log
/// sink's memory wait may be spending its retries. [`window_deadline_us`] ends
/// the wait on an instance that runs and never serves. Allocates nothing and
/// writes no log line, so the `logd_reserve` phase waits with it inside its
/// critical window (`super::oom::critical_window`).
fn serves(authority: u64, query: u64, (killed, killed_us): (u64, u64), next: &Next) -> Served
{
    let mut served = Served::default();
    loop
    {
        let mut held = [false; SVCMGR_LINES.len()];
        let read = super::procmgr::logd_history_quiet(query, call_ms(killed_us), |entry| {
            if entry.us >= killed_us && entry.origin == ipc::log_query::ORIGIN_LIVE
            {
                for (seen, line) in held.iter_mut().zip(SVCMGR_LINES)
                {
                    *seen |= contains(entry.bytes, line);
                }
            }
            !held.iter().all(|&seen| seen)
        });
        if read.is_ok()
        {
            served
                .answered_us
                .get_or_insert_with(super::oom::elapsed_us);
            served.restarted = held.iter().all(|&seen| seen);
        }
        if served.restarted
        {
            return served;
        }
        let ended = walk_logds(authority, killed, killed_us)
            .is_ok_and(|logds| logds.next != Some(next.badge));
        if ended || super::oom::elapsed_us() >= window_deadline_us(killed_us)
        {
            return served;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Wait until the history of logd's instance after `killed` holds every line
/// of [`SVCMGR_LINES`], which svcmgr writes once it has restarted logd. A
/// read that fails, one logd does not answer within its bound included
/// (`super::procmgr::LOGD_CALL_BOUND`), is taken as a logd not yet serving. While
/// no logd serves, a change of the logd processes listed is the progress the
/// wait sees. Once [`Progress`] ends it, it fails naming what `LIST_PROCESSES`
/// showed and the last failed read. `phase` names the phase in a failure.
pub(super) fn await_restart(query: u64, authority: u64, killed: u64, phase: &str)
{
    let mut progress = Progress::new(query);
    let mut listed = vec![killed];
    loop
    {
        let now = super::crash::badges_named(authority, LOGD_NAME);
        if now != listed
        {
            listed = now;
            progress.step();
        }
        let next = listed.iter().copied().find(|&badge| badge != killed);
        if next.is_some()
        {
            let mut held = [false; SVCMGR_LINES.len()];
            let read = progress.read(|entry| {
                for (seen, line) in held.iter_mut().zip(SVCMGR_LINES)
                {
                    *seen |= contains(entry.bytes, line);
                }
            });
            if read && held.iter().all(|&seen| seen)
            {
                return;
            }
        }
        if let Some(why) = progress.ended()
        {
            match next
            {
                None => panic!("{phase}: LIST_PROCESSES lists no next logd instance: {why}"),
                Some(badge) => panic!(
                    "{phase}: the next logd instance, process {badge:#x}, holds no svcmgr restart \
                     lines: {why}"
                ),
            }
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// The clause a polling wait's failure ends with: the last failed read of
/// logd, or nothing when every read was answered.
fn last_failure(last: Option<&str>) -> String
{
    last.map_or_else(String::new, |e| format!("; the last read failed: {e}"))
}

/// The stamp of the oldest entry of logd's history, through `query`, that is
/// stamped at or after `after_us` and that `matches` reads a value from, with
/// that value; `None` when one answered read holds none. The `logd_reserve`
/// phase reads svcmgr's line for a restart of logd the log sink's memory wait
/// made (`svcmgr_defs::memory_wait::WaitedLine`) with it: svcmgr writes that
/// line before its `service restarted` line, so a history [`await_restart`]
/// has seen hold that one holds it too. A failed read is read again every
/// [`POLL_INTERVAL`] until [`Progress`] ends the wait. `phase` names the phase in
/// a failure.
pub(super) fn oldest_after<T>(
    query: u64,
    after_us: u64,
    phase: &str,
    mut matches: impl FnMut(&[u8]) -> Option<T>,
) -> Option<(u64, T)>
{
    let mut progress = Progress::new(query);
    loop
    {
        // The history is in receipt order, not stamp order (a queued line
        // is stamped when it was emitted), so the least stamp is kept.
        let mut oldest: Option<(u64, T)> = None;
        let read = progress.read(|entry| {
            if entry.us >= after_us
                && oldest.as_ref().is_none_or(|&(us, _)| entry.us <= us)
                && let Some(value) = matches(entry.bytes)
            {
                oldest = Some((entry.us, value));
            }
        });
        if read
        {
            return oldest;
        }
        if let Some(why) = progress.ended()
        {
            panic!("{phase}: logd's history was not read: {why}");
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Wait for svcmgr's open line of logd's next instance
/// (`svcmgr_defs::sink_watch::OpenLine`) stamped at or after `killed_us`, the
/// kill of the instance before it, and return when the instance was created:
/// the line's stamp less its gate time, the time from the instance's creation
/// to svcmgr's read of its gate bit. svcmgr logs the line once it reads that
/// bit, so the line proves that the bit reached svcmgr, which ends its watch
/// of the instance (`services/svcmgr/docs/restart-protocol.md` § Log sink
/// start and emergency print). The stamp is the line's emit, after svcmgr's
/// read, so the time returned is no earlier than the creation but for the gate
/// time's rounding up to the millisecond; it dates the restart for the
/// phase's report alone. `phase` names the phase in a failure.
fn await_open_line(query: u64, killed_us: u64, phase: &str) -> u64
{
    let line = [
        svcmgr_defs::sink_watch::OPEN_START.as_bytes(),
        LOGD_NAME,
        b" ",
    ]
    .concat();
    let open_us = await_line_after(query, &line, killed_us, phase);
    let (_, gate_ms) = oldest_after(query, open_us, phase, |bytes| {
        svcmgr_defs::sink_watch::read_open_gate_ms(bytes, LOGD_NAME)
    })
    .unwrap_or_else(|| {
        panic!("{phase}: svcmgr's open line of logd stamped at {open_us} us gives no gate time")
    });
    open_us.saturating_sub(gate_ms.saturating_mul(1000))
}

/// The stamp of the oldest entry of logd's history, through `query`, that is
/// stamped at or after `after_us` and holds `line`, read every
/// [`POLL_INTERVAL`] until one is there or [`Progress`] ends the wait. `phase`
/// names the phase in a failure.
pub(super) fn await_line_after(query: u64, line: &[u8], after_us: u64, phase: &str) -> u64
{
    line_after(query, line, after_us).unwrap_or_else(|why| {
        panic!(
            "{phase}: logd's history holds no {:?} line stamped after {after_us} us: {why}",
            String::from_utf8_lossy(line)
        )
    })
}

/// The stamp of the oldest entry of logd's history, through `query`, that is
/// stamped at or after `after_us` and holds `line`, read every
/// [`POLL_INTERVAL`] until one is there. Only an entry the instance retained
/// itself counts (`ipc::log_query::ORIGIN_LIVE`): a previous boot's entry is
/// stamped on that boot's clock. A failed read, one logd does not
/// answer within its bound included, is read again. `Err` with the reason when
/// [`Progress`] ends the wait with none there.
fn line_after(query: u64, line: &[u8], after_us: u64) -> Result<u64, String>
{
    let mut progress = Progress::new(query);
    loop
    {
        // The history is in receipt order, not stamp order (a queued line
        // is stamped when it was emitted), so the least stamp is kept.
        let mut oldest: Option<u64> = None;
        let read = progress.read(|entry| {
            if entry.us >= after_us
                && entry.origin == ipc::log_query::ORIGIN_LIVE
                && contains(entry.bytes, line)
            {
                oldest = Some(oldest.map_or(entry.us, |us| us.min(entry.us)));
            }
        });
        if let Some(us) = oldest.filter(|_| read)
        {
            return Ok(us);
        }
        if let Some(why) = progress.ended()
        {
            return Err(why);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Whether `needle` occurs in `haystack`.
pub(super) fn contains(haystack: &[u8], needle: &[u8]) -> bool
{
    haystack.windows(needle.len()).any(|w| w == needle)
}
