// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/crash_reports.rs

//! A crash report's sender on logd (services/logd/docs/ipc-interface.md
//! § Crash reports), minted by svctest on a test session's endpoint and by
//! procmgr's `CRASH_REPORTER` on a process's log source
//! (services/procmgr/docs/ipc-interface.md § `CRASH_REPORTER`).
//!
//! - `crash_report_badges`: two sessions open on `logd.sessions.test` as
//!   `logd_readers` opens them, of owners A and B, each reading its own
//!   lines. On A's endpoint svctest derives a process's SEND and a crash
//!   report's SEND over the same identity
//!   (`ipc::log_labels::crash_report_badge`). The crash report's
//!   `STREAM_REGISTER_NAME` is refused `NAME_REFUSED`, its line is
//!   answered, and its `CRASH_ORIGIN` reads A's class and owner; the
//!   process's `CRASH_ORIGIN` is refused with the gate's `WrongKind`, and
//!   its own line shaped as a crash report's is answered. A's reader lists
//!   the two slots apart, the crash report's flagged `crash_report` and
//!   named `crash-report`, the process's not flagged; B's reader lists
//!   neither. Through svctest's debug authority, procmgr's `CRASH_REPORTER`
//!   for svctest, a system process that declared itself undebuggable, gives a
//!   SEND whose `CRASH_ORIGIN` reads the system's origin and whose line makes
//!   a flagged slot of no session. For the leader of an operator session it
//!   gives one whose `CRASH_ORIGIN` reads the session's class and owner, which
//!   `QUERY_ORIGIN` of the flagged slot's session reference reads too, with
//!   the operator profile; once the session ends, the slot is evicted with
//!   the leader's death. For a child svctest kills, the reporter's line is
//!   taken while the child lives, and once its slot is evicted by the death
//!   the next line is refused `CRASH_REPORT_ENDED`, as
//!   `std::os::seraph::log::emit_line_on`, crashd's call, reports, and is in
//!   no history. `CRASH_REPORTER` on svctest's own procmgr SEND,
//!   which carries no right, is refused by procmgr's request gate
//!   (`MissingRight`), and for a badge no process carries `INVALID_BADGE`.

use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::badge::Kind;
use ipc::gate::{Refusal, refusal_of};
use ipc::log_labels::{
    CRASH_REPORT_NAME, Class, END_BADGE, END_SESSION, OwnerId, READER_BADGE, SESSION_OK, Scope,
    crash_report_badge,
};
use ipc::log_query::{
    CrashOrigin, OriginEntry, QUERY_OK, SLOT_EVICTED_DEATH, SlotEntry, crash_origin,
    crash_origin_request, origin_entry, origin_request, reply_status,
};
use ipc::procmgr_labels::CRASH_REPORTER;
use ipc::stream_labels::{
    CRASH_REPORT_ENDED, LEVEL_NOTICE, NAME_REFUSED, STREAM_BYTES, STREAM_REGISTER_NAME,
};
use std::os::seraph::startup_info;
use std::process::{Command, Stdio};

use super::logd_sessions::{
    Fresh, assert_served, assert_wrong_kind, badge_of, call, minter_call, open_as, slot_of, slots,
    stream,
};
use super::procmgr::{logd_history_with, logd_query_call};
use super::sessiond::{OPERATOR_PROFILE, PROMPT, Session};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "crash_report_badges",
        run: crash_report_badges_phase,
    }]
}

/// A's owner.
const OWNER_A: OwnerId = OwnerId([0xca; 16]);
/// B's owner.
const OWNER_B: OwnerId = OwnerId([0xcb; 16]);

/// The profile names of the two sessions.
const PROFILES: [&[u8]; 2] = [b"svctest-crash-a", b"svctest-crash-b"];

/// The identity of A's process, over which its crash report's badge is too.
const PROCESS: u64 = 0x7ead_ca01;

/// The line A's crash report sends.
const REPORT_LINE: &[u8] = b"crash_report_badges report\n";

/// The line A's process sends, shaped as a crash report's.
const FORGED_LINE: &[u8] = b"crash-report: crash_report_badges forged\n";

/// The line procmgr's crash reporters send.
const REPORTER_LINE: &[u8] = b"crash_report_badges reporter\n";

/// The lines the crash reporter of a dead child sends.
const LATE_LINE: &[u8] = b"crash_report_badges late\n";

/// crashme, which in its `live` mode waits for a line on its stdin.
const CRASHME: &str = "/system/tests/fixtures/programs/crashme";

/// The name procmgr lists svctest under: its service's name.
const SVCTEST_NAME: &[u8] = b"svctest";

/// A process badge no process carries: procmgr draws every process badge at
/// or above `LOG_BADGE_FIRST_CHILD`.
const NO_PROCESS: u64 = ipc::log_badges::LOG_BADGE_FIRST_CHILD - 1;

/// How long the phase waits for logd to evict a crash report's slot once its
/// process has died: a test wait bound, long against procmgr's death post.
const EVICT_WAIT: Duration = Duration::from_secs(10);

/// The pause between polls for the eviction.
const POLL: Duration = Duration::from_millis(10);

/// One test session and what svctest holds of it.
struct Member
{
    fresh: Fresh,
    /// The `END_SESSION` SEND.
    ender: u64,
    /// The reader's SEND.
    reader: u64,
}

impl Member
{
    /// Open session `n` of `owner` through `minter`, reading its own lines,
    /// and derive its ender and reader.
    fn open(minter: u64, n: usize, owner: OwnerId, phase: &str) -> Self
    {
        let profile = *PROFILES.get(n).expect("crash_report_badges: session index");
        let scope = Scope::new(&[owner]).unwrap_or_else(|| panic!("{phase}: no read scope"));
        let fresh = Fresh::new(phase);
        let _ = open_as(
            minter,
            &fresh,
            Class::Interactive,
            owner,
            profile,
            scope,
            phase,
        );
        let ender = syscall::cap_derive_badge(fresh.original, syscall::RIGHTS_EP_SEND, END_BADGE)
            .unwrap_or_else(|e| panic!("{phase}: deriving session {n}'s END_SESSION failed ({e})"));
        let reader =
            syscall::cap_derive_badge(fresh.parent, syscall::RIGHTS_EP_SEND_GRANT, READER_BADGE)
                .unwrap_or_else(|e| panic!("{phase}: minting session {n}'s reader failed ({e})"));
        Self {
            fresh,
            ender,
            reader,
        }
    }

    /// A SEND badged `badge` derived from the session's parent.
    fn sender(&self, badge: u64, shown: &str, phase: &str) -> u64
    {
        syscall::cap_derive_badge(self.fresh.parent, syscall::RIGHTS_EP_SEND, badge)
            .unwrap_or_else(|e| panic!("{phase}: deriving the {shown} SEND failed ({e})"))
    }

    /// End the session in sessiond's order and delete what svctest holds.
    fn end(self, n: usize, phase: &str)
    {
        syscall::cap_revoke_all(self.fresh.parent)
            .unwrap_or_else(|e| panic!("{phase}: revoking session {n}'s parent ({e})"));
        minter_call(
            self.ender,
            &IpcMessage::new(END_SESSION),
            SESSION_OK,
            "END_SESSION",
        );
        for cap in [self.reader, self.ender]
        {
            let _ = syscall::cap_delete(cap);
        }
        self.fresh.delete();
    }
}

/// The origin `CRASH_ORIGIN` on `reporter` answers.
fn origin_of_report(reporter: u64, what: &str, phase: &str) -> CrashOrigin
{
    let reply = call(reporter, &crash_origin_request(), phase);
    crash_origin(&reply).unwrap_or_else(|| {
        panic!(
            "{phase}: CRASH_ORIGIN on {what} replied {:#x} with no origin",
            reply.label
        )
    })
}

/// The origin `session` names, through `query`.
pub(super) fn origin_of(query: u64, session: u32, what: &str, phase: &str) -> OriginEntry
{
    let reply = logd_query_call(query, &origin_request(session));
    assert_eq!(
        reply_status(reply.label),
        QUERY_OK,
        "{phase}: QUERY_ORIGIN {what} replied {:#x}",
        reply.label
    );
    origin_entry(&reply).unwrap_or_else(|| panic!("{phase}: QUERY_ORIGIN {what} replied no origin"))
}

/// Assert that `slot` is a crash report's slot: flagged, under logd's name.
pub(super) fn assert_crash_slot(slot: &SlotEntry, what: &str, phase: &str)
{
    assert!(
        slot.crash_report,
        "{phase}: {what}'s slot is not flagged crash_report"
    );
    assert_eq!(
        slot.name(),
        CRASH_REPORT_NAME,
        "{phase}: {what}'s slot is named {:?}",
        String::from_utf8_lossy(slot.name())
    );
}

/// `CRASH_REPORTER` for `target` through `authority`: its SEND.
fn reporter(authority: u64, target: u64, what: &str, phase: &str) -> u64
{
    let reply = call(
        authority,
        &IpcMessage::builder(CRASH_REPORTER).word(0, target).build(),
        phase,
    );
    assert_eq!(
        reply.label,
        ipc::procmgr_errors::SUCCESS,
        "{phase}: CRASH_REPORTER for {what} replied {:#x}",
        reply.label
    );
    let [send] = reply.caps()
    else
    {
        panic!(
            "{phase}: CRASH_REPORTER for {what} carried {} caps",
            reply.caps().len()
        );
    };
    *send
}

/// See the module documentation.
fn crash_report_badges_phase(caps: &Caps)
{
    let phase = "crash_report_badges";
    let minter = caps.logd_sessions_test;
    let query = caps.logd_query;
    let authority = caps.debug_authority;
    assert_ne!(minter, 0, "{phase}: no logd.sessions.test seed in slot 27");
    assert_ne!(query, 0, "{phase}: no logd.query seed");
    assert_ne!(authority, 0, "{phase}: no debug-authority seed");
    test_session_reports(minter, phase);
    system_reporter(authority, query, phase);
    session_reporter(caps, authority, query, phase);
    ended_reporter(authority, query, phase);
    refusals(authority, phase);
    std::os::seraph::log!(
        "{phase}: crash reports landed apart, flagged, under their processes' origins"
    );
}

/// A crash report's sender on a test session's endpoint, beside its
/// process's, as the readers of two owners see them.
fn test_session_reports(minter: u64, phase: &str)
{
    let a = Member::open(minter, 0, OWNER_A, phase);
    let b = Member::open(minter, 1, OWNER_B, phase);
    let process_badge = badge_of(Kind::CLIENT, PROCESS);
    let report_badge = crash_report_badge(process_badge);
    let process = a.sender(process_badge, "process", phase);
    let report = a.sender(report_badge, "crash report", phase);

    let refused = call(
        report,
        &stream(STREAM_REGISTER_NAME, b"svctest-forger"),
        phase,
    );
    assert_eq!(
        refused.label, NAME_REFUSED,
        "{phase}: STREAM_REGISTER_NAME on a crash report replied {:#x}",
        refused.label
    );
    assert_served(
        report,
        &stream(STREAM_BYTES, REPORT_LINE),
        "STREAM_BYTES on a crash report",
        phase,
    );
    assert_served(
        process,
        &stream(STREAM_BYTES, FORGED_LINE),
        "STREAM_BYTES on a process",
        phase,
    );
    assert_eq!(
        origin_of_report(report, "A's crash report", phase),
        CrashOrigin::Session {
            class: Class::Interactive,
            owner: OWNER_A,
        },
        "{phase}: CRASH_ORIGIN on A's crash report"
    );
    assert_wrong_kind(
        process,
        &crash_origin_request(),
        "CRASH_ORIGIN on a process's badge",
        phase,
    );

    let shown = slots(a.reader, phase);
    let report_slot = slot_of(&shown, report_badge, "A's crash report", phase);
    assert_crash_slot(&report_slot, "A's crash report", phase);
    let process_slot = slot_of(&shown, process_badge, "A's process", phase);
    assert!(
        !process_slot.crash_report,
        "{phase}: the slot of A's process, whose line is shaped as a crash report's, is flagged"
    );
    assert_ne!(
        report_slot.serial, process_slot.serial,
        "{phase}: A's crash report and process share a slot"
    );
    let hidden = slots(b.reader, phase);
    assert!(
        !hidden
            .iter()
            .any(|e| e.badge == report_badge || e.badge == process_badge),
        "{phase}: B's reader lists a slot of A's"
    );
    for cap in [process, report]
    {
        let _ = syscall::cap_delete(cap);
    }
    a.end(0, phase);
    b.end(1, phase);
}

/// procmgr's crash reporter for svctest, a system process that declared
/// itself undebuggable: the system's origin.
fn system_reporter(authority: u64, query: u64, phase: &str)
{
    let svctest = super::crash::badge_named(authority, SVCTEST_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no svctest"));
    let send = reporter(authority, svctest, "svctest", phase);
    assert_eq!(
        origin_of_report(send, "svctest's crash reporter", phase),
        CrashOrigin::System,
        "{phase}: CRASH_ORIGIN on svctest's crash reporter"
    );
    assert_served(
        send,
        &stream(STREAM_BYTES, REPORTER_LINE),
        "STREAM_BYTES on svctest's crash reporter",
        phase,
    );
    let slot = slot_of(
        &slots(query, phase),
        crash_report_badge(svctest),
        "svctest's crash report",
        phase,
    );
    assert_crash_slot(&slot, "svctest's crash report", phase);
    assert_eq!(
        slot.session, 0,
        "{phase}: svctest's crash report is of a session"
    );
    let _ = syscall::cap_delete(send);
}

/// procmgr's crash reporter for an operator session's leader: the session's
/// origin, and the slot evicted with the leader's death.
fn session_reporter(caps: &Caps, authority: u64, query: u64, phase: &str)
{
    let before = super::swap::listed_badges(authority);
    let mut session = Session::open(super::sessiond::operator(caps, phase), phase);
    session.expect(PROMPT, phase);
    // The leader, an app sessiond creates with no argv, is listed nameless.
    let new: Vec<u64> = super::crash::badges_named(authority, b"")
        .into_iter()
        .filter(|badge| !before.contains(badge))
        .collect();
    let [leader] = new[..]
    else
    {
        panic!("{phase}: LIST_PROCESSES lists {new:#x?} as new nameless processes");
    };
    let send = reporter(authority, leader, "the operator session's leader", phase);
    let answered = origin_of_report(send, "the leader's crash reporter", phase);
    assert_served(
        send,
        &stream(STREAM_BYTES, REPORTER_LINE),
        "STREAM_BYTES on the leader's crash reporter",
        phase,
    );
    let badge = crash_report_badge(leader);
    let slot = slot_of(
        &slots(query, phase),
        badge,
        "the leader's crash report",
        phase,
    );
    assert_crash_slot(&slot, "the leader's crash report", phase);
    assert_ne!(
        slot.session, 0,
        "{phase}: the leader's crash report is of no session"
    );
    let origin = origin_of(query, slot.session, "of the leader's crash report", phase);
    assert_eq!(
        answered,
        CrashOrigin::Session {
            class: origin.class,
            owner: origin.owner,
        },
        "{phase}: CRASH_ORIGIN on the leader's crash reporter against its slot's origin"
    );
    assert_eq!(
        origin.profile(),
        OPERATOR_PROFILE,
        "{phase}: the leader's crash report's origin profile"
    );
    let _ = syscall::cap_delete(send);
    session.close(phase);
    await_evicted(query, &slot, "the leader's crash report", phase);
}

/// procmgr's crash reporter for a child, across the child's death: a line it
/// sends while the child lives is taken, and one after the death evicted its
/// slot is refused, so a sender that owes a crash block's lines keeps them.
fn ended_reporter(authority: u64, query: u64, phase: &str)
{
    let before = super::swap::listed_badges(authority);
    let mut child = Command::new(CRASHME)
        .arg("live")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{phase}: spawn crashme live: {e}"));
    let (process, _) = super::crash::find_listed(authority, |badge, name| {
        name.ends_with(b"crashme") && !before.contains(&badge)
    })
    .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no new crashme"));
    let send = reporter(authority, process, "a child", phase);
    assert_served(
        send,
        &stream(STREAM_BYTES, REPORTER_LINE),
        "STREAM_BYTES on a live child's crash reporter",
        phase,
    );
    let badge = crash_report_badge(process);
    let slot = slot_of(
        &slots(query, phase),
        badge,
        "the child's crash report",
        phase,
    );
    child
        .kill()
        .unwrap_or_else(|e| panic!("{phase}: kill crashme: {e}"));
    let _ = child.wait();
    await_evicted(query, &slot, "the child's crash report", phase);
    let late = call(send, &stream(STREAM_BYTES, LATE_LINE), phase);
    assert_eq!(
        late.label, CRASH_REPORT_ENDED,
        "{phase}: STREAM_BYTES on a dead child's crash reporter replied {:#x}",
        late.label
    );
    let line = String::from_utf8_lossy(LATE_LINE);
    assert!(
        !std::os::seraph::log::emit_line_on(send, LEVEL_NOTICE, line.trim_end()),
        "{phase}: a line on a dead child's crash reporter was reported taken"
    );
    let held = logd_history_with(query, None, |entry| {
        entry.bytes == line.trim_end().as_bytes()
    });
    assert!(
        !held.contains(&true),
        "{phase}: the history holds a line refused on a dead child's crash reporter"
    );
    assert_eq!(
        origin_of_report(send, "a dead child's crash reporter", phase),
        CrashOrigin::System,
        "{phase}: CRASH_ORIGIN on a dead child's crash reporter"
    );
    let _ = syscall::cap_delete(send);
}

/// Wait until logd lists `slot`, that of `what`, evicted by a death.
fn await_evicted(query: u64, slot: &SlotEntry, what: &str, phase: &str)
{
    let deadline = Instant::now()
        .checked_add(EVICT_WAIT)
        .expect("crash_report_badges: deadline overflowed");
    loop
    {
        let state = slots(query, phase)
            .iter()
            .find(|e| e.badge == slot.badge && e.serial == slot.serial)
            .map(|e| e.state);
        if state == Some(SLOT_EVICTED_DEATH)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{phase}: {what}'s slot is {state:?}, not evicted by its process's death, \
             {EVICT_WAIT:?} after the process ended"
        );
        std::thread::sleep(POLL);
    }
}

/// `CRASH_REPORTER` without the debug authority, and for no process.
fn refusals(authority: u64, phase: &str)
{
    let request = |target: u64| IpcMessage::builder(CRASH_REPORTER).word(0, target).build();
    let plain = call(startup_info().procmgr_endpoint, &request(NO_PROCESS), phase);
    assert_eq!(
        refusal_of(&plain),
        Some(Refusal::MissingRight),
        "{phase}: CRASH_REPORTER on svctest's own procmgr SEND replied {:#x} with data[0] {}",
        plain.label,
        plain.word(0)
    );
    let unknown = call(authority, &request(NO_PROCESS), phase);
    assert_eq!(
        unknown.label,
        ipc::procmgr_errors::INVALID_BADGE,
        "{phase}: CRASH_REPORTER for a badge no process carries replied {:#x}",
        unknown.label
    );
}
