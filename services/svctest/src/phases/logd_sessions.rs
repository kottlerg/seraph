// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/logd_sessions.rs

//! logd's session minter, through `logd.sessions.test`: a SEND of logd's
//! session-minter kind over identity 1
//! (`ipc::log_labels::SESSION_MINTER_TEST_BADGE`), which svctest's recipe
//! seeds in place of sessiond's `logd.sessions`, so the phase's sessions and
//! reset touch none of sessiond's (services/logd/docs/ipc-interface.md
//! § Session minter).
//!
//! The session is opened as docs/capability-model.md § Per-session endpoint
//! pattern describes: svctest makes the endpoint and keeps its original, hands
//! logd a receive-only copy derived from it. It keeps a `SEND|GRANT` parent,
//! from which it derives the badged senders of the session's processes and
//! services.
//!
//! - `logd_dead_senders`: a session's senders, each of a process badge no
//!   process has, as a dead process's is, send a line each, which makes each
//!   a slot no death evicts. Within twice `RESYNC_SLOTS` of them logd asks
//!   for a resync that evicts them, with no death queue full. It runs before
//!   the phases below, whose senders have such badges too, so that the next
//!   resync for slots made is about `RESYNC_SLOTS` slots away from them.
//! - `logd_sessions`: `RESET_SESSIONS` through the test minter replies
//!   `SESSION_OK` with no cap, since the end-queue copy goes to sessiond's
//!   minter only. `OPEN_SESSION` replies `SESSION_OK` and a session id, and
//!   `SESSION_INVALID` for a request of no cap, a signalled Notification or
//!   an endpoint cap without RECEIVE for its cap, a profile name longer than
//!   its bound and a class code outside the two; the gate refuses a request
//!   of a second cap by its count; on `logd.query`, a client
//!   badge, the gate refuses it by kind. A process's badge on the
//!   session endpoint registers a name and sends a line, and a service's badge
//!   sends a line; `QUERY_SLOTS` shows both slots under one session
//!   reference, the process's not a service and the service's one, and
//!   svctest's own slot under none, the system's origin. `QUERY_ORIGIN` of
//!   the reference reads the session's class, owner and profile, not ended.
//!   A process's badge registering the name svctest registered on the master
//!   endpoint is refused `NAME_REFUSED`. The endpoint's table refuses a
//!   stream label on the `END_SESSION` badge and `END_SESSION` on a
//!   process's badge, each with the gate's `WrongKind`. The session ends in
//!   sessiond's order (services/sessiond/src/logd.rs `Logd::close`): while a
//!   thread sends line after line on a process's badge, svctest revokes the
//!   parent of the session's SENDs and sends `END_SESSION` on the
//!   `END_SESSION` badge, which replies `SESSION_OK`. The thread sends a
//!   line refused `WINDOW_FULL` again after its retry hint, and svctest
//!   revokes once logd has answered one line past its hold window or refused
//!   one, so a refusal of a holding serial sink meets the revoke; past 24
//!   answered lines, fewer than logd keeps of one sender, it waits for the
//!   revoke before its next line. Every other call of the thread is
//!   answered or refused at once, none left waiting:
//!   logd served every line queued before `END_SESSION`, each in the
//!   history, and the process's SEND is dead after the revoke. A line on a
//!   SEND derived from the original after the end is not answered, since logd
//!   receives on the endpoint no more, and `QUERY_ORIGIN` still reads the
//!   origin, ended, while the slot holds its line. `RESET_SESSIONS` replies the count of the sessions it drops, one
//!   for a second session opened after.
//! - `logd_session_receive_revoked`: svctest revokes the receive side it
//!   handed logd for one session, and sends a line on that endpoint, which
//!   nothing receives, so logd's session wait set reports the endpoint for as
//!   long as the call is queued. logd ends that session itself: its origin
//!   reads ended while its slot holds a line. Another session open meanwhile
//!   is served, as is one opened after, and `RESET_SESSIONS` then drops those
//!   two alone.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::badge::{Badge, Kind, Rights};
use ipc::gate::{Refusal, refusal_of};
use ipc::log_labels::{
    Class, END_BADGE, END_SESSION, MinterRequest, OPEN_SESSION, Open, OwnerId, ProfileName,
    SESSION_INVALID, SESSION_OK, SESSION_SERVICE, Scope, SessionId, minter_message,
};
use ipc::log_query::{
    OriginEntry, QUERY_OK, SLOT_EVICTED_RESYNC, SLOT_LIVE, SlotEntry, origin_entry, origin_request,
    reply_more, reply_status, slot_entry, slots_request,
};
use ipc::stream_labels::{
    LEVEL_INFO, NAME_REFUSED, STREAM_BYTES, STREAM_REGISTER_NAME, WINDOW_FULL, length_bits,
    level_bits,
};

use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "logd_dead_senders",
            run: dead_senders_phase,
        },
        Phase {
            name: "logd_sessions",
            run: logd_sessions_phase,
        },
        Phase {
            name: "logd_session_receive_revoked",
            run: receive_revoked_phase,
        },
    ]
}

/// Bound on each call: logd answers each of these at once. A test wait bound,
/// for a hang.
pub(super) const CALL_BOUND_MS: u32 = 5000;

/// How long a line on an endpoint logd no longer receives on waits for an
/// answer: a test wait bound, long against logd's answer to a session line.
const UNSERVED_BOUND_MS: u32 = 200;

/// The session's owner.
const OWNER: OwnerId = OwnerId([0x5e; 16]);

/// The session's profile name.
const PROFILE: &[u8] = b"svctest-logd";

/// The name the session's process registers.
const SESSION_NAME: &[u8] = b"svctest-sess";

/// The line the session's process and service send.
const LINE: &[u8] = b"logd_sessions line\n";

/// The name svctest registered on the master endpoint, which a session's
/// sender may not claim.
const SYSTEM_NAME: &[u8] = b"svctest";

/// The identity of the process badge that registers a name and sends a line.
const PROCESS_A: u64 = 0x5e55_0001;

/// The identity of the service badge that sends a line.
const SERVICE_B: u64 = 0x5e55_0002;

/// The identity of the process badge that claims the system's name.
const PROCESS_C: u64 = 0x5e55_0003;

/// The identity of the process badge that sends while the session ends.
const PROCESS_D: u64 = 0x5e55_0004;

/// The identity of the badge derived from the original after the end.
const PROCESS_E: u64 = 0x5e55_0005;

/// The identities of the process badges of the `logd_session_receive_revoked`
/// phase: the session's whose receive side is revoked, the one's open beside
/// it, and the one's opened after.
const REVOKED: u64 = 0x5e55_0010;
const BESIDE: u64 = 0x5e55_0011;
const AFTER: u64 = 0x5e55_0012;

/// The identity of the first sender badge of the `logd_dead_senders` phase.
const DEAD_FIRST: u64 = 0x5e56_0000;

/// The end of the identities of the `logd_dead_senders` phase's senders: 256
/// of them, twice the slots logd makes from one resync it asks for to the next
/// (`RESYNC_SLOTS`, docs/limits.md), so one falls among them.
const DEAD_END: u64 = DEAD_FIRST + 256;

/// The senders of the `logd_dead_senders` phase between two looks at the
/// slots.
const DEAD_SENDERS_LOOK: usize = 16;

/// How long svctest waits between two looks at a session's origin, or at
/// logd's slots.
const LOOK_INTERVAL: Duration = Duration::from_millis(10);

/// The text each line the ending session's sender sends starts with.
const DRAIN_LINE: &str = "logd_sessions drain line ";

/// The lines the ending session's sender has answered before svctest
/// revokes the parent, unless logd refuses one `WINDOW_FULL` first: one past
/// logd's hold window of 16 lines (services/logd/docs/ipc-interface.md
/// § Hold window), so a serial sink that holds the sender's lines refuses one
/// before the revoke, and the sender's resend of it meets the revoke. Some
/// lines are then in logd's history before the end.
const DRAIN_BEFORE_REVOKE: u64 = 17;

/// The most lines the ending session's sender has answered before it waits
/// for the revoke: below the 32 entries logd keeps of one sender at its
/// smallest history (services/logd/docs/ipc-interface.md § History), so
/// every line logd answered is still in the history when [`check_end`]
/// counts them, however late svctest revokes.
const DRAIN_MAX: u64 = 24;

/// Send `msg` on `cap` and return the reply, within `bound_ms`; `Err` when
/// no reply arrives.
pub(super) fn try_call(cap: u64, msg: &IpcMessage, bound_ms: u32) -> Result<IpcMessage, String>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, bound_ms) }.map_err(|e| format!("{e}"))
}

/// Send `msg` on `cap` and return the reply, bounded by [`CALL_BOUND_MS`].
pub(super) fn call(cap: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    try_call(cap, msg, CALL_BOUND_MS)
        .unwrap_or_else(|e| panic!("{what}: call not answered within {CALL_BOUND_MS} ms ({e})"))
}

/// Delete every cap `reply` carries.
pub(super) fn drop_caps(reply: &IpcMessage)
{
    for &held in reply.caps()
    {
        let _ = syscall::cap_delete(held);
    }
}

/// A stream message of `id` carrying `bytes`, at the info level.
pub(super) fn stream(id: u64, bytes: &[u8]) -> IpcMessage
{
    let label = id | length_bits(bytes.len()) | level_bits(LEVEL_INFO);
    IpcMessage::builder(label).bytes(0, bytes).build()
}

/// The raw badge of `kind` with no rights over `identity`.
pub(super) fn badge_of(kind: Kind, identity: u64) -> u64
{
    Badge::new(kind, Rights::NONE, identity)
        .unwrap_or_else(|| panic!("logd_sessions: identity {identity:#x} is past the badge"))
        .raw()
}

/// The caps of one `OPEN_SESSION` and the ones svctest keeps.
pub(super) struct Fresh
{
    /// The endpoint's original, with every right.
    pub(super) original: u64,
    /// The `SEND|GRANT` parent the badged senders derive from.
    pub(super) parent: u64,
    /// The receive side handed logd.
    receive: u64,
}

impl Fresh
{
    /// A new endpoint with the receive side an `OPEN_SESSION` carries.
    pub(super) fn new(phase: &str) -> Self
    {
        let original = std::os::seraph::create_endpoint()
            .unwrap_or_else(|| panic!("{phase}: endpoint creation failed"));
        let receive = syscall::cap_derive(original, syscall::RIGHTS_EP_RECEIVE)
            .unwrap_or_else(|e| panic!("{phase}: deriving the receive side failed ({e})"));
        let parent = syscall::cap_derive(original, syscall::RIGHTS_EP_SEND_GRANT)
            .unwrap_or_else(|e| panic!("{phase}: deriving the SEND parent failed ({e})"));
        Self {
            original,
            parent,
            receive,
        }
    }

    /// Delete every cap the phase made for the session. A receive side a call
    /// moved is a stale handle, whose delete is refused harmlessly.
    pub(super) fn delete(&self)
    {
        for cap in [self.receive, self.parent, self.original]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// A valid `OPEN_SESSION` over `fresh`'s receive side.
fn open_request(fresh: &Fresh, phase: &str) -> IpcMessage
{
    let scope = Scope::new(&[OWNER]).unwrap_or_else(|| panic!("{phase}: no read scope"));
    open_request_as(fresh, Class::Server, OWNER, PROFILE, scope, phase)
}

/// A valid `OPEN_SESSION` over `fresh`'s receive side for a session of `class`,
/// `owner` and `profile`, whose readers see `scope`.
fn open_request_as(
    fresh: &Fresh,
    class: Class,
    owner: OwnerId,
    profile: &[u8],
    scope: Scope,
    phase: &str,
) -> IpcMessage
{
    minter_message(&MinterRequest::Open(Open {
        receive: fresh.receive,
        class,
        owner,
        profile: ProfileName::new(profile).unwrap_or_else(|| panic!("{phase}: no profile name")),
        scope,
    }))
}

/// An `OPEN_SESSION` over `fresh`'s receive side built by hand: `head` is data word
/// 0, `profile` the bytes from word 3.
fn crafted_open(fresh: &Fresh, head: u64, profile: &[u8]) -> IpcMessage
{
    let [low, high] = OWNER.words();
    let mut msg = IpcMessage::builder(OPEN_SESSION)
        .word(0, head)
        .words(1, &[low, high])
        .bytes(3, profile)
        .build();
    msg.replace_caps(&[fresh.receive]);
    msg
}

/// Send `msg` on `minter` and assert the reply's label is `want`.
pub(super) fn minter_call(minter: u64, msg: &IpcMessage, want: u64, what: &str) -> IpcMessage
{
    let reply = call(minter, msg, what);
    assert_eq!(
        reply.label, want,
        "{what}: logd replied {:#x}, not {want:#x}",
        reply.label
    );
    reply
}

/// Open the session `fresh` makes through `minter`, asserting it opens.
fn open(minter: u64, fresh: &Fresh, phase: &str) -> SessionId
{
    opened(minter, &open_request(fresh, phase), phase)
}

/// Open the session `fresh` makes through `minter` for a session of `class`,
/// `owner` and `profile`, whose readers see `scope`, asserting it opens.
pub(super) fn open_as(
    minter: u64,
    fresh: &Fresh,
    class: Class,
    owner: OwnerId,
    profile: &[u8],
    scope: Scope,
    phase: &str,
) -> SessionId
{
    opened(
        minter,
        &open_request_as(fresh, class, owner, profile, scope, phase),
        phase,
    )
}

/// Send `request` on `minter`, assert it opens, and return the session id.
fn opened(minter: u64, request: &IpcMessage, phase: &str) -> SessionId
{
    let reply = minter_call(minter, request, SESSION_OK, "OPEN_SESSION");
    drop_caps(&reply);
    SessionId::from_word(reply.word(0))
        .unwrap_or_else(|| panic!("{phase}: the reply's id {:#x} is no id", reply.word(0)))
}

/// Every slot of logd's table, read through `query`, a `logd.query` cap,
/// across every `QUERY_SLOTS` page.
pub(crate) fn slots(query: u64, phase: &str) -> Vec<SlotEntry>
{
    let mut entries = Vec::new();
    let mut after = None;
    loop
    {
        let reply = super::procmgr::logd_query_call(query, &slots_request(after));
        assert_eq!(
            reply_status(reply.label),
            QUERY_OK,
            "{phase}: QUERY_SLOTS through logd.query refused, label={:#x}",
            reply.label
        );
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            after = Some(entry.cursor());
            entries.push(entry);
            index = index.saturating_add(1);
        }
        if !reply_more(reply.label) || index == 0
        {
            return entries;
        }
    }
}

/// The slot of `badge` among `entries`.
pub(super) fn slot_of(entries: &[SlotEntry], badge: u64, shown: &str, phase: &str) -> SlotEntry
{
    entries
        .iter()
        .find(|entry| entry.badge == badge)
        .copied()
        .unwrap_or_else(|| panic!("{phase}: QUERY_SLOTS lists no slot for {shown}"))
}

/// Assert that `cap` replies `label` with the gate's `WrongKind` refusal.
pub(super) fn assert_wrong_kind(cap: u64, msg: &IpcMessage, shown: &str, phase: &str)
{
    let reply = call(cap, msg, phase);
    assert_eq!(
        refusal_of(&reply),
        Some(Refusal::WrongKind),
        "{phase}: {shown} replied {:#x} with data[0] {}, not the gate's WrongKind",
        reply.label,
        reply.word(0)
    );
}

/// Assert that `msg` on `cap` replies `0`.
pub(super) fn assert_served(cap: u64, msg: &IpcMessage, shown: &str, phase: &str)
{
    let reply = call(cap, msg, phase);
    assert_eq!(
        reply.label, 0,
        "{phase}: {shown} replied {:#x}",
        reply.label
    );
}

/// The senders the phase derives on the session's endpoint.
struct Senders
{
    /// A process's badge, which registers a name and sends a line.
    process: u64,
    /// A service's badge, which sends a line.
    service: u64,
    /// A process's badge, which claims the system's name.
    claimant: u64,
    /// The `END_SESSION` badge, derived from the original.
    ender: u64,
    /// A process's badge, which sends while the session ends.
    drainer: u64,
}

impl Senders
{
    /// Derive each sender from `fresh`'s parent, and the `END_SESSION` one
    /// from its original.
    fn derive(fresh: &Fresh, phase: &str) -> Self
    {
        let derive = |badge: u64, shown: &str| {
            syscall::cap_derive_badge(fresh.parent, syscall::RIGHTS_EP_SEND, badge)
                .unwrap_or_else(|e| panic!("{phase}: deriving the {shown} SEND failed ({e})"))
        };
        let ender = syscall::cap_derive_badge(fresh.original, syscall::RIGHTS_EP_SEND, END_BADGE)
            .unwrap_or_else(|e| panic!("{phase}: deriving the END_SESSION SEND failed ({e})"));
        Self {
            process: derive(badge_of(Kind::CLIENT, PROCESS_A), "process"),
            service: derive(badge_of(SESSION_SERVICE, SERVICE_B), "service"),
            claimant: derive(badge_of(Kind::CLIENT, PROCESS_C), "claimant"),
            ender,
            drainer: derive(badge_of(Kind::CLIENT, PROCESS_D), "drainer"),
        }
    }

    /// Delete every sender.
    fn delete(&self)
    {
        for cap in [
            self.process,
            self.service,
            self.claimant,
            self.ender,
            self.drainer,
        ]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// See the module documentation.
fn logd_sessions_phase(caps: &Caps)
{
    let phase = "logd_sessions";
    let minter = caps.logd_sessions_test;
    let query = caps.logd_query;
    assert_ne!(minter, 0, "{phase}: no logd.sessions.test seed in slot 27");
    assert_ne!(query, 0, "{phase}: no logd.query seed");

    check_reset_carries_no_cap(minter, phase);
    let fresh = Fresh::new(phase);
    let id = open(minter, &fresh, phase);
    check_open_refusals(minter, query, phase);
    check_receive_side_refusals(minter, phase);
    let senders = Senders::derive(&fresh, phase);
    send_lines(&senders, phase);
    let session = check_slots(query, phase);
    let live = origin(query, session, "of the open session", phase);
    assert_eq!(live.class, Class::Server, "{phase}: the origin's class");
    assert_eq!(live.owner, OWNER, "{phase}: the origin's owner");
    assert_eq!(live.profile(), PROFILE, "{phase}: the origin's profile");
    assert_eq!(
        live.session.map(|s| s.id),
        Some(id),
        "{phase}: the origin's session id"
    );
    assert!(
        !live.ended,
        "{phase}: the open session's origin reads ended"
    );
    check_refusals(&senders, phase);
    let refused = check_end(query, &fresh, &senders, session, id, phase);
    check_reset_count(minter, phase);
    senders.delete();
    fresh.delete();
    std::os::seraph::log!(
        "{phase}: logd served a test session's lines with its origin and ended it, \
         window_full={refused}"
    );
}

/// `RESET_SESSIONS` through the test minter carries no cap.
fn check_reset_carries_no_cap(minter: u64, phase: &str)
{
    let reply = minter_call(
        minter,
        &minter_message(&MinterRequest::Reset),
        SESSION_OK,
        "RESET_SESSIONS",
    );
    assert_eq!(
        reply.caps().len(),
        0,
        "{phase}: RESET_SESSIONS through the test minter carried a cap"
    );
}

/// The `OPEN_SESSION` requests logd refuses `SESSION_INVALID`, the gate's
/// refusal of one with a second cap, and its refusal by kind on `query`, a
/// client badge.
fn check_open_refusals(minter: u64, query: u64, phase: &str)
{
    let none = Fresh::new(phase);
    let mut msg = open_request(&none, phase);
    msg.replace_caps(&[]);
    minter_call(minter, &msg, SESSION_INVALID, "OPEN_SESSION with no cap");
    none.delete();
    // A SEND on the endpoint beside its receive side.
    let two = Fresh::new(phase);
    let mut msg = open_request(&two, phase);
    msg.replace_caps(&[two.receive, two.parent]);
    let reply = call(minter, &msg, "OPEN_SESSION with two caps");
    assert_eq!(
        refusal_of(&reply),
        Some(Refusal::CapCount),
        "{phase}: OPEN_SESSION with two caps: logd replied {:#x}",
        reply.label
    );
    two.delete();
    // A profile length past the bound, over words that hold the bound.
    let long = Fresh::new(phase);
    let head = Class::Server.code() | (65 << 8);
    let msg = crafted_open(&long, head, &[b'a'; 64]);
    minter_call(
        minter,
        &msg,
        SESSION_INVALID,
        "OPEN_SESSION with a profile of 65 bytes",
    );
    long.delete();
    let odd = Fresh::new(phase);
    let head = 7 | ((PROFILE.len() as u64) << 8);
    let msg = crafted_open(&odd, head, PROFILE);
    minter_call(
        minter,
        &msg,
        SESSION_INVALID,
        "OPEN_SESSION with class code 7",
    );
    odd.delete();
    // A minter label on a client badge (`logd.query`) is refused by kind.
    let client = Fresh::new(phase);
    assert_wrong_kind(
        query,
        &open_request(&client, phase),
        "OPEN_SESSION on logd.query",
        phase,
    );
    client.delete();
}

/// logd refuses `OPEN_SESSION` a cap that is no endpoint's receive side.
fn check_receive_side_refusals(minter: u64, phase: &str)
{
    let none = Fresh::new(phase);
    // logd's session wait set would report the signalled Notification without
    // end, and no receive takes it.
    let (signalled, notify) = super::node_handle::notification();
    syscall::notification_send(notify, 1)
        .unwrap_or_else(|e| panic!("{phase}: signalling the Notification failed ({e})"));
    let send_only = syscall::cap_derive(none.original, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{phase}: deriving a SEND failed ({e})"));
    for (cap, what) in [
        (signalled, "OPEN_SESSION with a Notification"),
        (
            send_only,
            "OPEN_SESSION with an endpoint cap without RECEIVE",
        ),
    ]
    {
        let mut msg = open_request(&none, phase);
        msg.replace_caps(&[cap]);
        minter_call(minter, &msg, SESSION_INVALID, what);
    }
    let _ = syscall::cap_delete(notify);
    none.delete();
}

/// A process and a service send on the session's endpoint.
fn send_lines(senders: &Senders, phase: &str)
{
    assert_served(
        senders.process,
        &stream(STREAM_REGISTER_NAME, SESSION_NAME),
        "STREAM_REGISTER_NAME on the process's badge",
        phase,
    );
    assert_served(
        senders.process,
        &stream(STREAM_BYTES, LINE),
        "STREAM_BYTES on the process's badge",
        phase,
    );
    assert_served(
        senders.service,
        &stream(STREAM_BYTES, LINE),
        "STREAM_BYTES on the service's badge",
        phase,
    );
}

/// The slots carry the session reference and the service flag, and
/// svctest's own the system's origin. Returns the session reference.
fn check_slots(query: u64, phase: &str) -> u32
{
    let entries = slots(query, phase);
    let process = slot_of(
        &entries,
        badge_of(Kind::CLIENT, PROCESS_A),
        "the process's badge",
        phase,
    );
    // logd keys a slot by its badge's identity, the process badge procmgr
    // posts at a death, so the service's slot is listed under the client
    // badge of its identity.
    let service = slot_of(
        &entries,
        badge_of(Kind::CLIENT, SERVICE_B),
        "the service's badge",
        phase,
    );
    assert_ne!(
        process.session, 0,
        "{phase}: the process's slot has no session reference"
    );
    assert!(
        !process.service,
        "{phase}: the process's slot is shown as a service"
    );
    assert_eq!(
        service.session, process.session,
        "{phase}: the service's slot is of another session"
    );
    assert!(
        service.service,
        "{phase}: the service's slot is not shown as a service"
    );
    let own = entries
        .iter()
        .find(|entry| entry.name() == SYSTEM_NAME && entry.state == SLOT_LIVE)
        .unwrap_or_else(|| panic!("{phase}: QUERY_SLOTS lists no live slot named svctest"));
    assert_eq!(
        own.session, 0,
        "{phase}: svctest's own slot has session reference {}, not the system's 0",
        own.session
    );
    process.session
}

/// The origin `session` names, read through `query`.
fn origin(query: u64, session: u32, what: &str, phase: &str) -> OriginEntry
{
    let reply = super::procmgr::logd_query_call(query, &origin_request(session));
    assert_eq!(
        reply_status(reply.label),
        QUERY_OK,
        "{phase}: QUERY_ORIGIN {what} replied {:#x}",
        reply.label
    );
    origin_entry(&reply).unwrap_or_else(|| panic!("{phase}: QUERY_ORIGIN {what} replied no origin"))
}

/// A session's sender may not take a name a system sender registered.
/// The endpoint's table refuses a label outside its badge's kind.
fn check_refusals(senders: &Senders, phase: &str)
{
    let reply = call(
        senders.claimant,
        &stream(STREAM_REGISTER_NAME, SYSTEM_NAME),
        phase,
    );
    assert_eq!(
        reply.label, NAME_REFUSED,
        "{phase}: a session sender's STREAM_REGISTER_NAME of svctest replied {:#x}",
        reply.label
    );
    assert_wrong_kind(
        senders.ender,
        &stream(STREAM_BYTES, LINE),
        "STREAM_BYTES on the END_SESSION badge",
        phase,
    );
    assert_wrong_kind(
        senders.process,
        &IpcMessage::new(END_SESSION),
        "END_SESSION on a process's badge",
        phase,
    );
}

/// What the ending session's sender saw: the lines logd answered, the
/// refusals `WINDOW_FULL` it sent again, and how its first call that was
/// neither ended.
struct Drained
{
    /// The lines logd answered `0`.
    answered: u64,
    /// The lines logd refused `WINDOW_FULL`, each sent again.
    refused: u64,
    /// The reply's label, or why there was none.
    last: Result<u64, String>,
    /// How long that call took.
    took: Duration,
}

/// What the ending session's sender shares with svctest's main thread.
struct DrainState
{
    /// The lines logd answered `0`.
    answered: AtomicU64,
    /// The lines logd refused `WINDOW_FULL`.
    refused: AtomicU64,
    /// Set once the main thread has revoked the session's SEND parent.
    revoked: AtomicBool,
}

/// Send numbered lines on `drainer` until a call is neither answered `0` nor
/// refused `WINDOW_FULL`, counting the answered ones and the refusals in
/// `state` as they come. A line refused `WINDOW_FULL` was not consumed: it is
/// sent again after the refusal's retry hint, as the log library sends it
/// (services/logd/docs/ipc-interface.md § Hold window). Once [`DRAIN_MAX`]
/// lines are answered, the next is sent only after the revoke.
fn drain_sender(drainer: u64, state: &DrainState) -> Drained
{
    let answered = &state.answered;
    let refused = &state.refused;
    loop
    {
        let n = answered.load(Ordering::Acquire);
        if n >= DRAIN_MAX
        {
            await_revoke(&state.revoked);
        }
        let text = format!("{DRAIN_LINE}{n}\n");
        let start = Instant::now();
        let reply = try_call(
            drainer,
            &stream(STREAM_BYTES, text.as_bytes()),
            CALL_BOUND_MS,
        );
        match reply
        {
            Ok(reply) if reply.label == 0 =>
            {
                answered.fetch_add(1, Ordering::AcqRel);
            }
            Ok(reply) if reply.label == WINDOW_FULL =>
            {
                refused.fetch_add(1, Ordering::AcqRel);
                let hint = reply.word(0).min(u64::from(CALL_BOUND_MS));
                std::thread::sleep(Duration::from_millis(hint));
            }
            last =>
            {
                return Drained {
                    answered: answered.load(Ordering::Acquire),
                    refused: refused.load(Ordering::Acquire),
                    last: last.map(|reply| reply.label),
                    took: start.elapsed(),
                };
            }
        }
    }
}

/// Wait for the main thread's revoke, which follows [`DRAIN_BEFORE_REVOKE`]
/// answered lines at once: a test wait bound, for a main thread that ended.
fn await_revoke(revoked: &AtomicBool)
{
    let start = Instant::now();
    while !revoked.load(Ordering::Acquire)
    {
        assert!(
            start.elapsed() < Duration::from_millis(u64::from(CALL_BOUND_MS)),
            "logd_sessions: the ending session's sender had {DRAIN_MAX} lines answered and no \
             revoke within {CALL_BOUND_MS} ms"
        );
        std::thread::yield_now();
    }
}

/// Send lines on `senders`' drainer from a thread of its own and, once
/// [`DRAIN_BEFORE_REVOKE`] are answered or logd has refused one `WINDOW_FULL`,
/// end the session in sessiond's order: revoke `fresh`'s parent, then
/// `END_SESSION`. What the thread saw.
fn end_while_sending(fresh: &Fresh, senders: &Senders, phase: &str) -> Drained
{
    let state = Arc::new(DrainState {
        answered: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        revoked: AtomicBool::new(false),
    });
    let cap = senders.drainer;
    let shared = Arc::clone(&state);
    let sender = std::thread::spawn(move || drain_sender(cap, &shared));
    let answered = &state.answered;
    let refused = &state.refused;
    let start = Instant::now();
    // A sender that ended before the revoke is reported by `check_end`, with
    // the answer that ended it.
    while answered.load(Ordering::Acquire) < DRAIN_BEFORE_REVOKE
        && refused.load(Ordering::Acquire) == 0
        && !sender.is_finished()
    {
        assert!(
            start.elapsed() < Duration::from_millis(u64::from(CALL_BOUND_MS)),
            "{phase}: the ending session's sender had {} lines answered, not {DRAIN_BEFORE_REVOKE}",
            answered.load(Ordering::Acquire)
        );
        std::thread::yield_now();
    }
    syscall::cap_revoke_all(fresh.parent)
        .unwrap_or_else(|e| panic!("{phase}: revoking the session's SEND parent failed ({e})"));
    state.revoked.store(true, Ordering::Release);
    minter_call(
        senders.ender,
        &IpcMessage::new(END_SESSION),
        SESSION_OK,
        "END_SESSION",
    );
    sender
        .join()
        .unwrap_or_else(|_| panic!("{phase}: the ending session's sender panicked"))
}

/// The session ends in sessiond's order while a sender sends: the revoke of
/// the parent kills every SEND derived from it, so the sender's first call
/// that logd neither answers `0` nor refuses `WINDOW_FULL` fails as a call
/// on a dead SEND; `END_SESSION` is answered once logd has served every line
/// queued before it, and the origin stays while its lines do. The count of
/// the sender's lines refused `WINDOW_FULL`.
fn check_end(
    query: u64,
    fresh: &Fresh,
    senders: &Senders,
    session: u32,
    id: SessionId,
    phase: &str,
) -> u64
{
    let drained = end_while_sending(fresh, senders, phase);
    assert!(
        drained.last.is_err(),
        "{phase}: the ending session's sender's line was answered {:#x}, not refused as a dead \
         SEND",
        drained.last.as_ref().map_or(0, |&label| label)
    );
    assert!(
        drained.took < Duration::from_millis(u64::from(UNSERVED_BOUND_MS)),
        "{phase}: a line on the revoked SEND waited {} ms, not refused at once ({:?})",
        drained.took.as_millis(),
        drained.last.err()
    );
    let held = drained_lines(query, phase);
    assert_eq!(
        held, drained.answered,
        "{phase}: logd's history holds {held} of the {} lines it answered before the session's end",
        drained.answered
    );
    let dead = try_call(senders.process, &stream(STREAM_BYTES, LINE), CALL_BOUND_MS);
    assert!(
        dead.is_err(),
        "{phase}: the process's SEND still reaches logd after the revoke"
    );
    let late = syscall::cap_derive_badge(
        fresh.original,
        syscall::RIGHTS_EP_SEND,
        badge_of(Kind::CLIENT, PROCESS_E),
    )
    .unwrap_or_else(|e| panic!("{phase}: deriving a SEND from the original failed ({e})"));
    let unserved = try_call(late, &stream(STREAM_BYTES, LINE), UNSERVED_BOUND_MS);
    let _ = syscall::cap_delete(late);
    assert!(
        unserved.is_err(),
        "{phase}: logd still answers on the session's endpoint after END_SESSION"
    );
    let process = badge_of(Kind::CLIENT, PROCESS_A);
    assert!(
        slots(query, phase)
            .iter()
            .any(|entry| entry.badge == process),
        "{phase}: the ended session's slot left the table with its endpoint"
    );
    let closed = origin(query, session, "of the ended session", phase);
    assert!(
        closed.ended,
        "{phase}: the ended session's origin reads open"
    );
    assert_eq!(
        closed.session.map(|s| s.id),
        Some(id),
        "{phase}: the ended origin's session id"
    );
    drained.refused
}

/// The entries of logd's history, read through `query`, that hold a line
/// of the ending session's sender.
fn drained_lines(query: u64, phase: &str) -> u64
{
    let mut held = 0u64;
    super::procmgr::try_logd_history_of(query, Some(badge_of(Kind::CLIENT, PROCESS_D)), |entry| {
        if entry
            .bytes
            .windows(DRAIN_LINE.len())
            .any(|w| w == DRAIN_LINE.as_bytes())
        {
            held = held.saturating_add(1);
        }
        true
    })
    .unwrap_or_else(|e| panic!("{phase}: logd's history was not read ({e})"));
    held
}

/// `RESET_SESSIONS` drops the sessions that remain: one opened after the
/// first one ended.
fn check_reset_count(minter: u64, phase: &str)
{
    let second = Fresh::new(phase);
    open(minter, &second, phase);
    let reply = minter_call(
        minter,
        &minter_message(&MinterRequest::Reset),
        SESSION_OK,
        "RESET_SESSIONS",
    );
    assert_eq!(
        reply.word(0),
        1,
        "{phase}: RESET_SESSIONS dropped {} sessions, not the 1 open",
        reply.word(0)
    );
    second.delete();
}

/// Send a line as process `identity` on `fresh`'s session, asserting logd
/// answers it. The SEND it went on.
fn send_as(fresh: &Fresh, identity: u64, phase: &str) -> u64
{
    let badge = badge_of(Kind::CLIENT, identity);
    let send = syscall::cap_derive_badge(fresh.parent, syscall::RIGHTS_EP_SEND, badge)
        .unwrap_or_else(|e| panic!("{phase}: deriving a process's SEND failed ({e})"));
    assert_served(
        send,
        &stream(STREAM_BYTES, LINE),
        "STREAM_BYTES of a session served",
        phase,
    );
    send
}

/// See the module documentation.
fn dead_senders_phase(caps: &Caps)
{
    let phase = "logd_dead_senders";
    let minter = caps.logd_sessions_test;
    let query = caps.logd_query;
    assert_ne!(minter, 0, "{phase}: no logd.sessions.test seed in slot 27");
    assert_ne!(query, 0, "{phase}: no logd.query seed");

    let fresh = Fresh::new(phase);
    open(minter, &fresh, phase);
    let senders: Vec<u64> = (DEAD_FIRST..DEAD_END).collect();
    let badges: Vec<u64> = senders
        .iter()
        .map(|&identity| badge_of(Kind::CLIENT, identity))
        .collect();
    let evicted = || {
        slots(query, phase)
            .iter()
            .any(|slot| slot.state == SLOT_EVICTED_RESYNC && badges.contains(&slot.badge))
    };
    let mut sent = 0usize;
    let mut seen = false;
    for some in senders.chunks(DEAD_SENDERS_LOOK)
    {
        for &identity in some
        {
            let _ = syscall::cap_delete(send_as(&fresh, identity, phase));
        }
        sent = sent.saturating_add(some.len());
        std::thread::sleep(LOOK_INTERVAL);
        seen = evicted();
        if seen
        {
            break;
        }
    }
    let start = Instant::now();
    while !seen
    {
        assert!(
            start.elapsed() < Duration::from_millis(u64::from(CALL_BOUND_MS)),
            "{phase}: no resync evicted a slot of {sent} dead senders"
        );
        std::thread::sleep(LOOK_INTERVAL);
        seen = evicted();
    }
    let reply = minter_call(
        minter,
        &minter_message(&MinterRequest::Reset),
        SESSION_OK,
        "RESET_SESSIONS after the resync",
    );
    drop_caps(&reply);
    fresh.delete();
    std::os::seraph::log!("{phase}: a resync evicted the slots of {sent} dead senders");
}

/// See the module documentation.
fn receive_revoked_phase(caps: &Caps)
{
    let phase = "logd_session_receive_revoked";
    let minter = caps.logd_sessions_test;
    let query = caps.logd_query;
    assert_ne!(minter, 0, "{phase}: no logd.sessions.test seed in slot 27");
    assert_ne!(query, 0, "{phase}: no logd.query seed");

    // The receive side logd is handed is the child of one svctest keeps, whose
    // revoke reaches logd's alone.
    let mut fresh = Fresh::new(phase);
    let kept = fresh.receive;
    fresh.receive = syscall::cap_derive(kept, syscall::RIGHTS_EP_RECEIVE)
        .unwrap_or_else(|e| panic!("{phase}: deriving the receive side failed ({e})"));
    open(minter, &fresh, phase);
    let beside = Fresh::new(phase);
    open(minter, &beside, phase);
    let sender = send_as(&fresh, REVOKED, phase);
    let beside_sender = send_as(&beside, BESIDE, phase);
    let session = slot_of(
        &slots(query, phase),
        badge_of(Kind::CLIENT, REVOKED),
        "the process's badge",
        phase,
    )
    .session;
    assert_ne!(session, 0, "{phase}: the slot has no session reference");

    syscall::cap_revoke_all(kept)
        .unwrap_or_else(|e| panic!("{phase}: revoking the receive side failed ({e})"));
    let queued =
        std::thread::spawn(move || try_call(sender, &stream(STREAM_BYTES, LINE), CALL_BOUND_MS));
    let start = Instant::now();
    while !origin(
        query,
        session,
        "of the session whose receive side is gone",
        phase,
    )
    .ended
    {
        assert!(
            start.elapsed() < Duration::from_millis(u64::from(CALL_BOUND_MS)),
            "{phase}: logd has not ended the session within {CALL_BOUND_MS} ms"
        );
        std::thread::sleep(LOOK_INTERVAL);
    }

    assert_served(
        beside_sender,
        &stream(STREAM_BYTES, LINE),
        "STREAM_BYTES of the session beside the ended one",
        phase,
    );
    let after = Fresh::new(phase);
    open(minter, &after, phase);
    let after_sender = send_as(&after, AFTER, phase);

    // The end of the caps that receive, svctest's own, ends the queued call.
    let _ = syscall::cap_delete(kept);
    fresh.delete();
    let answer = queued
        .join()
        .unwrap_or_else(|_| panic!("{phase}: the queued call's thread panicked"));
    assert!(
        answer.is_err(),
        "{phase}: logd answered on a receive side that was revoked"
    );
    let reply = minter_call(
        minter,
        &minter_message(&MinterRequest::Reset),
        SESSION_OK,
        "RESET_SESSIONS after the revoke",
    );
    drop_caps(&reply);
    assert_eq!(
        reply.word(0),
        2,
        "{phase}: RESET_SESSIONS dropped another count of sessions than the two served"
    );
    for cap in [sender, beside_sender, after_sender]
    {
        let _ = syscall::cap_delete(cap);
    }
    beside.delete();
    after.delete();
    std::os::seraph::log!(
        "{phase}: logd ended the session whose receive side was revoked and served the others"
    );
}
