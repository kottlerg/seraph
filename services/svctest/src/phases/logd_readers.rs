// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/logd_readers.rs

//! A session's readers on logd's session endpoint
//! (services/logd/docs/ipc-interface.md § Session readers).
//!
//! Three sessions open on `logd.sessions.test` as `logd_sessions` opens one,
//! of owners A, B and C, whose read scopes are A's own (`own`), B's own and
//! the system's (`own+system`), and A's (`sessions` naming A's profile, so
//! C's own lines are hidden from C). A process of each registers a name and
//! sends a line, and svctest logs one line of its own, the system's origin. A
//! reader, a SEND of `ipc::log_labels::READER_BADGE` derived from the
//! session's `SEND|GRANT` parent, is minted on each.
//!
//! - `logd_readers`: `QUERY_SLOTS` and `QUERY_HISTORY` through a reader
//!   show only what its scope shows, the slots and lines of A for readers A
//!   and C, and those of B and svctest's own for reader B. `QUERY_ORIGIN` of
//!   another owner's session and `QUERY_SLOT_IDENTITY` of its slot answer
//!   `QUERY_STALE` through reader A, and `QUERY_ORIGIN` of A's own reads its
//!   owner. A process's badge sending `QUERY_SLOTS` and a reader sending
//!   `STREAM_BYTES` are each refused with the gate's `WrongKind`, and each of a
//!   reader's requests with a data word or a capability more than it takes,
//!   for its count. Reader A's
//!   subscriber is not signalled for a line of B's and is for a line of A's.
//!   A reader holds two subscriptions, the third answers `QUERY_FULL`, and a
//!   subscription is accepted again once logd has ended the others. A step
//!   that ends a subscription waits until logd has ended it, so the next
//!   step's subscriptions find their session's quota free. Each session ends in
//!   sessiond's order (revoke the parent, then `END_SESSION`, answered
//!   `SESSION_OK`), after which a reader minted before is dead, and a
//!   subscription A's reader held across the end has ended: logd revoked the
//!   subscriber's copy of its token, with every copy the subscriber derived
//!   from it, and deleted its signal.

use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::badge::Kind;
use ipc::log_labels::{
    Class, END_BADGE, END_SESSION, LOG_SUBSCRIBE, OwnerId, QUERY_HISTORY, QUERY_ORIGIN,
    QUERY_SLOT_IDENTITY, QUERY_SLOTS, READER_BADGE, SESSION_OK, SESSION_TABLE, Scope, SessionId,
};
use ipc::log_query::{
    OriginEntry, QUERY_FULL, QUERY_OK, QUERY_STALE, SLOT_LIVE, SlotEntry, origin_entry,
    origin_request, reply_status, slot_identity_request, slots_request,
};
use ipc::stream_labels::{STREAM_BYTES, STREAM_REGISTER_NAME};

use super::logd_follow::Subscriber;
use super::logd_sessions::{
    CALL_BOUND_MS, Fresh, assert_served, assert_wrong_kind, badge_of, minter_call, open_as,
    slot_of, slots, stream, try_call,
};
use super::procmgr::{logd_query_call, try_logd_history_of};
use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "logd_readers",
        run: logd_readers_phase,
    }]
}

/// How long the phase waits for a signal logd must not send: a test wait
/// bound, long against logd's retention of a line and its signal.
const NO_SIGNAL_WAIT_MS: u64 = 300;

/// How long the phase waits for a notification pending from before the
/// subscription to be consumed: a test wait bound.
const DRAIN_WAIT_MS: u64 = 50;

/// How long the phase waits for logd to end the subscription of a session
/// that has ended: a test wait bound, as `logd_follow`'s for the end of a
/// subscription whose token svctest deleted.
const ENDED_WAIT: Duration = Duration::from_secs(30);

/// The pause between polls for an ended subscription.
const POLL: Duration = Duration::from_millis(10);

/// The most subscriptions one session's readers hold
/// (`SESSION_SUBSCRIBERS_QUOTA` in logd).
const SUBSCRIPTIONS_PER_SESSION: usize = 2;

/// The copies the subscriber derives from its token before its session ends:
/// past the 256 descendants the kernel frees in one batch of a revoke
/// (`MAX_REVOKE_EDITS`), so logd's revoke takes several.
const TOKEN_COPIES: usize = 600;

/// The owners of the three sessions.
/// A's owner.
const OWNER_A: OwnerId = OwnerId([0xa1; 16]);
/// B's owner.
const OWNER_B: OwnerId = OwnerId([0xb2; 16]);
/// C's owner.
const OWNER_C: OwnerId = OwnerId([0xc3; 16]);
/// The three owners in session order.
const OWNERS: [OwnerId; 3] = [OWNER_A, OWNER_B, OWNER_C];

/// The profile names of the three sessions.
const PROFILES: [&[u8]; 3] = [b"svctest-read-a", b"svctest-read-b", b"svctest-read-c"];

/// The names each session's process registers.
const NAMES: [&[u8]; 3] = [b"svctest-ra", b"svctest-rb", b"svctest-rc"];

/// The lines each session's process sends.
const LINES: [&[u8]; 3] = [
    b"readers-line-a\n",
    b"readers-line-b\n",
    b"readers-line-c\n",
];

/// The identities of the three processes' badges.
const IDENTITIES: [u64; 3] = [0x7ead_0a01, 0x7ead_0b01, 0x7ead_0c01];

/// The line svctest logs on its own stream, the system's origin.
const SYSTEM_LINE: &str = "readers-line-system";

/// The text of each line the phase looks for in a history: the three
/// sessions' lines and the system's.
const MARKERS: [&[u8]; 4] = [
    b"readers-line-a",
    b"readers-line-b",
    b"readers-line-c",
    b"readers-line-system",
];

/// The line B's process sends for the wake check.
const WAKE_LINE_B: &[u8] = b"logd_readers wake b\n";

/// The line A's process sends for the wake check.
const WAKE_LINE_A: &[u8] = b"logd_readers wake a\n";

/// One session of the phase and what svctest holds of it.
struct Member
{
    fresh: Fresh,
    id: SessionId,
    /// The process's SEND, which registers a name and sends a line.
    process: u64,
    /// The `END_SESSION` SEND.
    ender: u64,
    /// The reader's SEND.
    reader: u64,
}

impl Member
{
    /// Open session `n` through `minter` with `scope`, and derive its
    /// process, ender and reader.
    fn open(minter: u64, n: usize, scope: Scope, phase: &str) -> Self
    {
        let owner = *OWNERS.get(n).expect("logd_readers: session index");
        let profile = *PROFILES.get(n).expect("logd_readers: session index");
        let identity = *IDENTITIES.get(n).expect("logd_readers: session index");
        let fresh = Fresh::new(phase);
        let id = open_as(
            minter,
            &fresh,
            Class::Interactive,
            owner,
            profile,
            scope,
            phase,
        );
        let process = syscall::cap_derive_badge(
            fresh.parent,
            syscall::RIGHTS_EP_SEND,
            badge_of(Kind::CLIENT, identity),
        )
        .unwrap_or_else(|e| panic!("{phase}: deriving session {n}'s process SEND failed ({e})"));
        let ender = syscall::cap_derive_badge(fresh.original, syscall::RIGHTS_EP_SEND, END_BADGE)
            .unwrap_or_else(|e| panic!("{phase}: deriving session {n}'s END_SESSION failed ({e})"));
        let reader =
            syscall::cap_derive_badge(fresh.parent, syscall::RIGHTS_EP_SEND_GRANT, READER_BADGE)
                .unwrap_or_else(|e| panic!("{phase}: minting session {n}'s reader failed ({e})"));
        Self {
            fresh,
            id,
            process,
            ender,
            reader,
        }
    }

    /// The badge of the process's slot.
    fn badge(n: usize) -> u64
    {
        badge_of(
            Kind::CLIENT,
            *IDENTITIES.get(n).expect("logd_readers: session index"),
        )
    }
}

/// The entries of the three sessions' slots and svctest's own, as the master
/// endpoint lists them.
struct Master
{
    /// The three sessions' slots.
    sessions: [SlotEntry; 3],
    /// svctest's own slot, the system's origin.
    own: SlotEntry,
}

/// The slots of the three sessions and svctest's own in `entries`.
fn master_slots(entries: &[SlotEntry], phase: &str) -> Master
{
    let of = |n: usize| {
        slot_of(
            entries,
            Member::badge(n),
            "a session's process (step 3, master)",
            phase,
        )
    };
    let own = entries
        .iter()
        .find(|e| e.name() == b"svctest" && e.state == SLOT_LIVE && e.session == 0)
        .copied()
        .unwrap_or_else(|| panic!("{phase}: step 3: no live system slot named svctest"));
    Master {
        sessions: [of(0), of(1), of(2)],
        own,
    }
}

/// Assert that `reader` lists the slots of `shown` among the master's
/// four (the three sessions' and svctest's own) and not the others.
fn check_reader_slots(reader: u64, master: &Master, shown: [bool; 4], who: &str, phase: &str)
{
    let listed = slots(reader, phase);
    let all = [
        master.sessions.first().copied(),
        master.sessions.get(1).copied(),
        master.sessions.get(2).copied(),
        Some(master.own),
    ];
    let names = ["A's", "B's", "C's", "svctest's own"];
    for ((slot, want), name) in all.iter().zip(shown).zip(names)
    {
        let slot = slot.expect("logd_readers: four slots");
        let present = listed.iter().any(|e| e.badge == slot.badge);
        assert_eq!(
            present,
            want,
            "{phase}: step 3: reader {who}'s QUERY_SLOTS {} the {name} slot",
            if present { "lists" } else { "omits" }
        );
    }
}

/// Which of [`MARKERS`] a walk of the whole history through `cap` holds.
fn history_markers(cap: u64, phase: &str) -> [bool; 4]
{
    let mut found = [false; 4];
    try_logd_history_of(cap, None, |entry| {
        for (hit, marker) in found.iter_mut().zip(MARKERS)
        {
            if entry.bytes.windows(marker.len()).any(|w| w == marker)
            {
                *hit = true;
            }
        }
        true
    })
    .unwrap_or_else(|e| panic!("{phase}: step 3: a reader's history was not read ({e})"));
    found
}

/// Assert that `reader`'s history holds exactly the markers of `want`.
fn check_reader_history(reader: u64, want: [bool; 4], who: &str, phase: &str)
{
    assert_eq!(
        history_markers(reader, phase),
        want,
        "{phase}: step 3: reader {who}'s QUERY_HISTORY holds the lines [a, b, c, system] shown"
    );
}

/// The origin `session` names through `cap`, whose status is `QUERY_OK`.
fn origin_of(cap: u64, session: u32, what: &str, phase: &str) -> OriginEntry
{
    let reply = logd_query_call(cap, &origin_request(session));
    assert_eq!(
        reply_status(reply.label),
        QUERY_OK,
        "{phase}: step 4: QUERY_ORIGIN {what} replied {:#x}",
        reply.label
    );
    origin_entry(&reply)
        .unwrap_or_else(|| panic!("{phase}: step 4: QUERY_ORIGIN {what} replied no origin"))
}

/// Assert that the status of `msg` on `cap` is `want`.
fn assert_status(cap: u64, msg: &IpcMessage, want: u64, what: &str, phase: &str)
{
    let reply = logd_query_call(cap, msg);
    assert_eq!(
        reply_status(reply.label),
        want,
        "{phase}: {what} replied {:#x}, not status {want}",
        reply.label
    );
}

/// Whether the subscriber's signal is notified within `wait_ms`.
fn signalled(sub: &Subscriber, wait_ms: u64) -> bool
{
    syscall::notification_wait_timeout(sub.signal, wait_ms).is_ok_and(|bits| bits & 1 != 0)
}

/// A subscription on `cap`, asserted accepted.
fn subscribed(cap: u64, what: &str, phase: &str) -> Subscriber
{
    let mut sub = Subscriber::new();
    sub.subscribe(cap)
        .unwrap_or_else(|s| panic!("{phase}: {what}: LOG_SUBSCRIBE refused ({s})"));
    sub
}

/// See the module documentation.
fn logd_readers_phase(caps: &Caps)
{
    let phase = "logd_readers";
    let minter = caps.logd_sessions_test;
    let query = caps.logd_query;
    assert_ne!(minter, 0, "{phase}: no logd.sessions.test seed in slot 27");
    assert_ne!(query, 0, "{phase}: no logd.query seed");
    let members = open_members(minter, phase);
    let master = check_shown(&members, query, phase);
    check_hidden(&members, &master, phase);
    check_gate(&members, phase);
    check_wake(&members, phase);
    check_quota(&members, phase);
    end_members(&members, phase);
    std::os::seraph::log!("{phase}: readers saw only their scope's slots, lines and wakes");
}

/// Steps 1 and 2: open the three sessions on `minter`, have each one's
/// process register its name and send its line, and log svctest's own line.
fn open_members(minter: u64, phase: &str) -> [Member; 3]
{
    let own = Scope::new(&[OWNER_A]).unwrap_or_else(|| panic!("{phase}: no read scope"));
    let own_system = Scope::new(&[OWNER_B])
        .unwrap_or_else(|| panic!("{phase}: no read scope"))
        .with_system();
    let named_a = Scope::new(&[OWNER_A]).unwrap_or_else(|| panic!("{phase}: no read scope"));
    let members = [
        Member::open(minter, 0, own, phase),
        Member::open(minter, 1, own_system, phase),
        Member::open(minter, 2, named_a, phase),
    ];
    for (n, member) in members.iter().enumerate()
    {
        assert_served(
            member.process,
            &stream(
                STREAM_REGISTER_NAME,
                NAMES.get(n).copied().expect("logd_readers: session index"),
            ),
            "step 2: STREAM_REGISTER_NAME on a session's process",
            phase,
        );
        assert_served(
            member.process,
            &stream(
                STREAM_BYTES,
                LINES.get(n).copied().expect("logd_readers: session index"),
            ),
            "step 2: STREAM_BYTES on a session's process",
            phase,
        );
    }
    std::os::seraph::log!("{SYSTEM_LINE}");
    members
}

/// Step 3: what each reader shows, against the master endpoint's slots
/// through `query`, which it returns.
fn check_shown(members: &[Member; 3], query: u64, phase: &str) -> Master
{
    let master = master_slots(&slots(query, phase), phase);
    let [a, b, c] = members;
    check_reader_slots(a.reader, &master, [true, false, false, false], "A", phase);
    check_reader_history(a.reader, [true, false, false, false], "A", phase);
    check_reader_slots(b.reader, &master, [false, true, false, true], "B", phase);
    check_reader_history(b.reader, [false, true, false, true], "B", phase);
    check_reader_slots(c.reader, &master, [true, false, false, false], "C", phase);
    check_reader_history(c.reader, [true, false, false, false], "C", phase);
    master
}

/// Step 4: the origin and slot identity of a session reader A does not see,
/// and the origin of its own.
fn check_hidden(members: &[Member; 3], master: &Master, phase: &str)
{
    let [a, _, _] = members;
    let [slot_a, slot_b, _] = master.sessions;
    assert_status(
        a.reader,
        &origin_request(slot_b.session),
        QUERY_STALE,
        "step 4: QUERY_ORIGIN of B's session through reader A",
        phase,
    );
    let origin = origin_of(
        a.reader,
        slot_a.session,
        "of A's session through reader A",
        phase,
    );
    assert_eq!(origin.owner, OWNER_A, "{phase}: step 4: A's origin owner");
    assert_eq!(
        origin.session.map(|s| s.id),
        Some(a.id),
        "{phase}: step 4: A's origin session id"
    );
    assert_status(
        a.reader,
        &slot_identity_request(slot_b.serial),
        QUERY_STALE,
        "step 4: QUERY_SLOT_IDENTITY of B's slot through reader A",
        phase,
    );
}

/// Step 5: the endpoint's table refuses each badge the labels of another
/// kind, a label it has no row for, and a reader's request of another count.
fn check_gate(members: &[Member; 3], phase: &str)
{
    let [a, _, _] = members;
    assert_wrong_kind(
        a.process,
        &slots_request(None),
        "step 5: QUERY_SLOTS on a process's badge",
        phase,
    );
    assert_wrong_kind(
        a.reader,
        &stream(STREAM_BYTES, WAKE_LINE_A),
        "step 5: STREAM_BYTES on a reader",
        phase,
    );
    assert_wrong_kind(
        a.reader,
        &IpcMessage::new(END_SESSION),
        "step 5: END_SESSION on a reader",
        phase,
    );
    let gate = GateCheck {
        table: &SESSION_TABLE,
        send: a.reader,
        server: "logd's session endpoint",
        phase,
    };
    gate.refuses_unknown_label();
    for label in [
        QUERY_SLOTS,
        QUERY_HISTORY,
        QUERY_ORIGIN,
        QUERY_SLOT_IDENTITY,
        LOG_SUBSCRIBE,
    ]
    {
        gate.refuses_extra_words(label);
        gate.refuses_extra_caps(label);
    }
}

/// Step 6: reader A's subscriber wakes for a line of A's and not for one of
/// B's.
fn check_wake(members: &[Member; 3], phase: &str)
{
    let [a, b, _] = members;
    let sub = subscribed(a.reader, "step 6", phase);
    let _ = signalled(&sub, DRAIN_WAIT_MS);
    assert_served(
        b.process,
        &stream(STREAM_BYTES, WAKE_LINE_B),
        "step 6: STREAM_BYTES on B's process",
        phase,
    );
    assert!(
        !signalled(&sub, NO_SIGNAL_WAIT_MS),
        "{phase}: step 6: reader A's subscriber was signalled for a line of B's"
    );
    assert_served(
        a.process,
        &stream(STREAM_BYTES, WAKE_LINE_A),
        "step 6: STREAM_BYTES on A's process",
        phase,
    );
    assert!(
        signalled(&sub, u64::from(CALL_BOUND_MS)),
        "{phase}: step 6: reader A's subscriber was not signalled within {CALL_BOUND_MS} ms of a \
         line of A's"
    );
    sub.end_awaited("step 6", phase);
}

/// Step 7: session A's readers hold `SUBSCRIPTIONS_PER_SESSION`
/// subscriptions, one more is refused `QUERY_FULL`, and one is accepted
/// once logd has ended them.
fn check_quota(members: &[Member; 3], phase: &str)
{
    let [a, _, _] = members;
    let held: Vec<Subscriber> = (1..=SUBSCRIPTIONS_PER_SESSION)
        .map(|n| {
            let what =
                format!("step 7: subscription {n} of {SUBSCRIPTIONS_PER_SESSION} within the quota");
            subscribed(a.reader, &what, phase)
        })
        .collect();
    let mut over = Subscriber::new();
    assert_eq!(
        over.subscribe(a.reader).err(),
        Some(QUERY_FULL),
        "{phase}: step 7: a subscription past {SUBSCRIPTIONS_PER_SESSION} on one session not \
         refused QUERY_FULL"
    );
    for sub in held
    {
        sub.end_awaited("step 7: a subscription within the quota", phase);
    }
    if let Err(status) = over.subscribe(a.reader)
    {
        panic!("{phase}: step 7: a subscription once logd ended the others refused ({status})");
    }
    over.end_awaited(
        "step 7: the subscription accepted once logd ended the others",
        phase,
    );
}

/// Step 8: end each session in sessiond's order, after which its reader is
/// dead, and a subscription its reader held has ended with the copies made of
/// its token, and delete what the phase holds.
fn end_members(members: &[Member; 3], phase: &str)
{
    let [a, _, _] = members;
    let kept = subscribed(
        a.reader,
        "step 8: a subscription held across END_SESSION",
        phase,
    );
    let copies: Vec<u64> = (0..TOKEN_COPIES)
        .map(|n| {
            syscall::cap_derive(kept.token, 0)
                .unwrap_or_else(|e| panic!("{phase}: step 8: copy {n} of the token ({e})"))
        })
        .collect();
    for (n, member) in members.iter().enumerate()
    {
        syscall::cap_revoke_all(member.fresh.parent)
            .unwrap_or_else(|e| panic!("{phase}: step 8: revoking session {n}'s parent ({e})"));
        minter_call(
            member.ender,
            &IpcMessage::new(END_SESSION),
            SESSION_OK,
            "step 8: END_SESSION",
        );
        assert!(
            reader_dead(member.reader),
            "{phase}: step 8: session {n}'s reader still reaches logd after the revoke"
        );
        if n == 0
        {
            check_ended_with_session(&kept, &copies, phase);
        }
    }
    kept.end();
    for member in members
    {
        for cap in [member.reader, member.process, member.ender]
        {
            let _ = syscall::cap_delete(cap);
        }
        member.fresh.delete();
    }
}

/// Step 8: the subscription `kept` of session A's reader ends with A: logd
/// revokes the subscriber's copy of the token and the `copies` derived from
/// it, so the token falls to logd's reference, and on its binding's post
/// deletes its copy of the signal.
fn check_ended_with_session(kept: &Subscriber, copies: &[u64], phase: &str)
{
    let deadline = Instant::now()
        .checked_add(ENDED_WAIT)
        .expect("logd_readers: deadline overflowed");
    while !kept.signal_sole()
    {
        assert!(
            Instant::now() < deadline,
            "{phase}: step 8: logd still holds the signal of A's subscription {ENDED_WAIT:?} \
             after END_SESSION"
        );
        std::thread::sleep(POLL);
    }
    for &copy in core::iter::once(&kept.token).chain(copies)
    {
        assert!(
            syscall::cap_info(copy, syscall::CAP_INFO_SOLE_REFERENCE).is_err(),
            "{phase}: step 8: a copy of the token outlived the subscription A's END_SESSION ended"
        );
    }
}

/// Whether a `QUERY_SLOTS` on `reader` goes unanswered.
fn reader_dead(reader: u64) -> bool
{
    try_call(reader, &slots_request(None), CALL_BOUND_MS).is_err()
}
