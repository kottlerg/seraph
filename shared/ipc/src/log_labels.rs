// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/log_labels.rs

//! IPC labels for the system log endpoint's legacy discovery interface
//! and the one-shot init-logd → real-logd handover.
//!
//! Distinct from [`stream_labels`](crate::stream_labels): the latter carry payload (bytes,
//! names) on badged SEND caps that have already been minted; these
//! labels are spoken on caps that mediate cap acquisition or state
//! transfer. The master log endpoint's badges are in the kind and rights
//! layout (`crate::badge`): a sender's is a client badge, its identity the
//! sender's, and the query, flush, control and follow authorities are rights
//! of a client badge ([`CLIENT_RIGHTS`]). logd's session minter,
//! `logd.sessions`, is a kind of its own there ([`SESSION_MINTER`]). Every
//! label logd serves on the master endpoint is a row of the request gate's
//! [`TABLE`] (`crate::gate`), and every label of a session's log endpoint one
//! of [`SESSION_TABLE`].
//!
//! Every process receives a pre-installed badged SEND cap in
//! `ProcessInfo.log_send_cap` (init derives its own) and never calls
//! [`GET_LOG_CAP`]; the label is reserved, not served.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::IpcMessage;
use crate::badge::{Badge, Kind, Rights};
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, SHARED_LABELS, Table, WHOLE_LABEL};
use crate::log_control::SET_WORDS_MAX;
pub use crate::session_minter::{Minter, OwnerId, SessionId};
use crate::stream_labels::{STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME};

/// Legacy discovery label, reserved and not served.
///
/// The number is kept for a request for a freshly minted badged SEND cap on
/// the log endpoint, which no caller issues: every process's badged cap
/// arrives pre-installed in `ProcessInfo.log_send_cap`. Neither [`TABLE`],
/// real-logd's, nor `crate::init_log::TABLE`, init-logd's, holds a row of it,
/// so the request gate of either refuses it as an unknown label, with no cap
/// in the reply, and an out-of-tree caller fails closed (see
/// `services/logd/docs/ipc-interface.md`).
pub const GET_LOG_CAP: u64 = 12;

/// Handover drain: real-logd pulls init-logd's captured state.
///
/// Sent by real-logd, one chunk per call, on the single-use SEND cap
/// on init-logd's handover endpoint (`crate::init_log`) that svcmgr mints
/// it for its first launch, and for each restart until procmgr reports
/// init reaped (bootstrap `cap[1]`); a restarted instance's pull continues
/// the drain where the dead one's stopped. While the pulls come init-logd
/// receives on the handover endpoint alone, and the master log endpoint's
/// senders wait. The replies carry, in order:
///
/// * A header — the total history-entry count and the active slot
///   count.
/// * The badge table — for every active sender badge init-logd
///   has seen, the `(badge, display_name)` pair, and again for each
///   slot whose name changed after the table was sent.
/// * The captured-history ring — the complete text lines and records
///   init-logd still holds, oldest first, attributed by badge and
///   stamped as init-logd stamped them.
///
/// Wire encoding is documented in
/// `services/logd/docs/handover-protocol.md` and defined in
/// `logd-codec` (`services/logd/codec`). The data drain (`MORE`/`DONE`
/// chunks) only transfers state; init-logd's thread terminates on an
/// acknowledged [`HANDOVER_RELEASE`], not on the `DONE` chunk.
pub const HANDOVER_PULL: u64 = 13;

/// Terminal release: real-logd tells init-logd to exit.
///
/// Sent by real-logd on the same single-use SEND cap after its
/// [`HANDOVER_PULL`] drain settles (whether the drain ran to `DONE`,
/// aborted on an IPC error, or hit its iteration cap); a call that
/// fails is retried, within a wall-clock budget, until one is delivered
/// (see `services/logd/docs/handover-protocol.md` § Termination).
/// Init-logd replies with a status in the label:
///
/// * `RELEASE_ACK` (0) — it sets its handover-complete flag and
///   `sys_thread_exit`s on its next loop iteration.
/// * `RELEASE_PENDING` (1) — a display name changed after its slot was
///   sent, or the history holds an entry the drain has not sent (a line
///   taken after the last `DONE`); init-logd keeps serving, and real-logd
///   drains again with [`HANDOVER_PULL`] before it repeats the release.
///   Init-logd defers a bounded number of times (`MAX_RELEASE_DEFERRALS`)
///   and then acknowledges.
///
/// See `services/logd/docs/handover-protocol.md` § Deferred releases.
///
/// Decoupling termination from the multi-chunk data drain keeps a
/// dropped data chunk (a call that fails or runs out of its bound)
/// from wedging init-logd — which would
/// otherwise block procmgr's reap of init's Memory caps indefinitely.
pub const HANDOVER_RELEASE: u64 = 14;

/// Right of a client badge on the master log endpoint, right 0 of kind 0,
/// that authorises [`QUERY_SLOTS`], [`QUERY_HISTORY`] and [`LOG_SUBSCRIBE`],
/// the last from the pool of `SUBSCRIBERS_MAX` subscriptions. svcmgr mints
/// it over identity 0, with `GRANT` for [`LOG_SUBSCRIBE`]'s signal, from its
/// master-log source and publishes it seed-only as
/// [`crate::published_names::LOGD_QUERY`]. No sender's badge carries it: a
/// process badge is a client badge with no rights, and the reserved
/// [`crate::log_badges`] carry none.
pub const LOG_QUERY_AUTHORITY: Rights = Rights::bit::<0>();

/// Read logd's sender slots: its badge table and its retired slots,
/// ascending by badge and then state, then the previous boot's slots
/// ([`crate::log_query::SLOT_PREVIOUS`]) by ascending slot serial, a page of
/// up to [`crate::log_query::SLOTS_PAGE`] entries per call, each the badge,
/// its state (live, evicted by a death with its exit reason, evicted by a
/// resync, or of the previous boot), its display name, its slot serial and
/// its name generation. A resume at a previous slot names it by its slot
/// serial in place of the badge (`crate::log_query::SlotEntry::cursor`).
/// Served on the master log endpoint only on a badge carrying
/// [`LOG_QUERY_AUTHORITY`] or [`LOG_FOLLOW_AUTHORITY`], and on a session's
/// log endpoint only on [`READER_BADGE`], through the session's read scope
/// ([`Scope`]). Wire format: [`crate::log_query`]; specified in
/// `services/logd/docs/ipc-interface.md` § Queries and § Session readers.
pub const QUERY_SLOTS: u64 = 16;

/// Read logd's history, newest first or oldest first from a `seq`: every
/// slot's entries or one badge's, at every level or at a level and the more
/// severe, as many whole entries per call as one reply holds, each its
/// sequence, stamp, slot serial, level, kind, origin, name generation,
/// and bytes. Served on the badges [`QUERY_SLOTS`] is, a session reader's
/// answer holding only the entries its session's read scope shows. Wire
/// format: [`crate::log_query`]; specified in
/// `services/logd/docs/ipc-interface.md` § Queries and § Session readers.
pub const QUERY_HISTORY: u64 = 17;

/// Read a session origin logd keeps, named by the session reference a
/// [`QUERY_SLOTS`] entry carries: its class, its owner's id, its profile
/// name, logd's id of the session and whether it ended. Served on the badges
/// [`QUERY_SLOTS`] is, a session reader refused an origin its session's read
/// scope hides as one logd no longer keeps. Wire format: [`crate::log_query`];
/// specified in `services/logd/docs/ipc-interface.md` § Queries and § Session
/// readers.
pub const QUERY_ORIGIN: u64 = 22;

/// Read the app identity of a sender slot, named by the slot serial a
/// [`QUERY_SLOTS`] entry carries, live or retired: pending while logd asks
/// procmgr, unknown when procmgr no longer knew the process that held the
/// badge when the slot was made, none for a sender not created from an app,
/// or the app's identifier and entry with its root's scope and label and the
/// identity flags procmgr recorded. A previous boot's slot has none to read.
/// Served on the badges [`QUERY_SLOTS`] is, a session reader refused a slot
/// its session's read scope hides as one logd does not hold. Wire format:
/// [`crate::log_query`]; specified in `services/logd/docs/ipc-interface.md`
/// § Queries and § Session readers.
pub const QUERY_SLOT_IDENTITY: u64 = 23;

/// Right of a client badge on the master log endpoint, right 1 of kind 0,
/// that authorises [`LOG_FLUSH`]. svcmgr mints it over identity 0 from its
/// master-log source and publishes it seed-only as
/// [`crate::published_names::LOGD_FLUSH`]. No sender's badge carries it, as
/// for [`LOG_QUERY_AUTHORITY`].
pub const LOG_FLUSH_AUTHORITY: Rights = Rights::bit::<1>();

/// The flush barrier: ask whether every line logd took before the call is
/// written by the sinks that hold the log, so that the caller can power the
/// system off without losing them. logd answers at once with a token and
/// `FLUSHED` or `FLUSH_PENDING` with a retry hint, and the caller asks again
/// with the token until it is flushed or its own bound passes. Served only
/// on a badge carrying [`LOG_FLUSH_AUTHORITY`]. Wire format:
/// [`crate::log_flush`]; specified in `services/logd/docs/ipc-interface.md`
/// § Flush barrier.
pub const LOG_FLUSH: u64 = 18;

/// Right of a client badge on the master log endpoint, right 3 of kind 0,
/// that authorises the reads [`LOG_QUERY_AUTHORITY`] does and
/// [`LOG_SUBSCRIBE`] from the pool of `SINK_SUBSCRIBERS_MAX` subscriptions,
/// which no holder of [`LOG_QUERY_AUTHORITY`] alone can take, kept for the
/// external sinks. svcmgr mints it over identity 0 with `GRANT` from its
/// master-log source and publishes it seed-only as
/// [`crate::published_names::LOGD_FOLLOW`]. No sender's badge carries it, as
/// for [`LOG_QUERY_AUTHORITY`].
pub const LOG_FOLLOW_AUTHORITY: Rights = Rights::bit::<3>();

/// Follow the history: the request moves logd a signal, a capability to a
/// Notification logd signals each time it retains an entry. The reply carries
/// the subscription's token, a capability to an object of logd's whose
/// deletion ends the subscription, its index, the instance epoch, and the
/// oldest and the next `seq`. A full pool is refused. Served on the master
/// log endpoint only on a badge carrying [`LOG_QUERY_AUTHORITY`] or
/// [`LOG_FOLLOW_AUTHORITY`], each its own pool, and on a session's log
/// endpoint only on [`READER_BADGE`], from the session readers' pool within
/// the session's quota, signalled only for an entry the session's read scope
/// shows. Wire format: [`crate::log_query`]; specified in
/// `services/logd/docs/ipc-interface.md` § Subscriptions and § Session
/// readers.
pub const LOG_SUBSCRIBE: u64 = 19;

/// Right of a client badge on the master log endpoint, right 2 of kind 0,
/// that authorises [`SINK_LIST`] and [`SINK_SET`]. svcmgr mints it over
/// identity 0 from its master-log source and publishes it seed-only as
/// [`crate::published_names::LOGD_CONTROL`]. No sender's badge carries it, as
/// for [`LOG_QUERY_AUTHORITY`].
pub const LOG_CONTROL_AUTHORITY: Rights = Rights::bit::<2>();

/// List logd's device sinks, one per call by index: each its name, its
/// settings in the recipe's syntax, its cursor, its drop count and its state
/// (served, unserved, stalled). Served only on a badge carrying
/// [`LOG_CONTROL_AUTHORITY`]. Wire format: [`crate::log_control`]; specified
/// in `services/logd/docs/ipc-interface.md` § Sink control.
pub const SINK_LIST: u64 = 20;

/// Change a device sink's settings: its name and a settings string in the
/// recipe's syntax, applied over the sink's settings, or refused whole when
/// it does not parse. Served only on a badge carrying
/// [`LOG_CONTROL_AUTHORITY`]. Wire format: [`crate::log_control`]; specified
/// in `services/logd/docs/ipc-interface.md` § Sink control.
pub const SINK_SET: u64 = 21;

/// Every right a client badge on the master log endpoint may carry:
/// [`LOG_QUERY_AUTHORITY`], [`LOG_FLUSH_AUTHORITY`], [`LOG_CONTROL_AUTHORITY`]
/// and [`LOG_FOLLOW_AUTHORITY`] (docs/capability-model.md § Kind and rights
/// pattern).
pub const CLIENT_RIGHTS: Rights = LOG_QUERY_AUTHORITY
    .union(LOG_FLUSH_AUTHORITY)
    .union(LOG_CONTROL_AUTHORITY)
    .union(LOG_FOLLOW_AUTHORITY);

/// Kind of logd's session minter, kind 1 with no rights: on the master log
/// endpoint the seed-only `logd.sessions` capability
/// ([`crate::published_names::LOGD_SESSIONS`]), which svcmgr mints from its
/// master-log source as [`SESSION_MINTER_BADGE`] for sessiond's recipes and
/// as [`SESSION_MINTER_TEST_BADGE`] for svctest's
/// ([`crate::published_names::LOGD_SESSIONS_TEST`]); on a session's log
/// endpoint the badge sessiond sends [`END_SESSION`] with
/// ([`END_BADGE`]). The badge's identity names the [`Minter`] on the master
/// endpoint, where the labels served on it are [`MinterOp`]'s and no other
/// kind is served them.
pub const SESSION_MINTER: Kind = Kind::new::<1>();

/// Kind of a service of a session on a session's log endpoint, kind 2 with no
/// rights: the `log_send_cap` procmgr mints at the start of a process whose
/// tree configuration states the session's endpoint as a service's
/// (`crate::procmgr_labels::LOG_SOURCE_SERVICE`), over the process's badge's
/// identity. logd shows its slot as a service of the session.
pub const SESSION_SERVICE: Kind = Kind::new::<2>();

/// Kind of a session's read capability on a session's log endpoint, kind 3
/// with no rights: the SEND with GRANT sessiond mints from the endpoint's
/// `SEND|GRANT` parent, whose revoke at the session's end ends it
/// ([`READER_BADGE`]), and hands the session's view service as the named
/// capability `logd.read` (services/sessiond/README.md § Session log
/// endpoints). logd answers [`QUERY_SLOTS`], [`QUERY_HISTORY`],
/// [`QUERY_ORIGIN`], [`QUERY_SLOT_IDENTITY`] and [`LOG_SUBSCRIBE`] on it
/// through the read scope its session's [`OPEN_SESSION`] carried ([`Scope`]),
/// and refuses them on a session it holds no scope for. Its labels are
/// [`SESSION_TABLE`]'s.
pub const SESSION_READER: Kind = Kind::new::<3>();

/// Kind of a crash report's sender, kind 4 with no rights, on the master log
/// endpoint and on a session's log endpoint: the SEND procmgr mints on a
/// process's log source for a holder of its debug authority
/// (`crate::procmgr_labels::CRASH_REPORTER`), over the process's badge's
/// identity ([`crash_report_badge`]). Its lines land under the endpoint's
/// origin, the process's own, in a slot of their own apart from the
/// process's: logd keys the slot by the whole badge, names it
/// [`CRASH_REPORT_NAME`] itself, and flags it in [`QUERY_SLOTS`]
/// (`crate::log_query::SlotEntry::crash_report`). A process holds only a
/// badged SEND, from which no badge is derived, so no process writes a line
/// in such a slot; procmgr, svcmgr and a session endpoint's minter, which
/// hold an un-badged SEND, are trusted not to mint the kind for another
/// sender. logd serves the stream labels and [`CRASH_ORIGIN`] on it, and no
/// other label.
pub const CRASH_REPORT: Kind = Kind::new::<4>();

/// The name logd gives the slot of a crash report's sender ([`CRASH_REPORT`]),
/// numbered as any name's instances are; no sender registers it
/// (`logd_codec::instance::stored_name` stores a request for it with a `_`
/// appended), so no other slot shows under it.
pub const CRASH_REPORT_NAME: &[u8] = b"crash-report";

/// The badge of a crash report's sender for the process badged
/// `process_badge`: [`CRASH_REPORT`] with no rights over the badge's
/// identity.
#[must_use]
pub const fn crash_report_badge(process_badge: u64) -> u64
{
    Badge::with_identity_bits(CRASH_REPORT, Rights::NONE, process_badge).raw()
}

/// Whether `badge` is a crash report's sender's ([`CRASH_REPORT`]), whatever
/// its rights and identity.
#[must_use]
pub const fn is_crash_report(badge: u64) -> bool
{
    Badge::from_raw(badge).kind().code() == CRASH_REPORT.code()
}

/// Ask the origin a crash report's lines land under, on a crash report's
/// badge ([`CRASH_REPORT`]) alone: no data word, no cap
/// (`crate::log_query::crash_origin_request`). logd replies `QUERY_OK` with
/// the origin of the endpoint the request arrives on
/// (`crate::log_query::crash_origin_reply`): the system's on the master log
/// endpoint, and the session's class and owner on a session's log endpoint;
/// `QUERY_DENIED` on a session's endpoint whose session logd no longer
/// serves. The crash service
/// asks it to file a process's core under the owner its crash report's lines
/// are kept under. Specified in `services/logd/docs/ipc-interface.md`
/// § `CRASH_ORIGIN`.
pub const CRASH_ORIGIN: u64 = 27;

/// The badge svcmgr mints logd's session minter with: [`SESSION_MINTER`] with
/// no rights over identity 0 ([`Minter::Sessiond`]).
pub const SESSION_MINTER_BADGE: u64 =
    Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 0).raw();

/// The badge svcmgr mints the test session minter with on every boot:
/// [`SESSION_MINTER`] with no rights over identity 1 ([`Minter::Test`]). It
/// publishes the SEND seed-only as
/// [`crate::published_names::LOGD_SESSIONS_TEST`], which only a test recipe,
/// svctest's, seeds.
pub const SESSION_MINTER_TEST_BADGE: u64 =
    Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 1).raw();

/// The badge of a client badge on the master log endpoint carrying `rights`
/// over identity 0: the badge svcmgr mints each of logd's authority names with.
#[must_use]
pub const fn authority_badge(rights: Rights) -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, rights, 0).raw()
}

// ── Session minter ─────────────────────────────────────────────────────────

/// Open a session's log endpoint, on `logd.sessions`: `caps[0]`, its one
/// cap, the endpoint's receive side; `data[0]` the origin class ([`Class`]) in bits 0 to 7 and the
/// profile name's length in bits 8 to 15, `data[1]` and `data[2]` the
/// owner's id ([`OwnerId`]), and the profile name ([`ProfileName`]) from
/// `data[3]` on; the session's read scope ([`Scope`]) as `data[0]` bit 16
/// `system`, bit 17 `all` and bits 24 to 31 the count of its owners, at most
/// [`LOG_SCOPE_OWNERS_MAX`], each owner's id in two words from `data[11]` on,
/// past the longest name's. logd serves the endpoint from here: each line on
/// it carries the session's origin (`services/logd/docs/sinks.md` § Session origin). The
/// minter keeps the endpoint's original, from which it sends [`END_SESSION`],
/// and the parent of every SEND on it, whose revoke ends each of them and
/// leaves logd's receive side (docs/capability-model.md § Per-session endpoint pattern).
/// Replies [`SESSION_OK`] with `data[0]` the session's id ([`SessionId`]);
/// [`SESSION_INVALID`] when the request carries no cap, a cap that is not an
/// endpoint's receive side, a class but 0 or 1, a profile name that is not of
/// the name form or longer than its words, a bit of `data[0]` the request does
/// not define, or more owners than [`LOG_SCOPE_OWNERS_MAX`] or than its words
/// hold;
/// [`SESSION_FULL`] when logd holds
/// [`LOG_SESSIONS_MAX`] sessions; [`SESSION_NO_MEMORY`] when the receive
/// side does not join logd's session wait set. A refused request's caps are
/// deleted. A minter ends each session it opened with [`END_SESSION`] or
/// [`RESET_SESSIONS`]: to revoke the receive side does not end the session,
/// which holds its place until logd meets the loss (a call queued on the
/// endpoint, or the wait set made again).
pub const OPEN_SESSION: u64 = 24;

/// Drop every session of the calling minter, as [`END_SESSION`] drops one,
/// without the drain: a restarted minter's first request, and the minter's
/// first request to a restarted logd, since the sessions an earlier instance
/// of either made are not the minter's now. No data word and no cap. Replies
/// [`SESSION_OK`] with `data[0]` the sessions dropped and, to
/// [`Minter::Sessiond`], `caps[0]` a receive copy of logd's end queue, an
/// `EventQueue` procmgr posts logd's end to once
/// (`crate::procmgr_labels::REGISTER_END_QUEUE`): sessiond opens every live
/// session again on the next logd after it posts.
pub const RESET_SESSIONS: u64 = 25;

/// End the session whose log endpoint carries it, sent in-band on the
/// endpoint by its minter with [`END_BADGE`], after it revoked the parent of
/// every process's SEND: logd serves every line queued on the endpoint before it, then
/// takes the receive side out of its session wait set and deletes it, and
/// replies [`SESSION_OK`]. The session's
/// origin stays while a retained line refers to it. No data word and no cap.
pub const END_SESSION: u64 = 26;

/// [`OPEN_SESSION`] and [`RESET_SESSIONS`] done; [`END_SESSION`] served.
pub const SESSION_OK: u64 = 0;
/// [`OPEN_SESSION`]: the receive side is missing or is none, or a word is
/// malformed.
pub const SESSION_INVALID: u64 = 1;
/// [`OPEN_SESSION`]: logd holds [`LOG_SESSIONS_MAX`] sessions.
pub const SESSION_FULL: u64 = 2;
/// [`OPEN_SESSION`]: the receive side did not join logd's session wait set.
pub const SESSION_NO_MEMORY: u64 = 3;
/// A minter label on a session-minter badge whose identity names no
/// [`Minter`].
pub const SESSION_UNAUTHORIZED: u64 = 4;
/// [`OPEN_SESSION`] and [`RESET_SESSIONS`]: init-logd answered, before the
/// handover, so no logd serves the minter yet; the minter asks again.
pub const SESSION_NOT_SERVED: u64 = 5;

/// The most sessions logd serves at once, across every minter: one wait set
/// of logd's holds every receive side, and a wait set holds at most
/// `syscall_abi::WAIT_SET_MAX_MEMBERS` members (docs/limits.md § logd).
pub const LOG_SESSIONS_MAX: usize = 1024;
const _: () = core::assert!(LOG_SESSIONS_MAX <= syscall_abi::WAIT_SET_MAX_MEMBERS as usize);

/// The longest profile name [`OPEN_SESSION`] carries, in bytes: sessiond's
/// name form (`sessiond_config::value::is_name`), at most
/// `objsig::app::ident::ENTRY_NAME_MAX` bytes.
pub const PROFILE_NAME_MAX: usize = 64;

/// The badge sessiond mints on a session's log endpoint's original to send
/// [`END_SESSION`]: [`SESSION_MINTER`] with no rights over identity 0. A
/// process of the session holds only a badged SEND, from which no badge is
/// derived, so none can end the session; procmgr, which holds an un-badged
/// SEND on the endpoint, is trusted not to mint the badge.
pub const END_BADGE: u64 = Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 0).raw();

/// The badge sessiond mints a session's read capability with on the
/// `SEND|GRANT` parent of the session's log endpoint, whose revoke at the
/// session's end ends it: [`SESSION_READER`] with no rights over identity 0.
/// It names the session by the endpoint it is on, and no logd instance, so it
/// serves on a logd that follows, which the session is opened on again with
/// its scope.
pub const READER_BADGE: u64 = Badge::with_identity_bits(SESSION_READER, Rights::NONE, 0).raw();

/// The most owners a session's read scope names (`sessions:<profiles>`, one
/// owner a profile), and so the most profiles that scope names
/// (`sessiond_config::profile::LOG_SCOPE_PROFILES_MAX`).
pub const LOG_SCOPE_OWNERS_MAX: usize = 8;

/// A session's read scope, as its [`OPEN_SESSION`] carries it
/// (services/logd/docs/ipc-interface.md § Session readers): the entries a
/// reader of the session is shown. sessiond resolves a profile's `log_scope`
/// to it: `own` to the session's owner, `own+system` to that owner and the
/// system's origin, `sessions <profile>...` to the named profiles' owners, and
/// `all` to every entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope
{
    /// Whether the scope shows the system's origin's entries.
    pub system: bool,
    /// Whether the scope shows every entry, those of no origin among them.
    pub all: bool,
    owners: [OwnerId; LOG_SCOPE_OWNERS_MAX],
    len: u8,
}

impl Scope
{
    /// The scope that shows no entry.
    pub const NONE: Self = Self {
        system: false,
        all: false,
        owners: [OwnerId([0; 16]); LOG_SCOPE_OWNERS_MAX],
        len: 0,
    };

    /// The scope of `all`.
    pub const ALL: Self = Self {
        system: true,
        all: true,
        owners: [OwnerId([0; 16]); LOG_SCOPE_OWNERS_MAX],
        len: 0,
    };

    /// The scope showing the entries of the sessions of `owners` alone;
    /// `None` for more than [`LOG_SCOPE_OWNERS_MAX`] owners.
    #[must_use]
    pub fn new(owners: &[OwnerId]) -> Option<Self>
    {
        let mut held = [OwnerId([0; 16]); LOG_SCOPE_OWNERS_MAX];
        held.get_mut(..owners.len())?.copy_from_slice(owners);
        Some(Self {
            system: false,
            all: false,
            owners: held,
            len: u8::try_from(owners.len()).ok()?,
        })
    }

    /// The scope, showing the system's origin's entries too.
    #[must_use]
    pub const fn with_system(self) -> Self
    {
        Self {
            system: true,
            ..self
        }
    }

    /// The owners whose sessions' entries the scope shows.
    #[must_use]
    pub fn owners(&self) -> &[OwnerId]
    {
        self.owners.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// A session's origin class, which logd shows and keeps with its lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class
{
    /// A session someone logged in to: class 0.
    Interactive,
    /// A server session no one logged in to: class 1.
    Server,
}

impl Class
{
    /// The class's code.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::Interactive => 0,
            Self::Server => 1,
        }
    }

    /// The class a code names, or `None` for any code but 0 and 1.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self>
    {
        match code
        {
            0 => Some(Self::Interactive),
            1 => Some(Self::Server),
            _ => None,
        }
    }
}

/// A session's profile name, as [`OPEN_SESSION`] carries it: 1 to
/// [`PROFILE_NAME_MAX`] bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and
/// `-`, the first a letter or a digit, sessiond's name form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileName
{
    bytes: [u8; PROFILE_NAME_MAX],
    len: u8,
}

impl ProfileName
{
    /// The name `name`, or `None` when it is not of the name form.
    #[must_use]
    pub fn new(name: &[u8]) -> Option<Self>
    {
        let (&first, rest) = name.split_first()?;
        let named = name.len() <= PROFILE_NAME_MAX
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
            && rest.iter().all(|&byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'+' | b'-')
            });
        if !named
        {
            return None;
        }
        let mut bytes = [0u8; PROFILE_NAME_MAX];
        bytes.get_mut(..name.len())?.copy_from_slice(name);
        Some(Self {
            bytes,
            len: u8::try_from(name.len()).ok()?,
        })
    }

    /// The name of `len` bytes the data words `words` carry, each
    /// little-endian, or `None` when it is longer than the words or not of
    /// the name form.
    #[must_use]
    pub fn from_words(words: &[u64], len: usize) -> Option<Self>
    {
        if len > PROFILE_NAME_MAX || len > words.len().saturating_mul(8)
        {
            return None;
        }
        let mut bytes = [0u8; PROFILE_NAME_MAX];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words)
        {
            *chunk = word.to_le_bytes();
        }
        Self::new(bytes.get(..len)?)
    }

    /// The name's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// The operations of the session-minter kind on the master log endpoint, one
/// per label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinterOp
{
    /// [`OPEN_SESSION`].
    Open,
    /// [`RESET_SESSIONS`].
    Reset,
}

/// The data word of an [`OPEN_SESSION`] its scope's first owner is in: past
/// the head, the session's owner and the longest profile name's words.
const OPEN_OWNERS_AT: usize = 3 + PROFILE_NAME_MAX.div_ceil(8);

/// The data words of the longest [`OPEN_SESSION`]: three, the profile
/// name's, then the scope's owners'.
const OPEN_MAX_WORDS: u8 = 27;
const _: () = core::assert!(OPEN_OWNERS_AT + 2 * LOG_SCOPE_OWNERS_MAX == OPEN_MAX_WORDS as usize);

/// The bits of an [`OPEN_SESSION`]'s `data[0]`: the class, the name's length,
/// the scope's `system` and `all`, and its owners' count.
const OPEN_HEAD_BITS: u64 = 0xFFFF | OPEN_SCOPE_SYSTEM | OPEN_SCOPE_ALL | (0xFF << 24);
/// [`OPEN_SESSION`]'s `data[0]` bit of the scope's `system`.
const OPEN_SCOPE_SYSTEM: u64 = 1 << 16;
/// [`OPEN_SESSION`]'s `data[0]` bit of the scope's `all`.
const OPEN_SCOPE_ALL: u64 = 1 << 17;

/// What an [`OPEN_SESSION`] carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open
{
    /// The endpoint's receive side.
    pub receive: u64,
    /// The session's origin class.
    pub class: Class,
    /// The session's owner.
    pub owner: OwnerId,
    /// The session's profile name.
    pub profile: ProfileName,
    /// The session's read scope.
    pub scope: Scope,
}

/// A session-minter request, as [`decode_minter`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a request lives on the stack for one decode or one send, and boxing its \
              read scope's owners needs an allocator this crate does not have"
)]
pub enum MinterRequest
{
    /// [`OPEN_SESSION`].
    Open(Open),
    /// [`RESET_SESSIONS`].
    Reset,
}

/// Read a session-minter request of the operation `op` that [`TABLE`]
/// admitted: its minter, from the badge's identity, and the request.
///
/// # Errors
/// [`SESSION_UNAUTHORIZED`] when the identity names no [`Minter`];
/// [`SESSION_INVALID`] for an [`OPEN_SESSION`] with no cap, a class but 0
/// or 1, a profile name that is not of the name form or longer than its
/// words, a bit of `data[0]` it does not define, or more owners than
/// [`LOG_SCOPE_OWNERS_MAX`] or than its words hold. The caller deletes the
/// request's cap on an error.
pub fn decode_minter(
    op: MinterOp,
    admitted: &Admitted<'_, LogOp>,
) -> Result<(Minter, MinterRequest), u64>
{
    let minter = Minter::from_identity(admitted.identity()).ok_or(SESSION_UNAUTHORIZED)?;
    let request = match op
    {
        MinterOp::Open =>
        {
            let &[receive] = admitted.caps()
            else
            {
                return Err(SESSION_INVALID);
            };
            let head = admitted.word(0);
            if head & !OPEN_HEAD_BITS != 0
            {
                return Err(SESSION_INVALID);
            }
            let class = Class::from_code(head & 0xFF).ok_or(SESSION_INVALID)?;
            let len = usize::try_from((head >> 8) & 0xFF).map_err(|_| SESSION_INVALID)?;
            let profile = admitted
                .words()
                .get(3..)
                .and_then(|words| ProfileName::from_words(words.get(..8).unwrap_or(words), len))
                .ok_or(SESSION_INVALID)?;
            let count = usize::try_from((head >> 24) & 0xFF).map_err(|_| SESSION_INVALID)?;
            let mut owners = [OwnerId([0; 16]); LOG_SCOPE_OWNERS_MAX];
            let mut pairs = admitted
                .words()
                .get(OPEN_OWNERS_AT..)
                .unwrap_or_default()
                .as_chunks::<2>()
                .0
                .iter();
            for owner in owners.get_mut(..count).ok_or(SESSION_INVALID)?
            {
                let Some(&[low, high]) = pairs.next()
                else
                {
                    return Err(SESSION_INVALID);
                };
                *owner = OwnerId::from_words(low, high);
            }
            let scope = Scope {
                system: head & OPEN_SCOPE_SYSTEM != 0,
                all: head & OPEN_SCOPE_ALL != 0,
                ..Scope::new(owners.get(..count).ok_or(SESSION_INVALID)?).ok_or(SESSION_INVALID)?
            };
            MinterRequest::Open(Open {
                receive,
                class,
                owner: OwnerId::from_words(admitted.word(1), admitted.word(2)),
                profile,
                scope,
            })
        }
        MinterOp::Reset => MinterRequest::Reset,
    };
    Ok((minter, request))
}

/// The message of `request`, which [`decode_minter`] reads back as it.
#[must_use]
#[expect(
    clippy::large_stack_frames,
    reason = "the builder's copies of the `IpcMessage` (568 B each) and the read scope's owner \
              words; on its caller's stack, 32 KiB at the smallest (a std service's thread)"
)]
pub fn minter_message(request: &MinterRequest) -> IpcMessage
{
    match request
    {
        MinterRequest::Open(open) =>
        {
            let profile = open.profile.as_bytes();
            let [low, high] = open.owner.words();
            let scope = &open.scope;
            let head = open.class.code()
                | ((profile.len() as u64) << 8)
                | if scope.system { OPEN_SCOPE_SYSTEM } else { 0 }
                | if scope.all { OPEN_SCOPE_ALL } else { 0 }
                | ((scope.owners().len() as u64) << 24);
            let mut owners = [0u64; 2 * LOG_SCOPE_OWNERS_MAX];
            for (word, owned) in owners
                .iter_mut()
                .zip(scope.owners().iter().copied().flat_map(OwnerId::words))
            {
                *word = owned;
            }
            let builder = IpcMessage::builder(OPEN_SESSION)
                .word(0, head)
                .words(1, &[low, high])
                .bytes(3, profile);
            let mut msg = match owners.get(..scope.owners().len().saturating_mul(2))
            {
                Some(words) if !words.is_empty() => builder.words(OPEN_OWNERS_AT, words).build(),
                _ => builder.build(),
            };
            // A name shorter than its last word pads it with zeros.
            msg.replace_caps(&[open.receive]);
            msg
        }
        MinterRequest::Reset => IpcMessage::new(RESET_SESSIONS),
    }
}

// ── The operations and their rows ──────────────────────────────────────────

/// The mask of a stream row: the label's low 16 bits name the operation, and
/// no stream label sets a bit of [`SHARED_LABELS`], which the row's opcode
/// holds clear (`crate::stream_labels`); bits 16 to 47 are the packed length,
/// level, named flag and age.
const STREAM_MASK: u64 = 0xFFFF | SHARED_LABELS;

/// The data words a stream message carries: any number a message holds.
const STREAM_WORDS: Count = Count::between(0, MSG_DATA_WORDS_MAX as u8);
const _: () = core::assert!(MSG_DATA_WORDS_MAX <= u8::MAX as usize);

/// A sender's message, one operation per stream label, on the master log
/// endpoint and on a session's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamOp
{
    /// `STREAM_BYTES`.
    Bytes,
    /// `STREAM_RECORD`.
    Record,
    /// `STREAM_REGISTER_NAME`.
    RegisterName,
}

impl StreamOp
{
    /// The operation's label.
    #[must_use]
    pub const fn opcode(self) -> u64
    {
        match self
        {
            Self::Bytes => STREAM_BYTES,
            Self::Record => STREAM_RECORD,
            Self::RegisterName => STREAM_REGISTER_NAME,
        }
    }

    /// The operation's row on badges of `kind`, as the operation `op` of its
    /// table: whatever the badge's rights, since a sender's badge is the key
    /// of its slot.
    const fn row<Op: Copy>(self, op: Op, kind: Kind) -> Row<Op>
    {
        Row {
            op,
            opcode: self.opcode(),
            mask: STREAM_MASK,
            kind,
            rights: Need::Nothing,
            words: STREAM_WORDS,
            caps: Count::exactly(0),
        }
    }
}

/// A read of the log, one operation per label, on the master log endpoint and
/// on a session's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOp
{
    /// [`QUERY_SLOTS`].
    Slots,
    /// [`QUERY_HISTORY`].
    History,
    /// [`QUERY_ORIGIN`].
    Origin,
    /// [`QUERY_SLOT_IDENTITY`].
    SlotIdentity,
    /// [`LOG_SUBSCRIBE`].
    Subscribe,
}

impl ReadOp
{
    /// The operation's label.
    #[must_use]
    pub const fn opcode(self) -> u64
    {
        match self
        {
            Self::Slots => QUERY_SLOTS,
            Self::History => QUERY_HISTORY,
            Self::Origin => QUERY_ORIGIN,
            Self::SlotIdentity => QUERY_SLOT_IDENTITY,
            Self::Subscribe => LOG_SUBSCRIBE,
        }
    }

    /// The operation's row on badges of `kind` that meet `rights`, as the
    /// operation `op` of its table, with the words and caps
    /// `crate::log_query` builds its request of. [`LOG_SUBSCRIBE`] admits no
    /// cap too, though it takes one, since the kernel delivers a request whose
    /// transfer failed after the sender was committed with none
    /// (docs/ipc-design.md § Receive-Failure Policy):
    /// `crate::log_query::decode_subscribe_request` then refuses it.
    const fn row<Op: Copy>(self, op: Op, kind: Kind, rights: Need) -> Row<Op>
    {
        let (words, caps) = match self
        {
            Self::Slots => (3, Count::exactly(0)),
            Self::History => (5, Count::exactly(0)),
            Self::Origin | Self::SlotIdentity => (1, Count::exactly(0)),
            Self::Subscribe => (0, Count::between(0, 1)),
        };
        Row {
            op,
            opcode: self.opcode(),
            mask: WHOLE_LABEL,
            kind,
            rights,
            words: Count::exactly(words),
            caps,
        }
    }
}

/// The row of [`CRASH_ORIGIN`] on a crash report's badge, as the operation
/// `op` of its table.
const fn crash_origin<Op: Copy>(op: Op) -> Row<Op>
{
    Row {
        op,
        opcode: CRASH_ORIGIN,
        mask: WHOLE_LABEL,
        kind: CRASH_REPORT,
        rights: Need::Nothing,
        words: Count::exactly(0),
        caps: Count::exactly(0),
    }
}

// ── The master log endpoint ────────────────────────────────────────────────

/// The operations of the master log endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogOp
{
    /// A stream label from a sender or a crash report's sender.
    Stream(StreamOp),
    /// A read of the log on the query or the follow authority.
    Read(ReadOp),
    /// [`SINK_LIST`].
    SinkList,
    /// [`SINK_SET`].
    SinkSet,
    /// [`LOG_FLUSH`].
    Flush,
    /// [`CRASH_ORIGIN`] from a crash report's sender.
    CrashOrigin,
    /// A session-minter label.
    Minter(MinterOp),
}

/// The rights either of which authorises a read of the log.
const READ_RIGHTS: Rights = LOG_QUERY_AUTHORITY.union(LOG_FOLLOW_AUTHORITY);

/// The row of a stream label on badges of `kind`.
const fn log_stream(op: StreamOp, kind: Kind) -> Row<LogOp>
{
    op.row(LogOp::Stream(op), kind)
}

/// The row of a read on a client badge carrying either of [`READ_RIGHTS`].
const fn log_read(op: ReadOp) -> Row<LogOp>
{
    op.row(LogOp::Read(op), Kind::CLIENT, Need::Any(READ_RIGHTS))
}

/// The row of a label served on a client badge carrying `right`, which takes
/// no cap.
const fn client(op: LogOp, opcode: u64, right: Rights, words: Count) -> Row<LogOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(right),
        words,
        caps: Count::exactly(0),
    }
}

/// The row of a session-minter label.
const fn minter(op: MinterOp, opcode: u64, words: Count, caps: Count) -> Row<LogOp>
{
    Row {
        op: LogOp::Minter(op),
        opcode,
        mask: WHOLE_LABEL,
        kind: SESSION_MINTER,
        rights: Need::Nothing,
        words,
        caps,
    }
}

const _: () = core::assert!(SET_WORDS_MAX <= u8::MAX as usize);

/// The rows of the master log endpoint: the stream labels on any client badge
/// and on a crash report's ([`CRASH_REPORT`]), which [`CRASH_ORIGIN`] is
/// served on alone, the reads, the sink control and the flush each on a client
/// badge carrying its right, and the session minter's labels, last, on its
/// kind. [`OPEN_SESSION`] admits no cap, though it takes one, since the
/// kernel delivers a request whose transfer failed after the sender was
/// committed with none (docs/ipc-design.md § Receive-Failure Policy):
/// [`decode_minter`] then refuses it [`SESSION_INVALID`].
const ROWS: [Row<LogOp>; 17] = [
    log_stream(StreamOp::Bytes, Kind::CLIENT),
    log_stream(StreamOp::Record, Kind::CLIENT),
    log_stream(StreamOp::RegisterName, Kind::CLIENT),
    log_stream(StreamOp::Bytes, CRASH_REPORT),
    log_stream(StreamOp::Record, CRASH_REPORT),
    log_stream(StreamOp::RegisterName, CRASH_REPORT),
    crash_origin(LogOp::CrashOrigin),
    log_read(ReadOp::Slots),
    log_read(ReadOp::History),
    log_read(ReadOp::Origin),
    log_read(ReadOp::SlotIdentity),
    log_read(ReadOp::Subscribe),
    client(
        LogOp::SinkList,
        SINK_LIST,
        LOG_CONTROL_AUTHORITY,
        Count::exactly(1),
    ),
    client(
        LogOp::SinkSet,
        SINK_SET,
        LOG_CONTROL_AUTHORITY,
        Count::between(1, SET_WORDS_MAX as u8),
    ),
    client(
        LogOp::Flush,
        LOG_FLUSH,
        LOG_FLUSH_AUTHORITY,
        Count::exactly(2),
    ),
    minter(
        MinterOp::Open,
        OPEN_SESSION,
        Count::between(4, OPEN_MAX_WORDS),
        Count::between(0, 1),
    ),
    minter(
        MinterOp::Reset,
        RESET_SESSIONS,
        Count::exactly(0),
        Count::exactly(0),
    ),
];

/// The table logd checks every request on the master log endpoint against
/// before it serves it. A label with no row ([`GET_LOG_CAP`] among them, and
/// [`HANDOVER_PULL`] and [`HANDOVER_RELEASE`], which init-logd serves on its
/// handover endpoint, by `crate::init_log::HANDOVER_TABLE`) is refused
/// `crate::gate::Refusal::UnknownLabel`, and a label on a badge of another kind
/// than its rows' `crate::gate::Refusal::WrongKind`. Specified in
/// `services/logd/docs/ipc-interface.md` § Endpoint.
pub const TABLE: Table<LogOp, BadgeLayout> = Table::new(&ROWS);

/// Every label logd serves on the master log endpoint.
pub const LABELS: [u64; 14] = [
    STREAM_BYTES,
    STREAM_RECORD,
    STREAM_REGISTER_NAME,
    CRASH_ORIGIN,
    QUERY_SLOTS,
    QUERY_HISTORY,
    QUERY_ORIGIN,
    QUERY_SLOT_IDENTITY,
    LOG_SUBSCRIBE,
    SINK_LIST,
    SINK_SET,
    LOG_FLUSH,
    OPEN_SESSION,
    RESET_SESSIONS,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a label of the master log endpoint has no row, or a row no label"
);

// ── A session's log endpoint ───────────────────────────────────────────────

/// The operations of a session's log endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOp
{
    /// A stream label from a process or a service of the session, or from a
    /// crash report's sender.
    Stream(StreamOp),
    /// A read of the log from the session's reader, which logd answers
    /// through the session's scope.
    Read(ReadOp),
    /// [`END_SESSION`] from the minter.
    End,
    /// [`CRASH_ORIGIN`] from a crash report's sender.
    CrashOrigin,
}

/// The row of a stream label on badges of `kind`.
const fn session_stream(op: StreamOp, kind: Kind) -> Row<SessionOp>
{
    op.row(SessionOp::Stream(op), kind)
}

/// The row of a read on the reader's badge.
const fn session_read(op: ReadOp) -> Row<SessionOp>
{
    op.row(SessionOp::Read(op), SESSION_READER, Need::Nothing)
}

/// The rows of a session's log endpoint: the three stream labels on a
/// process's client badge, on a session service's badge
/// ([`SESSION_SERVICE`]) and on a crash report's ([`CRASH_REPORT`]), each
/// with no right, [`CRASH_ORIGIN`] on a crash report's, [`END_SESSION`] on
/// the minter's ([`END_BADGE`]), and the reads on the reader's
/// ([`READER_BADGE`]).
const SESSION_ROWS: [Row<SessionOp>; 16] = [
    session_stream(StreamOp::Bytes, Kind::CLIENT),
    session_stream(StreamOp::Record, Kind::CLIENT),
    session_stream(StreamOp::RegisterName, Kind::CLIENT),
    session_stream(StreamOp::Bytes, SESSION_SERVICE),
    session_stream(StreamOp::Record, SESSION_SERVICE),
    session_stream(StreamOp::RegisterName, SESSION_SERVICE),
    session_stream(StreamOp::Bytes, CRASH_REPORT),
    session_stream(StreamOp::Record, CRASH_REPORT),
    session_stream(StreamOp::RegisterName, CRASH_REPORT),
    crash_origin(SessionOp::CrashOrigin),
    Row {
        op: SessionOp::End,
        opcode: END_SESSION,
        mask: WHOLE_LABEL,
        kind: SESSION_MINTER,
        rights: Need::Nothing,
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
    session_read(ReadOp::Slots),
    session_read(ReadOp::History),
    session_read(ReadOp::Origin),
    session_read(ReadOp::SlotIdentity),
    session_read(ReadOp::Subscribe),
];

/// The table logd checks every message on a session's log endpoint against
/// before it serves it: any other label, kind or shape is refused there.
pub const SESSION_TABLE: Table<SessionOp, BadgeLayout> = Table::new(&SESSION_ROWS);

const _: () = core::assert!(
    SESSION_TABLE.serves_labels(&[
        STREAM_BYTES,
        STREAM_RECORD,
        STREAM_REGISTER_NAME,
        END_SESSION,
        QUERY_SLOTS,
        QUERY_HISTORY,
        QUERY_ORIGIN,
        QUERY_SLOT_IDENTITY,
        LOG_SUBSCRIBE,
        CRASH_ORIGIN
    ]),
    "a session-endpoint label has no row, or a row no label"
);

#[cfg(kani)]
mod proofs
{
    //! The contract of logd's tables and of its session minter's decoder
    //! (`crate::property`) on every request up to the stated bounds.

    use super::{BadgeLayout, LogOp, MinterOp, ROWS, Table};
    use crate::property;

    /// The session-minter rows of [`super::TABLE`], its last two, whose
    /// requests `log_labels::decode_minter` reads.
    const MINTER_ROWS: Table<LogOp, BadgeLayout> = Table::new(ROWS.split_at(ROWS.len() - 2).1);
    const _: () = assert!(matches!(
        MINTER_ROWS.rows(),
        [open, reset]
            if matches!(open.op, LogOp::Minter(MinterOp::Open))
                && matches!(reset.op, LogOp::Minter(MinterOp::Reset))
    ));

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of the master log endpoint's table that fails
    /// (`property::request_gate_holds`). The longest loop is the byte compare
    /// of the admitted request's 6 data words with the message's, 48 bytes, so
    /// an unwind bound of 50 covers it, the search of the table's rows and the
    /// walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_log_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of the table of a session's log endpoint
    /// that fails (`property::request_gate_holds`). The longest loop is the
    /// byte compare of the admitted request's 6 data words with the message's,
    /// 48 bytes, so an unwind bound of 50 covers it, the search of the table's
    /// rows and the walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_log_session_message_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::SESSION_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every logd session-minter request of up to 4 data words, on any
    /// badge, that the table's session-minter rows admit is read by
    /// `log_labels::decode_minter` as its badge's minter, its profile name of
    /// the name form, or refused with one of the decoder's codes
    /// (`property::log::log_minter_request_decodes`). 4 words hold every
    /// `OPEN_SESSION` whose profile name is at most 8 bytes and whose read
    /// scope names no owner; the longer names, the scopes' owners, and the
    /// read-back of each request as it was built, the fuzz target and
    /// the host tests reach. The longest loops are the name's check (at most
    /// 8 bytes) and the read of the scope's owners (at most 8); the search of
    /// the 2 rows and the copy of the name's word are shorter.
    /// An unwind bound of 9 covers them and no more, since each loop of a
    /// symbolic bound is unrolled to the bound.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_log_minter_request_is_read_as_its_minters()
    {
        let msg = property::any_message::<4>();
        let _ = property::log::log_minter_request_decodes(&MINTER_ROWS, &msg, kani::any());
    }

    /// Every message of up to 4 data words, on any badge, that a session's
    /// log endpoint admits is a stream label, a reader's query or
    /// subscription on the session-reader kind, a crash report's
    /// `CRASH_ORIGIN`, or `END_SESSION`, each of its kind and shape
    /// (`property::log::log_session_endpoint_holds`). Apart from the minter's
    /// harness above, whose solver memory the two together pass. The longest
    /// loop is the search of the session table's 16 rows, so an unwind bound
    /// of 17 covers it and no more.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_log_session_message_is_read_as_its_kind()
    {
        property::log::log_session_endpoint_holds(&property::any_message::<4>(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;

    /// The refusal of a request of `label` on `badge` with the least counts
    /// its row takes, or `None` when it is admitted.
    fn refusal(label: u64, badge: u64) -> Option<Refusal>
    {
        let row = TABLE.rows().iter().find(|row| row.matches(label)).unwrap();
        TABLE
            .admit(
                label,
                badge,
                usize::from(row.words.least()),
                usize::from(row.caps.least()),
            )
            .err()
    }

    // Defect caught: a table that serves a label on a badge without the
    // label's right (a sender querying, a query holder setting a sink), on the
    // session minter or on a crash report's badge, or refuses a sender its
    // stream.
    #[test]
    fn the_table_serves_each_label_on_its_kind_and_right()
    {
        let sender = Badge::new(Kind::CLIENT, Rights::NONE, 0x40).unwrap().raw();
        let crash = crash_report_badge(0x40);
        let minter = Badge::new(SESSION_MINTER, Rights::first::<12>(), 0)
            .unwrap()
            .raw();
        let streams = [STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME];
        let reads = [
            QUERY_SLOTS,
            QUERY_HISTORY,
            QUERY_ORIGIN,
            QUERY_SLOT_IDENTITY,
            LOG_SUBSCRIBE,
        ];
        let sinks = [SINK_LIST, SINK_SET];
        for label in LABELS
        {
            let stream = streams.contains(&label);
            let opens_or_resets = [OPEN_SESSION, RESET_SESSIONS].contains(&label);
            for (rights, served) in [
                (Rights::NONE, false),
                (LOG_QUERY_AUTHORITY, reads.contains(&label)),
                (LOG_FOLLOW_AUTHORITY, reads.contains(&label)),
                (LOG_CONTROL_AUTHORITY, sinks.contains(&label)),
                (LOG_FLUSH_AUTHORITY, label == LOG_FLUSH),
                (CLIENT_RIGHTS, !opens_or_resets && label != CRASH_ORIGIN),
            ]
            {
                let expected = if stream || served
                {
                    None
                }
                else if opens_or_resets || label == CRASH_ORIGIN
                {
                    Some(Refusal::WrongKind)
                }
                else
                {
                    Some(Refusal::MissingRight)
                };
                let badge = authority_badge(rights);
                assert_eq!(refusal(label, badge), expected, "{label} on {badge:#x}");
            }
            assert_eq!(refusal(label, sender).is_none(), stream, "label {label}");
            assert_eq!(
                refusal(label, crash),
                (!stream && label != CRASH_ORIGIN).then_some(Refusal::WrongKind),
                "label {label}"
            );
            for badge in [SESSION_MINTER_BADGE, minter]
            {
                assert_eq!(
                    refusal(label, badge),
                    (!opens_or_resets).then_some(Refusal::WrongKind),
                    "label {label}"
                );
            }
        }
    }

    // Defect caught: a label the master endpoint does not serve (one of
    // init-logd's handover endpoint's, or a session endpoint's) admitted there,
    // or a stream label refused for its packed length, level or age.
    #[test]
    fn a_label_outside_the_table_is_refused_as_unknown()
    {
        use crate::stream_labels::{LEVEL_WARN, age_bits, length_bits, level_bits};
        let badge = authority_badge(CLIENT_RIGHTS);
        for label in [
            0,
            GET_LOG_CAP,
            HANDOVER_PULL,
            HANDOVER_RELEASE,
            END_SESSION,
            QUERY_SLOTS | (1 << 16),
            STREAM_BYTES | SHARED_LABELS,
        ]
        {
            assert_eq!(
                TABLE.admit(label, badge, 0, 0).err(),
                Some(Refusal::UnknownLabel),
                "label {label:#x}"
            );
        }
        let packed = STREAM_BYTES | length_bits(8) | level_bits(LEVEL_WARN) | age_bits(1 << 30);
        assert_eq!(
            TABLE
                .admit(packed, badge, 1, 0)
                .map(|admission| admission.op),
            Ok(LogOp::Stream(StreamOp::Bytes))
        );
    }

    // Defect caught: a row whose counts are not those of the request the
    // codecs build, so the table refuses logd's own clients, or admits a
    // request with a word more.
    #[test]
    fn every_built_request_is_admitted_and_a_word_more_is_not()
    {
        use crate::log_control::{SETTINGS_TEXT_MAX, SINK_NAME_MAX, SetRequest, list_request};
        use crate::log_flush::{self, Flush};
        use crate::log_query::{
            HistoryRequest, crash_origin_request, origin_request, slot_identity_request,
            slots_request, subscribe_request,
        };
        let badge = authority_badge(CLIENT_RIGHTS);
        let crash = crash_report_badge(0x40);
        let read = |op| LogOp::Read(op);
        for (msg, badge, op) in [
            (slots_request(None), badge, read(ReadOp::Slots)),
            (
                HistoryRequest::default().message(),
                badge,
                read(ReadOp::History),
            ),
            (origin_request(1), badge, read(ReadOp::Origin)),
            (slot_identity_request(1), badge, read(ReadOp::SlotIdentity)),
            (subscribe_request(0x31), badge, read(ReadOp::Subscribe)),
            (list_request(0), badge, LogOp::SinkList),
            (
                SetRequest {
                    name: &[b'n'; SINK_NAME_MAX],
                    settings: &[b's'; SETTINGS_TEXT_MAX],
                }
                .message()
                .unwrap(),
                badge,
                LogOp::SinkSet,
            ),
            (
                log_flush::request(None, Flush::Barrier),
                badge,
                LogOp::Flush,
            ),
            (crash_origin_request(), crash, LogOp::CrashOrigin),
        ]
        {
            let (words, caps) = (msg.word_count(), msg.caps().len());
            assert_eq!(
                TABLE
                    .admit(msg.label, badge, words, caps)
                    .map(|admission| admission.op),
                Ok(op)
            );
            assert_eq!(
                TABLE.admit(msg.label, badge, words + 1, caps).err(),
                Some(Refusal::WordCount),
                "{op:?}"
            );
            assert_eq!(
                TABLE.admit(msg.label, badge, words, caps + 1).err(),
                Some(Refusal::CapCount),
                "{op:?}"
            );
        }
    }

    fn admit(msg: &IpcMessage, badge: u64) -> Result<(Minter, MinterRequest), u64>
    {
        let msg = IpcMessage { badge, ..*msg };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {})
            .map_err(|refused| refused.refusal().code())?;
        let LogOp::Minter(op) = admitted.op()
        else
        {
            panic!("a client label reached the minter's decoder");
        };
        decode_minter(op, &admitted)
    }

    fn open() -> Open
    {
        Open {
            receive: 0x31,
            class: Class::Server,
            owner: OwnerId([7; 16]),
            profile: ProfileName::new(b"svc-test.1").unwrap(),
            scope: Scope::new(&[OwnerId([7; 16])]).unwrap(),
        }
    }

    // Defect caught: an OPEN_SESSION or a RESET_SESSIONS that is not read back
    // as built, or read as another minter's.
    #[test]
    fn minter_requests_read_back_as_built()
    {
        let opened = MinterRequest::Open(open());
        for (badge, minter) in [
            (SESSION_MINTER_BADGE, Minter::Sessiond),
            (SESSION_MINTER_TEST_BADGE, Minter::Test),
        ]
        {
            assert_eq!(admit(&minter_message(&opened), badge), Ok((minter, opened)));
            assert_eq!(
                admit(&minter_message(&MinterRequest::Reset), badge),
                Ok((minter, MinterRequest::Reset))
            );
        }
        let longest = [b'a'; PROFILE_NAME_MAX];
        let long = MinterRequest::Open(Open {
            profile: ProfileName::new(&longest).unwrap(),
            ..open()
        });
        assert_eq!(
            admit(&minter_message(&long), SESSION_MINTER_BADGE),
            Ok((Minter::Sessiond, long))
        );
    }

    // Defect caught: an OPEN_SESSION read with an unknown minter, no receive
    // side, a cap past it, an unknown class or a name outside the name form.
    #[test]
    fn malformed_minter_requests_are_refused()
    {
        let good = minter_message(&MinterRequest::Open(open()));
        let other = Badge::new(SESSION_MINTER, Rights::NONE, 2).unwrap().raw();
        assert_eq!(admit(&good, other), Err(SESSION_UNAUTHORIZED));
        let mut no_cap = good;
        no_cap.replace_caps(&[]);
        assert_eq!(admit(&no_cap, SESSION_MINTER_BADGE), Err(SESSION_INVALID));
        let mut two_caps = good;
        two_caps.replace_caps(&[0x31, 0x32]);
        assert_eq!(
            admit(&two_caps, SESSION_MINTER_BADGE),
            Err(crate::gate::Refusal::CapCount.code())
        );
        let with_head = |head: u64| {
            let mut words = [0u64; 5];
            words.copy_from_slice(good.words().get(..5).unwrap());
            words[0] = head;
            let mut msg = IpcMessage::builder(OPEN_SESSION).words(0, &words).build();
            msg.replace_caps(good.caps());
            msg
        };
        // Class 2, a name longer than its words, a zero length, a bit past
        // the scope's (18).
        for head in [2 | (10 << 8), 1 | (17 << 8), 1, 1 | (10 << 8) | (1 << 18)]
        {
            assert_eq!(
                admit(&with_head(head), SESSION_MINTER_BADGE),
                Err(SESSION_INVALID),
                "head {head:#x}"
            );
        }
        for name in [
            &b"Upper"[..],
            b"-dash",
            b"sp ace",
            b"a:b",
            &[b'a'; PROFILE_NAME_MAX + 1],
        ]
        {
            assert!(ProfileName::new(name).is_none(), "{name:?}");
        }
        assert!(Class::from_code(2).is_none());
    }

    // Defect caught: a read scope that is not read back as sessiond built it
    // (a system or all bit dropped, an owner lost or moved), so logd shows a
    // reader entries its profile does not name, or hides those it does.
    #[test]
    fn a_read_scope_reads_back_as_built()
    {
        let owners: [OwnerId; LOG_SCOPE_OWNERS_MAX] =
            core::array::from_fn(|i| OwnerId([u8::try_from(i).unwrap() + 1; 16]));
        let longest = [b'a'; PROFILE_NAME_MAX];
        for scope in [
            Scope::NONE,
            Scope::ALL,
            Scope::new(&owners[..1]).unwrap().with_system(),
            Scope::new(&owners[..3]).unwrap(),
            Scope::new(&owners).unwrap().with_system(),
        ]
        {
            for profile in [&b"svc-test.1"[..], &longest]
            {
                let opened = MinterRequest::Open(Open {
                    scope,
                    profile: ProfileName::new(profile).unwrap(),
                    ..open()
                });
                assert_eq!(
                    admit(&minter_message(&opened), SESSION_MINTER_BADGE),
                    Ok((Minter::Sessiond, opened)),
                    "{scope:?}"
                );
            }
        }
        assert!(Scope::new(&[OwnerId([1; 16]); LOG_SCOPE_OWNERS_MAX + 1]).is_none());
        assert_eq!(
            Scope::new(&owners[..2]).unwrap().with_system().owners(),
            &owners[..2]
        );
    }

    // Defect caught: an OPEN_SESSION whose scope names more owners than a
    // scope holds, or more than its words carry, read as a scope rather than
    // refused.
    #[test]
    fn a_read_scope_past_its_words_or_bound_is_refused()
    {
        let full = Scope::new(&[OwnerId([9; 16]); LOG_SCOPE_OWNERS_MAX]).unwrap();
        let good = minter_message(&MinterRequest::Open(Open {
            scope: full,
            ..open()
        }));
        let head = good.word(0);
        let with = |head: u64, words: usize| {
            let mut msg = IpcMessage::builder(OPEN_SESSION)
                .words(0, good.words().get(..words).unwrap())
                .word(0, head)
                .build();
            msg.replace_caps(good.caps());
            msg
        };
        assert_eq!(
            admit(&with(head, OPEN_MAX_WORDS as usize), SESSION_MINTER_BADGE)
                .map(|(minter, _)| minter),
            Ok(Minter::Sessiond)
        );
        // One owner word short.
        assert_eq!(
            admit(
                &with(head, OPEN_MAX_WORDS as usize - 1),
                SESSION_MINTER_BADGE
            ),
            Err(SESSION_INVALID)
        );
        // A count past LOG_SCOPE_OWNERS_MAX.
        let count = (head & !(0xFF << 24)) | ((LOG_SCOPE_OWNERS_MAX as u64 + 1) << 24);
        assert_eq!(
            admit(&with(count, OPEN_MAX_WORDS as usize), SESSION_MINTER_BADGE),
            Err(SESSION_INVALID)
        );
    }

    // Defect caught: a reader's request served on a process's or a session
    // service's badge (a process reading its session's log without the read
    // capability), a stream label or END_SESSION served on the reader's
    // badge, or a subscription admitted with more than its signal.
    #[test]
    fn a_session_endpoint_serves_reads_on_the_reader_badge_alone()
    {
        let gate = |label: u64, badge: u64, words: usize, caps: &[u64]| {
            let mut msg = IpcMessage::builder(label)
                .words(0, &[1u64; 8][..words])
                .build();
            msg.replace_caps(caps);
            let msg = IpcMessage { badge, ..msg };
            crate::gate::gate_with(&SESSION_TABLE, &msg, |_| {})
                .ok()
                .map(|admitted| admitted.op())
        };
        let process = Badge::new(Kind::CLIENT, Rights::NONE, 0x40).unwrap().raw();
        let service = Badge::new(SESSION_SERVICE, Rights::NONE, 0x40)
            .unwrap()
            .raw();
        let reads = [
            (ReadOp::Slots, 3),
            (ReadOp::History, 5),
            (ReadOp::Origin, 1),
            (ReadOp::SlotIdentity, 1),
            (ReadOp::Subscribe, 0),
        ];
        for (op, words) in reads
        {
            let label = op.opcode();
            assert_eq!(
                gate(label, READER_BADGE, words, &[]),
                Some(SessionOp::Read(op)),
                "{op:?}"
            );
            assert_eq!(gate(label, READER_BADGE, words + 1, &[]), None, "{op:?}");
            if let Some(fewer) = words.checked_sub(1)
            {
                assert_eq!(gate(label, READER_BADGE, fewer, &[]), None, "{op:?}");
            }
            assert_eq!(gate(label, process, words, &[]), None, "{op:?}");
            assert_eq!(gate(label, service, words, &[]), None, "{op:?}");
            assert_eq!(gate(label, END_BADGE, words, &[]), None, "{op:?}");
        }
        assert_eq!(
            gate(LOG_SUBSCRIBE, READER_BADGE, 0, &[0x31]),
            Some(SessionOp::Read(ReadOp::Subscribe))
        );
        assert_eq!(gate(LOG_SUBSCRIBE, READER_BADGE, 0, &[0x31, 0x32]), None);
        assert_eq!(gate(QUERY_SLOTS, READER_BADGE, 3, &[0x31]), None);
        for (label, words) in [
            (STREAM_BYTES, 1),
            (STREAM_RECORD, 1),
            (STREAM_REGISTER_NAME, 1),
            (END_SESSION, 0),
            (SINK_LIST, 1),
            (LOG_FLUSH, 2),
        ]
        {
            assert_eq!(gate(label, READER_BADGE, words, &[]), None, "label {label}");
        }
    }

    // Defect caught: a crash report's badge not told from a process's, or
    // carried over another identity than its process's; a session endpoint
    // that refuses a crash report its stream or CRASH_ORIGIN, serves
    // CRASH_ORIGIN on a process's, a service's, the reader's or the minter's
    // badge, or serves a reader's request on a crash report's.
    #[test]
    fn a_crash_reports_badge_is_served_its_stream_and_its_origin_alone()
    {
        let process = Badge::new(Kind::CLIENT, Rights::NONE, 0x40).unwrap().raw();
        let crash = crash_report_badge(process);
        assert!(is_crash_report(crash));
        assert!(!is_crash_report(process));
        assert_eq!(Badge::from_raw(crash).identity(), 0x40);
        assert_eq!(crash_report_badge(crash), crash);
        let gate = |label: u64, badge: u64, words: usize| {
            let msg = IpcMessage::builder(label)
                .words(0, &[1u64; 4][..words])
                .build();
            let msg = IpcMessage { badge, ..msg };
            crate::gate::gate_with(&SESSION_TABLE, &msg, |_| {})
                .ok()
                .map(|admitted| admitted.op())
        };
        for op in [StreamOp::Bytes, StreamOp::Record, StreamOp::RegisterName]
        {
            assert_eq!(gate(op.opcode(), crash, 1), Some(SessionOp::Stream(op)));
        }
        assert_eq!(gate(CRASH_ORIGIN, crash, 0), Some(SessionOp::CrashOrigin));
        assert_eq!(gate(CRASH_ORIGIN, crash, 1), None);
        let service = Badge::new(SESSION_SERVICE, Rights::NONE, 0x40)
            .unwrap()
            .raw();
        for badge in [process, service, READER_BADGE, END_BADGE]
        {
            assert_eq!(gate(CRASH_ORIGIN, badge, 0), None, "badge {badge:#x}");
        }
        for (label, words) in [
            (QUERY_SLOTS, 3),
            (QUERY_ORIGIN, 1),
            (QUERY_SLOT_IDENTITY, 1),
            (LOG_SUBSCRIBE, 0),
            (END_SESSION, 0),
        ]
        {
            assert_eq!(gate(label, crash, words), None, "label {label}");
        }
    }

    // Defect caught: a session endpoint that serves a stream label on the
    // minter's badge, END_SESSION on a process's, a stream label with a cap,
    // or refuses a stream label for its packed length, level or age.
    #[test]
    fn a_session_endpoint_serves_streams_and_its_end()
    {
        use crate::stream_labels::{LEVEL_WARN, age_bits, length_bits, level_bits};
        let gate = |label: u64, badge: u64, caps: &[u64]| {
            let mut msg = IpcMessage::builder(label).word(0, 1).build();
            msg.replace_caps(caps);
            let msg = IpcMessage { badge, ..msg };
            crate::gate::gate_with(&SESSION_TABLE, &msg, |_| {})
                .ok()
                .map(|admitted| admitted.op())
        };
        let process = Badge::new(Kind::CLIENT, Rights::NONE, 0x40).unwrap().raw();
        let service = Badge::new(SESSION_SERVICE, Rights::NONE, 0x40)
            .unwrap()
            .raw();
        let packed = STREAM_BYTES | length_bits(8) | level_bits(LEVEL_WARN) | age_bits(1 << 30);
        for badge in [process, service]
        {
            assert_eq!(
                gate(packed, badge, &[]),
                Some(SessionOp::Stream(StreamOp::Bytes))
            );
            assert_eq!(
                gate(STREAM_RECORD, badge, &[]),
                Some(SessionOp::Stream(StreamOp::Record))
            );
            assert_eq!(
                gate(STREAM_REGISTER_NAME, badge, &[]),
                Some(SessionOp::Stream(StreamOp::RegisterName))
            );
            assert_eq!(gate(packed, badge, &[0x31]), None);
            assert_eq!(
                SESSION_TABLE.admit(END_SESSION, badge, 0, 0).err(),
                Some(Refusal::WrongKind)
            );
            assert_eq!(gate(STREAM_BYTES | SHARED_LABELS, badge, &[]), None);
            assert_eq!(gate(QUERY_SLOTS, badge, &[]), None);
        }
        assert_eq!(gate(packed, END_BADGE, &[]), None);
        let end = IpcMessage {
            badge: END_BADGE,
            ..IpcMessage::new(END_SESSION)
        };
        assert_eq!(
            crate::gate::gate_with(&SESSION_TABLE, &end, |_| {}).map(|admitted| admitted.op()),
            Ok(SessionOp::End)
        );
    }
}
