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
//! of a client badge ([`CLIENT_RIGHTS`]); [`served_on`] is the gate.
//!
//! Every process receives a pre-installed badged SEND cap in
//! `ProcessInfo.log_send_cap` (init derives its own) and never calls
//! [`GET_LOG_CAP`]; the label is reserved, not served.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::stream_labels::{STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME};

/// Legacy discovery label, reserved and not served.
///
/// Formerly requested a freshly minted badged SEND cap on the log
/// endpoint (`word(0) = LOG_LABELS_VERSION`). No caller issues it:
/// every process's badged cap arrives pre-installed in
/// `ProcessInfo.log_send_cap`. Init-logd and real-logd answer it
/// with an empty reply carrying no cap, so an out-of-tree caller
/// fails closed (see `services/logd/docs/ipc-interface.md`).
pub const GET_LOG_CAP: u64 = 12;

/// Handover drain: real-logd pulls init-logd's captured state.
///
/// Sent by real-logd, one chunk per call, on the single-use SEND cap
/// on the master log endpoint that svcmgr mints it for its first
/// launch (bootstrap `cap[1]`); init-logd still holds the endpoint's
/// RECV and serves every other sender between pulls. The replies
/// carry, in order:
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
/// dropped data chunk (a kernel IPC rendezvous race on the shared,
/// multi-sender log endpoint) from wedging init-logd — which would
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
/// Served only on a badge carrying [`LOG_QUERY_AUTHORITY`] or
/// [`LOG_FOLLOW_AUTHORITY`]. Wire format: [`crate::log_query`]; specified
/// in `services/logd/docs/ipc-interface.md` § Queries.
pub const QUERY_SLOTS: u64 = 16;

/// Read logd's history, newest first or oldest first from a `seq`: every
/// slot's entries or one badge's, at every level or at a level and the more
/// severe, as many whole entries per call as one reply holds, each its
/// sequence, stamp, slot serial, level, kind, origin, name generation,
/// and bytes. Served only on a badge carrying [`LOG_QUERY_AUTHORITY`] or
/// [`LOG_FOLLOW_AUTHORITY`]. Wire format: [`crate::log_query`]; specified in
/// `services/logd/docs/ipc-interface.md` § Queries.
pub const QUERY_HISTORY: u64 = 17;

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
/// oldest and the next `seq`. A full pool is refused. Served
/// only on a badge carrying [`LOG_QUERY_AUTHORITY`] or
/// [`LOG_FOLLOW_AUTHORITY`], each its own pool. Wire format:
/// [`crate::log_query`]; specified in `services/logd/docs/ipc-interface.md`
/// § Subscriptions.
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

/// Kind of logd's session minter on the master log endpoint, kind 1 with no
/// rights: the seed-only `logd.sessions` capability
/// ([`crate::published_names::LOGD_SESSIONS`]), which svcmgr mints over
/// identity 0 from its master-log source as [`SESSION_MINTER_BADGE`] and
/// which sessiond's recipes and, in an svctest image, svctest's seed. No
/// label is served on it, so [`served_on`] refuses it every label; minting a
/// per-session log endpoint through it is design intent; not yet implemented.
pub const SESSION_MINTER: Kind = Kind::new::<1>();

/// Kind of a service of a session on a session's log endpoint, kind 2 with no
/// rights: the `log_send_cap` procmgr mints at the start of a process whose
/// tree configuration states the session's endpoint as a service's
/// (`crate::procmgr_labels::LOG_SOURCE_SERVICE`), over the process's badge's
/// identity. logd shows its slot as a service of the session.
pub const SESSION_SERVICE: Kind = Kind::new::<2>();

/// The badge svcmgr mints logd's session minter with: [`SESSION_MINTER`] with
/// no rights over identity 0.
pub const SESSION_MINTER_BADGE: u64 =
    Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 0).raw();

/// The badge of a client badge on the master log endpoint carrying `rights`
/// over identity 0: the badge svcmgr mints each of logd's authority names with.
#[must_use]
pub const fn authority_badge(rights: Rights) -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, rights, 0).raw()
}

/// Whether logd serves label `label_id` (the label's low 16 bits) on a
/// request badged `badge`, by the badge's kind and rights: the stream labels
/// (`STREAM_BYTES`, `STREAM_RECORD`, `STREAM_REGISTER_NAME`) on any client
/// badge, whatever its rights, since a sender's badge is the key of its slot;
/// [`QUERY_SLOTS`], [`QUERY_HISTORY`] and [`LOG_SUBSCRIBE`] on a client
/// badge carrying [`LOG_QUERY_AUTHORITY`] or [`LOG_FOLLOW_AUTHORITY`];
/// [`SINK_LIST`] and [`SINK_SET`] on one carrying [`LOG_CONTROL_AUTHORITY`];
/// and [`LOG_FLUSH`] on one carrying [`LOG_FLUSH_AUTHORITY`]. Every label on
/// a badge of another kind, [`SESSION_MINTER`] among them, and every other
/// label, is served nothing. Specified in
/// `services/logd/docs/ipc-interface.md` § Endpoint.
#[must_use]
pub const fn served_on(label_id: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label_id
    {
        STREAM_BYTES | STREAM_RECORD | STREAM_REGISTER_NAME =>
        {
            badge.grants(Kind::CLIENT, Rights::NONE)
        }
        QUERY_SLOTS | QUERY_HISTORY | LOG_SUBSCRIBE =>
        {
            badge.grants(Kind::CLIENT, LOG_QUERY_AUTHORITY)
                || badge.grants(Kind::CLIENT, LOG_FOLLOW_AUTHORITY)
        }
        SINK_LIST | SINK_SET => badge.grants(Kind::CLIENT, LOG_CONTROL_AUTHORITY),
        LOG_FLUSH => badge.grants(Kind::CLIENT, LOG_FLUSH_AUTHORITY),
        _ => false,
    }
}

/// Whether `badge` draws a [`LOG_SUBSCRIBE`] from the external sinks' pool:
/// a client badge carrying [`LOG_FOLLOW_AUTHORITY`]. A client badge carrying
/// [`LOG_QUERY_AUTHORITY`] without it draws from the interactive pool.
#[must_use]
pub const fn follows(badge: u64) -> bool
{
    Badge::from_raw(badge).grants(Kind::CLIENT, LOG_FOLLOW_AUTHORITY)
}

#[cfg(kani)]
mod proofs
{
    //! The contract of logd's request gate (`crate::property`) on every label,
    //! badge and added rights.

    use crate::property;

    /// The gate serves each label on a client badge with its right alone,
    /// never on the session minter, and adding a right to a badge never
    /// refuses a label. No loop.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::log_gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that serves a label on the session minter or on a
    // badge without the label's right (a sender querying, a query holder
    // setting a sink), or refuses a sender its stream.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let sender = Badge::new(Kind::CLIENT, Rights::NONE, 0x40).unwrap().raw();
        let query = authority_badge(LOG_QUERY_AUTHORITY);
        let follow = authority_badge(LOG_FOLLOW_AUTHORITY);
        let control = authority_badge(LOG_CONTROL_AUTHORITY);
        let flush = authority_badge(LOG_FLUSH_AUTHORITY);
        let streams = [STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME];
        let queries = [QUERY_SLOTS, QUERY_HISTORY, LOG_SUBSCRIBE];
        let sinks = [SINK_LIST, SINK_SET];
        for op in 0..=0x100
        {
            let stream = streams.contains(&op);
            let read = queries.contains(&op);
            let sink = sinks.contains(&op);
            assert_eq!(served_on(op, sender), stream, "label {op}");
            assert_eq!(served_on(op, query), stream || read, "label {op}");
            assert_eq!(served_on(op, follow), stream || read, "label {op}");
            assert_eq!(served_on(op, control), stream || sink, "label {op}");
            assert_eq!(
                served_on(op, flush),
                stream || op == LOG_FLUSH,
                "label {op}"
            );
            assert!(!served_on(op, SESSION_MINTER_BADGE), "label {op}");
            assert!(
                !served_on(
                    op,
                    Badge::new(SESSION_MINTER, Rights::first::<12>(), 7)
                        .unwrap()
                        .raw()
                ),
                "label {op}"
            );
        }
        assert!(follows(follow));
        assert!(!follows(query));
        assert!(!follows(
            Badge::new(SESSION_MINTER, LOG_FOLLOW_AUTHORITY, 0)
                .unwrap()
                .raw()
        ));
    }
}
