// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/sessiond_labels.rs

//! sessiond's labels (services/sessiond/docs/ipc-interface.md): an interface
//! registers itself and opens operator sessions, and a stop-authority holder
//! lists and stops the programs of those sessions
//! (docs/session-supervision.md).
//!
//! sessiond serves every label on the one endpoint its recipe provides, as
//! [`crate::published_names::SESSIOND_OPERATOR`] on a client badge carrying
//! [`OPERATOR_AUTHORITY`], through the request gate ([`crate::gate`]) and its
//! table [`TABLE`]: the interface labels on a client badge carrying that
//! right, and [`crate::stop_labels`] on a badge of the stop kind
//! [`crate::stop_labels::STOP_AUTHORITY`], which only the SEND svcmgr hands a
//! stop-authority holder carries. The gate refuses every other request, with
//! [`crate::gate::REQUEST_REFUSED`], and deletes its capabilities; the reply
//! codes below answer the refusals the handlers make on a request's content.
//! The interface labels avoid the stop labels' values.
//!
//! An interface names itself by a nonce, a random nonzero value it draws and
//! registers ([`REGISTER_INTERFACE`]); the nonce confers nothing beyond the
//! badge the call carries. A session is named, to its interface and to a
//! stop-authority holder alike, by its key: a value with bit 63 set, which
//! no procmgr process badge carries, so a stop-authority holder's key names
//! a session or, without that bit, a job (a child of a session's leader) by
//! its process badge.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::stop_labels;

/// Right of a client badge on sessiond's endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern): the authority to
/// open operator sessions. svcmgr mints it on the recipe's
/// `sessiond.operator` entry and publishes the SEND under
/// [`crate::published_names::SESSIOND_OPERATOR`].
pub const OPERATOR_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on sessiond's endpoint may carry:
/// [`OPERATOR_AUTHORITY`]. The endpoint's other kind is the stop kind every
/// stop source serves (`crate::stop_labels`).
pub const CLIENT_RIGHTS: Rights = OPERATOR_AUTHORITY;

/// Register an interface: `data[0]` its nonce, nonzero, `caps[0]` a RECV
/// cap on the end queue the interface registered on itself with procmgr
/// (`procmgr_labels::REGISTER_END_QUEUE`). sessiond ends the interface's
/// sessions when the queue receives the interface's end. Replies
/// [`SUCCESS`]; [`INVALID_ARGUMENT`] for a zero or registered nonce or a
/// cap that is not such a RECV cap; [`TABLE_FULL`] when no interface slot is
/// free. The cap of a refused request is deleted.
pub const REGISTER_INTERFACE: u64 = 1;

/// Open a session for the interface whose nonce is `data[0]`: `caps[0]` a
/// POST cap on an event queue of the interface's, which becomes the
/// leader's death relay. sessiond makes the session's budget node and
/// creates the leader, suspended, contained and charged to that node.
/// Replies [`SUCCESS`] with `data[0]` the session's key; [`UNKNOWN_INTERFACE`]
/// when no interface holds the nonce (sessiond restarted since it
/// registered); [`MEMORY_CRITICAL`] while memmgr's pressure level reads
/// `CRITICAL`; [`TABLE_FULL`]; [`INVALID_ARGUMENT`] without a cap;
/// [`CREATE_FAILED`] when the node or the leader is not made, with
/// `data[0]` the label of memmgr's or procmgr's refusal, or 0 for a step of
/// sessiond's own (the lookup of the leader's binary, a derivation). On every
/// refusal no leader exists: the relay is deleted, or posted when a leader
/// made was destroyed again (a death binding failed).
pub const OPEN_SESSION: u64 = 2;

/// Install one of the leader's standard streams: `data[0]` the nonce,
/// `data[1]` the session's key, `data[2]` the direction
/// (`procmgr_labels::PIPE_DIR_STDIN`, `PIPE_DIR_STDOUT` or
/// `PIPE_DIR_STDERR`), `data[3]` the ring capacity, and `caps[0..3]` the
/// ring's memory cap and its data and space notifications, which sessiond
/// passes to procmgr as `procmgr_labels::CONFIGURE_PIPE` on the leader.
/// Replies [`SUCCESS`]; [`UNKNOWN_INTERFACE`]; [`NO_SESSION`] when the key
/// names no session of the interface that has not started;
/// [`INVALID_ARGUMENT`] for a direction past `PIPE_DIR_STDERR` or a cap
/// missing; [`CREATE_FAILED`] with `data[0]` procmgr's error. The caps
/// are moved or deleted whatever the reply, and a refusal other than
/// [`UNKNOWN_INTERFACE`] and [`NO_SESSION`] ends the session, its relay
/// then posted.
pub const SESSION_STDIO: u64 = 3;

/// Start the session the key in `data[1]` names, of the interface whose
/// nonce is `data[0]`: sessiond hands the leader its own namespace root
/// and starts it. Replies [`SUCCESS`]; [`UNKNOWN_INTERFACE`];
/// [`NO_SESSION`]; [`CREATE_FAILED`] with `data[0]` procmgr's error, the
/// session then ended and its relay posted.
pub const START_SESSION: u64 = 4;

/// The reply label of a handled request.
pub const SUCCESS: u64 = 0;
/// No registered interface holds the nonce: the interface registers again.
pub const UNKNOWN_INTERFACE: u64 = 2;
/// [`OPEN_SESSION`]: memory is critical. The interface waits for the level
/// to change and asks again.
pub const MEMORY_CRITICAL: u64 = 3;
/// No interface or session slot is free.
pub const TABLE_FULL: u64 = 4;
/// A request's words or caps are out of protocol.
pub const INVALID_ARGUMENT: u64 = 5;
/// memmgr or procmgr refused a step; `data[0]` carries its error.
pub const CREATE_FAILED: u64 = 6;
/// The key names no session of the interface that has not started.
pub const NO_SESSION: u64 = 7;

/// sessiond's operations, one for each label it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`REGISTER_INTERFACE`].
    Register,
    /// [`OPEN_SESSION`].
    Open,
    /// [`SESSION_STDIO`].
    Stdio,
    /// [`START_SESSION`].
    Start,
    /// [`stop_labels::STOP_CANDIDATE`].
    StopCandidate,
    /// [`stop_labels::LIST_CANDIDATES`].
    ListCandidates,
}

/// The row of an operator label: a client badge carrying
/// [`OPERATOR_AUTHORITY`].
const fn operator(op: Op, opcode: u64, words: u8, caps: Count) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(OPERATOR_AUTHORITY),
        words: Count::exactly(words),
        caps,
    }
}

/// The stop protocol's rows, as every stop source serves them.
const STOP_ROWS: [Row<Op>; 2] = stop_labels::rows(Op::StopCandidate, Op::ListCandidates);

/// sessiond's gate rows. [`SESSION_STDIO`] admits fewer than its three caps,
/// since the kernel delivers a request whose transfer failed after the sender
/// was committed with none (docs/ipc-design.md § Receive-Failure Policy): the
/// handler then refuses it with [`INVALID_ARGUMENT`] and ends the session,
/// as it does a request whose caps are of the wrong type.
const ROWS: [Row<Op>; 6] = [
    operator(Op::Register, REGISTER_INTERFACE, 1, Count::exactly(1)),
    operator(Op::Open, OPEN_SESSION, 1, Count::exactly(1)),
    operator(Op::Stdio, SESSION_STDIO, 4, Count::between(0, 3)),
    operator(Op::Start, START_SESSION, 2, Count::exactly(0)),
    STOP_ROWS[0],
    STOP_ROWS[1],
];

/// The table sessiond's gate checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label sessiond serves.
pub const LABELS: [u64; 6] = [
    REGISTER_INTERFACE,
    OPEN_SESSION,
    SESSION_STDIO,
    START_SESSION,
    stop_labels::LABELS[0],
    stop_labels::LABELS[1],
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a sessiond label has no row, or a row no label"
);

const _: () = core::assert!(
    REGISTER_INTERFACE != crate::stop_labels::STOP_CANDIDATE
        && REGISTER_INTERFACE != crate::stop_labels::LIST_CANDIDATES
        && OPEN_SESSION != crate::stop_labels::STOP_CANDIDATE
        && OPEN_SESSION != crate::stop_labels::LIST_CANDIDATES
        && SESSION_STDIO != crate::stop_labels::STOP_CANDIDATE
        && SESSION_STDIO != crate::stop_labels::LIST_CANDIDATES
        && START_SESSION != crate::stop_labels::STOP_CANDIDATE
        && START_SESSION != crate::stop_labels::LIST_CANDIDATES
);

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;

    // Defect caught: a row that serves an operator label without its right,
    // on the stop kind or on the un-badged 0, or a stop label on a client
    // badge, so a holder of one SEND reaches the other's operations.
    #[test]
    fn each_label_is_admitted_on_its_kind_and_right_alone()
    {
        let operator = Badge::new(Kind::CLIENT, OPERATOR_AUTHORITY, 1)
            .unwrap()
            .raw();
        let without = Badge::new(Kind::CLIENT, Rights::NONE, 1).unwrap().raw();
        let stopper = stop_labels::STOP_BADGE;
        let shapes = [
            (REGISTER_INTERFACE, 1, 1),
            (OPEN_SESSION, 1, 1),
            (SESSION_STDIO, 4, 3),
            (START_SESSION, 2, 0),
        ];
        for (label, words, caps) in shapes
        {
            assert!(
                TABLE.admit(label, operator, words, caps).is_ok(),
                "label {label}"
            );
            assert_eq!(
                TABLE.admit(label, without, words, caps),
                Err(Refusal::MissingRight)
            );
            assert_eq!(
                TABLE.admit(label, 0, words, caps),
                Err(Refusal::MissingRight)
            );
            assert_eq!(
                TABLE.admit(label, stopper, words, caps),
                Err(Refusal::WrongKind)
            );
        }
        for label in stop_labels::LABELS
        {
            assert!(TABLE.admit(label, stopper, 1, 0).is_ok(), "label {label}");
            assert_eq!(TABLE.admit(label, operator, 1, 0), Err(Refusal::WrongKind));
        }
    }
}
