// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/init_log.rs

//! The request gates of init-logd, init's interim log service: one for the
//! master log endpoint, which it serves until real-logd takes it over, and one
//! for the handover endpoint, on which real-logd takes over what init-logd
//! holds (services/logd/docs/handover-protocol.md).
//!
//! On the master log endpoint init-logd is sent what real-logd is, since every
//! sender's cap is on that one endpoint, so its [`TABLE`] is
//! `crate::log_labels::TABLE`'s rows: a request real-logd would refuse is
//! refused here with the same refusal, and only a sender real-logd makes a slot
//! for gets one here, which the handover passes on. The badges are read
//! through [`InitLogLayout`]: a nonzero badge as real-logd reads it
//! (`crate::badge`), and badge 0, an un-badged SEND's, as a kind of its own,
//! [`UNBADGED`], which no row admits, so no line is logged under badge 0, the
//! mark of a free slot of init-logd's sender table.
//!
//! The handover endpoint is the handover's alone: init makes it, and only init
//! and svcmgr, which mints real-logd's un-badged SEND, hold a cap on it. Its
//! [`HANDOVER_TABLE`] admits the two handover labels on badge 0 and nothing
//! else. On the master log endpoint they are unknown labels, so nothing sent
//! there drives the handover, whatever its badge.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Decoded, Layout, Need, Row, Table, WHOLE_LABEL};
use crate::log_labels::{self, HANDOVER_PULL, HANDOVER_RELEASE, LogOp};

/// The kind of an un-badged SEND, badge 0 alone: procmgr's and svcmgr's
/// sources on the master log endpoint, which mint the badged SENDs and send
/// nothing, and real-logd's SEND on the handover endpoint.
pub const UNBADGED: Kind = Kind::new::<15>();

/// The kind of a nonzero badge whose kind field holds [`UNBADGED`]'s code,
/// which nobody mints: no row admits it.
const NAMELESS: Kind = Kind::new::<14>();

/// The badges of the master log endpoint and of the handover endpoint as
/// init-logd reads them.
#[derive(Clone, Copy, Debug)]
pub struct InitLogLayout;

impl Layout for InitLogLayout
{
    fn decode(badge: u64) -> Decoded
    {
        if badge == 0
        {
            return Decoded {
                kind: UNBADGED,
                rights: Rights::NONE,
                identity: 0,
            };
        }
        let decoded = BadgeLayout::decode(badge);
        if decoded.kind == UNBADGED
        {
            return Decoded {
                kind: NAMELESS,
                ..decoded
            };
        }
        decoded
    }
}

/// The operations of the handover endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverOp
{
    /// [`HANDOVER_PULL`].
    Pull,
    /// [`HANDOVER_RELEASE`].
    Release,
}

/// The row of a handover label: an un-badged SEND, no data word and no
/// capability.
const fn handover(op: HandoverOp, opcode: u64) -> Row<HandoverOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: UNBADGED,
        rights: Need::Nothing,
        words: Count::exactly(0),
        caps: Count::exactly(0),
    }
}

/// The table init-logd checks every request on the master log endpoint
/// against: real-logd's rows.
pub const TABLE: Table<LogOp, InitLogLayout> = Table::new(log_labels::TABLE.rows());

/// The table init-logd checks every request on the handover endpoint against.
pub const HANDOVER_TABLE: Table<HandoverOp, InitLogLayout> = Table::new(&[
    handover(HandoverOp::Pull, HANDOVER_PULL),
    handover(HandoverOp::Release, HANDOVER_RELEASE),
]);

const _: () = {
    let mut rest = log_labels::TABLE.rows();
    while let Some((row, tail)) = rest.split_first()
    {
        core::assert!(
            row.kind.code() != UNBADGED.code() && row.kind.code() != NAMELESS.code(),
            "a kind of the master log endpoint's is one init-logd's layout takes"
        );
        core::assert!(
            !row.matches(HANDOVER_PULL) && !row.matches(HANDOVER_RELEASE),
            "a handover label is served on the master log endpoint"
        );
        rest = tail;
    }
};

#[cfg(kani)]
mod proofs
{
    //! init-logd's gate tables, through `property::init_log`.

    use crate::property;

    /// Every label, badge, word count and capability count is decided on the
    /// master log endpoint as real-logd's table decides it, but for badge 0,
    /// and on the handover endpoint as its two rows say. The longest loop is
    /// the search of the master table's rows, 17, so an unwind bound of 19
    /// covers it.
    #[kani::proof]
    #[kani::unwind(19)]
    fn every_request_is_decided_as_its_endpoints_labels_say()
    {
        property::init_log::table_holds(kani::any(), kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;
    use crate::log_labels::{
        LOG_QUERY_AUTHORITY, SESSION_MINTER_BADGE, StreamOp, authority_badge, crash_report_badge,
    };
    use crate::stream_labels::{STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME};

    const STREAMS: [(u64, StreamOp); 3] = [
        (STREAM_BYTES, StreamOp::Bytes),
        (STREAM_RECORD, StreamOp::Record),
        (STREAM_REGISTER_NAME, StreamOp::RegisterName),
    ];

    fn decide(label: u64, badge: u64) -> Result<LogOp, Refusal>
    {
        TABLE.admit(label, badge, 0, 0).map(|a| a.op)
    }

    // Defect caught: a holder of logd's session minter, or of any badge but a
    // sender's, given a sender slot before the drain, which the handover hands
    // to real-logd; or a line logged under badge 0, the mark of a free slot.
    #[test]
    fn only_a_sender_real_logd_serves_gets_a_slot()
    {
        let reader = Badge::new(log_labels::SESSION_READER, Rights::NONE, 7)
            .map_or(0, crate::badge::Badge::raw);
        for (label, op) in STREAMS
        {
            let served = Ok(LogOp::Stream(op));
            assert_eq!(decide(label, 1), served);
            assert_eq!(decide(label, crash_report_badge(9)), served);
            assert_eq!(decide(label, authority_badge(LOG_QUERY_AUTHORITY)), served);
            for badge in [SESSION_MINTER_BADGE, reader, 0, 15 << 60, (14 << 60) | 1]
            {
                assert_eq!(
                    decide(label, badge),
                    Err(Refusal::WrongKind),
                    "{label:#x} on {badge:#x}"
                );
            }
        }
    }

    // Defect caught: a holder of any SEND on the master log endpoint, an
    // un-badged source among them, pulling the drain or ending init-logd.
    #[test]
    fn nothing_on_the_master_endpoint_drives_the_handover()
    {
        for label in [HANDOVER_PULL, HANDOVER_RELEASE]
        {
            for badge in [
                0,
                1,
                crash_report_badge(9),
                SESSION_MINTER_BADGE,
                15 << 60,
                u64::MAX,
            ]
            {
                assert_eq!(
                    decide(label, badge),
                    Err(Refusal::UnknownLabel),
                    "{badge:#x}"
                );
            }
        }
    }

    // Defect caught: a label of the log's served on the handover endpoint, or
    // a handover label with a payload, or on a badge nobody mints there.
    #[test]
    fn the_handover_endpoint_serves_the_two_labels_alone()
    {
        let decide = |label, badge, words, caps| {
            HANDOVER_TABLE
                .admit(label, badge, words, caps)
                .map(|a| a.op)
        };
        for (label, op) in [
            (HANDOVER_PULL, HandoverOp::Pull),
            (HANDOVER_RELEASE, HandoverOp::Release),
        ]
        {
            assert_eq!(decide(label, 0, 0, 0), Ok(op));
            assert_eq!(decide(label, 0, 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(label, 0, 0, 1), Err(Refusal::CapCount));
            for badge in [1, 15 << 60, u64::MAX]
            {
                assert_eq!(decide(label, badge, 0, 0), Err(Refusal::WrongKind));
            }
        }
        for label in log_labels::LABELS
        {
            assert_eq!(decide(label, 0, 0, 0), Err(Refusal::UnknownLabel));
        }
    }

    // Defect caught: a label neither instance serves admitted, or a label of
    // real-logd's lost from init-logd's table.
    #[test]
    fn a_label_of_neither_is_unknown()
    {
        assert_eq!(
            decide(log_labels::GET_LOG_CAP, 1),
            Err(Refusal::UnknownLabel)
        );
        assert_eq!(decide(u64::MAX, 0), Err(Refusal::UnknownLabel));
        assert_eq!(
            TABLE.admit(log_labels::QUERY_SLOTS, 1, 3, 0).map(|a| a.op),
            Err(Refusal::MissingRight)
        );
    }
}
