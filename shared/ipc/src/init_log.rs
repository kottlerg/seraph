// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/init_log.rs

//! The request gate of init-logd, init's interim log service, on the master
//! log endpoint until real-logd takes it over
//! (services/logd/docs/handover-protocol.md).
//!
//! init-logd is sent what real-logd is, since every sender's cap is on the
//! one master log endpoint, and the two handover labels besides, which
//! real-logd sends it on the un-badged SEND svcmgr mints for the handover. So
//! its [`TABLE`] is `crate::log_labels::TABLE`'s rows, each as
//! [`InitLogOp::Log`], and one row for each handover label. A request real-logd
//! would refuse is refused here with the same refusal, and only a sender
//! real-logd makes a slot for gets one here, which the handover passes on.
//!
//! The endpoint's badges are read through [`InitLogLayout`]: a nonzero badge
//! as real-logd reads it (`crate::badge`), and badge 0, the un-badged SEND's,
//! as a kind of its own, [`HANDOVER`]. No badged sender so drives the handover,
//! and no line is logged under badge 0, which marks a free slot of init-logd's
//! sender table.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Decoded, Layout, Need, Row, Table, WHOLE_LABEL};
use crate::log_labels::{self, HANDOVER_PULL, HANDOVER_RELEASE, LogOp};

/// The kind of an un-badged SEND, badge 0 alone, through which real-logd drives
/// the handover. Every log sender's SEND carries a nonzero badge
/// (`crate::log_badges`); procmgr and svcmgr, which hold an un-badged SEND to
/// mint the badged ones from, are trusted not to send the handover labels.
pub const HANDOVER: Kind = Kind::new::<15>();

/// The kind of a nonzero badge whose kind field holds [`HANDOVER`]'s code,
/// which nobody mints: no row admits it.
const NAMELESS: Kind = Kind::new::<14>();

/// The master log endpoint's badges as init-logd reads them.
#[derive(Clone, Copy, Debug)]
pub struct InitLogLayout;

impl Layout for InitLogLayout
{
    fn decode(badge: u64) -> Decoded
    {
        if badge == 0
        {
            return Decoded {
                kind: HANDOVER,
                rights: Rights::NONE,
                identity: 0,
            };
        }
        let decoded = BadgeLayout::decode(badge);
        if decoded.kind == HANDOVER
        {
            return Decoded {
                kind: NAMELESS,
                ..decoded
            };
        }
        decoded
    }
}

/// The operations of the master log endpoint while init-logd serves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitLogOp
{
    /// An operation of real-logd's, on the badges real-logd serves it on.
    Log(LogOp),
    /// [`HANDOVER_PULL`].
    HandoverPull,
    /// [`HANDOVER_RELEASE`].
    HandoverRelease,
}

/// The row of a handover label: an un-badged SEND, no data word and no
/// capability.
const fn handover(op: InitLogOp, opcode: u64) -> Row<InitLogOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: HANDOVER,
        rights: Need::Nothing,
        words: Count::exactly(0),
        caps: Count::exactly(0),
    }
}

/// The handover labels init-logd serves beside real-logd's.
const HANDOVER_LABELS: [u64; 2] = [HANDOVER_PULL, HANDOVER_RELEASE];

/// The rows of [`TABLE`]: real-logd's, then the handover's.
const ROWS: [Row<InitLogOp>; log_labels::TABLE.rows().len() + HANDOVER_LABELS.len()] = {
    let pull = handover(InitLogOp::HandoverPull, HANDOVER_PULL);
    let release = handover(InitLogOp::HandoverRelease, HANDOVER_RELEASE);
    let mut rows = [pull; log_labels::TABLE.rows().len() + HANDOVER_LABELS.len()];
    let mut from = log_labels::TABLE.rows();
    let mut to: &mut [Row<InitLogOp>] = &mut rows;
    while let Some((slot, left)) = to.split_first_mut()
    {
        if let Some((row, rest)) = from.split_first()
        {
            core::assert!(
                row.kind.code() != HANDOVER.code() && row.kind.code() != NAMELESS.code(),
                "a kind of the master log endpoint's is one init-logd's layout takes"
            );
            *slot = Row {
                op: InitLogOp::Log(row.op),
                opcode: row.opcode,
                mask: row.mask,
                kind: row.kind,
                rights: row.rights,
                words: row.words,
                caps: row.caps,
            };
            from = rest;
        }
        else if left.is_empty()
        {
            *slot = release;
        }
        to = left;
    }
    rows
};

/// The table init-logd checks every request on the master log endpoint
/// against.
pub const TABLE: Table<InitLogOp, InitLogLayout> = Table::new(&ROWS);

const _: () = {
    let mut rest: &[u64] = &log_labels::LABELS;
    while let Some((&label, tail)) = rest.split_first()
    {
        core::assert!(serves(label), "a label of real-logd's has no row");
        rest = tail;
    }
    core::assert!(
        serves(HANDOVER_PULL) && serves(HANDOVER_RELEASE),
        "a handover label has no row"
    );
};

/// Whether some row of [`ROWS`] matches `label`.
const fn serves(label: u64) -> bool
{
    let mut rest: &[Row<InitLogOp>] = &ROWS;
    while let Some((row, tail)) = rest.split_first()
    {
        if row.matches(label)
        {
            return true;
        }
        rest = tail;
    }
    false
}

#[cfg(kani)]
mod proofs
{
    //! init-logd's gate table, through `property::init_log`.

    use crate::property;

    /// Every label, badge, word count and capability count is decided as
    /// real-logd's table decides it, but for the handover labels and badge 0.
    /// The longest loop is the search of the table's rows, 19, so an unwind
    /// bound of 21 covers it.
    #[kani::proof]
    #[kani::unwind(21)]
    fn every_request_is_decided_as_real_logd_would_but_the_handovers()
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

    fn decide(label: u64, badge: u64) -> Result<InitLogOp, Refusal>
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
            let served = Ok(InitLogOp::Log(LogOp::Stream(op)));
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

    // Defect caught: a log sender pulling the drain or ending init-logd; a
    // badge whose kind field holds the handover kind's code among them.
    #[test]
    fn only_the_unbadged_send_drives_the_handover()
    {
        for (label, op) in [
            (HANDOVER_PULL, InitLogOp::HandoverPull),
            (HANDOVER_RELEASE, InitLogOp::HandoverRelease),
        ]
        {
            assert_eq!(decide(label, 0), Ok(op));
            for badge in [
                1,
                crash_report_badge(9),
                SESSION_MINTER_BADGE,
                15 << 60,
                u64::MAX,
            ]
            {
                assert_eq!(decide(label, badge), Err(Refusal::WrongKind), "{badge:#x}");
            }
            assert_eq!(
                TABLE.admit(label, 0, 1, 0).map(|a| a.op),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                TABLE.admit(label, 0, 0, 1).map(|a| a.op),
                Err(Refusal::CapCount)
            );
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
