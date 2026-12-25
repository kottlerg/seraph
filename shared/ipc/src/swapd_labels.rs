// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/swapd_labels.rs

//! The request table of swapd's endpoint (services/swapd/docs/operation.md).
//!
//! swapd serves one message on the endpoint its recipe provides: the fault
//! memmgr redirects to it, a kernel fault message (`FAULT_LABEL`), so this
//! module names no label. The endpoint's badges are in the kind and rights
//! layout (`crate::badge`): the redirect badge is a kind of its own
//! ([`REDIRECT`]), which the one row of [`TABLE`] admits, and a client badge
//! is served nothing.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, fault_row};

/// Kind of the redirect badge on swapd's endpoint, kind 1 with no rights: a
/// fault that arrives with it is one memmgr redirected, which swapd restores.
/// swapd mints it alone, as [`REDIRECT_BADGE`], onto the SEND it registers
/// with memmgr. The recipe's `swapd.restore` entry, which svcmgr publishes
/// seed-only, names the client kind, so its holder reaches nothing.
pub const REDIRECT: Kind = Kind::new::<1>();

/// The badge of the SEND swapd registers with memmgr, which memmgr's redirect
/// of a fault names, so the fault arrives with it: [`REDIRECT`] over
/// identity 0.
pub const REDIRECT_BADGE: u64 = Badge::with_identity_bits(REDIRECT, Rights::NONE, 0).raw();

/// The operations of swapd's endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapdOp
{
    /// Restore the chunk of a fault memmgr redirected.
    Restore,
}

/// The data words of a redirected fault: the fault's four, then the
/// redirector's word (`FAULT_REDIRECT_WORD`), which the kernel always
/// delivers (docs/fault-handling.md § Fault Message).
const REDIRECTED_WORDS: u8 = 5;
const _: () = core::assert!(syscall_abi::FAULT_REDIRECT_WORD + 1 == REDIRECTED_WORDS as usize);

/// The one row of swapd's endpoint.
const ROWS: [Row<SwapdOp>; 1] = [Row {
    words: Count::exactly(REDIRECTED_WORDS),
    ..fault_row(SwapdOp::Restore, REDIRECT, Need::Nothing)
}];

/// The table swapd checks every message on its endpoint against. A fault on
/// any other badge is refused as the gate refuses a fault, with
/// `FAULT_REPLY_KILL`, and every other message with
/// `crate::gate::REQUEST_REFUSED`.
pub const TABLE: Table<SwapdOp, BadgeLayout> = Table::new(&ROWS);

const _: () = core::assert!(
    TABLE.serves_labels(&[]),
    "a row of swapd's endpoint serves a request label"
);

#[cfg(kani)]
mod proofs
{
    //! The contract of swapd's endpoint table (`crate::property`) on every
    //! message up to the stated bounds.

    use crate::property;

    /// Every label, badge, capability set and message of up to 6 data words is
    /// decided by the first check of swapd's table that fails
    /// (`property::request_gate_holds`). The longest loop is the byte compare
    /// of the admitted message's data words with the message's, 48 bytes, so
    /// an unwind bound of 50 covers it.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_message_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use syscall_abi::{FAULT_LABEL, FAULT_REPLY_KILL};

    use super::*;
    use crate::IpcMessage;
    use crate::gate::{REQUEST_REFUSED, Refusal, gate_with};

    // Defect caught: a table that restores a fault on a badge other than the
    // one swapd registers (the un-badged 0, svcmgr's published client badge,
    // with or without rights), or refuses that badge.
    #[test]
    fn only_a_redirected_fault_on_the_redirect_badge_is_admitted()
    {
        let admit = |badge, words| TABLE.admit(FAULT_LABEL, badge, words, 0).map(|a| a.op);
        assert_eq!(admit(REDIRECT_BADGE, 5), Ok(SwapdOp::Restore));
        assert_eq!(admit(REDIRECT_BADGE, 4), Err(Refusal::WordCount));
        for badge in [
            0,
            Badge::new(Kind::CLIENT, Rights::NONE, 1).unwrap().raw(),
            Badge::new(Kind::CLIENT, Rights::first::<12>(), 0)
                .unwrap()
                .raw(),
            Badge::new(Kind::new::<2>(), Rights::NONE, 0).unwrap().raw(),
        ]
        {
            assert_eq!(admit(badge, 5), Err(Refusal::WrongKind), "badge {badge:#x}");
        }
    }

    // Defect caught: a refused fault answered with a label the kernel reads as
    // a resume, or a refused request answered as a fault, or either kept its
    // capabilities.
    #[test]
    fn a_refusal_is_a_kill_for_a_fault_and_the_gates_reply_for_a_request()
    {
        for (label, reply) in [(FAULT_LABEL, FAULT_REPLY_KILL), (1, REQUEST_REFUSED)]
        {
            let msg = IpcMessage::builder(label).cap(7).cap(8).build();
            let mut deleted = 0;
            let refused = gate_with(&TABLE, &msg, |_| deleted += 1).unwrap_err();
            assert_eq!(refused.reply().label, reply);
            assert_eq!(deleted, 2);
        }
    }
}
