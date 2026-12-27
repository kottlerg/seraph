// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/crashd_labels.rs

//! crashd's labels (services/crashd/docs/operation.md § Live Core): a holder
//! of the live-core authority asks for an ELF core of a process that keeps
//! running.
//!
//! crashd serves them on the endpoint its recipe provides, published
//! seed-only as [`crate::published_names::CRASHD_CORE`] (a `:grant` entry)
//! on a client badge carrying [`LIVE_CORE_AUTHORITY`]. Its request gate admits
//! a request by [`TABLE`] and refuses any other with
//! [`crate::gate::REQUEST_REFUSED`], deleting its capabilities. The faults
//! crashd takes on its crash endpoint and on the endpoints it holds faults on
//! pass the gate by [`FAULT_TABLE`]. The name is seed-only because a live core
//! holds the process for its capture and copies its memory, and `:grant`
//! because the request moves the account the capture is charged to.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL, fault_row};
use crate::procmgr_labels::THREAD_CRASH_BINDING;

/// Right of a client badge on crashd's endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern): the authority to
/// ask for a live core, which svcmgr mints on the recipe's `crashd.core`
/// entry and publishes under [`crate::published_names::CRASHD_CORE`].
pub const LIVE_CORE_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on crashd's endpoint may carry:
/// [`LIVE_CORE_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = LIVE_CORE_AUTHORITY;

/// Write a core of the live process named in the name block at `data[0]`
/// ([`crate::with_name_block`]; at most [`crate::svcmgr_labels::NAME_MAX`]
/// bytes), which is all of the request's data words
/// ([`crate::svcmgr_labels::unpack_name_block`]). The process is the first in
/// badge order of those `LIST_PROCESSES` lists whose whole name, or whose
/// name's last path component, is that name: `crashme` names a process listed
/// as `crashme` and one listed as a path ending `/crashme`, so the requester
/// confirms which process it was given by the badge in the reply's `data[0]`.
/// `caps[0]` is the **account**: a memmgr SEND of the requester's, which crashd
/// presents to procmgr's `SNAPSHOT` as the account the capture's frames are
/// charged to, so the requester, not crashd, pays for them. crashd deletes it
/// before it replies.
///
/// Replies [`crate::crashd_errors::SUCCESS`] with `data[0]` the process
/// badge, `data[1]` the core's sequence number (its file is
/// `<seq>-<owner>-<label>.core` in crashd's core directory, `/data/machine/crash`), `data[2]` the
/// core's bytes, and `data[3]` [`LIVE_CORE_COMPLETE`] when the snapshot
/// holds every page it listed, else `0`. The refusals are
/// [`crate::crashd_errors`]'s; on every one crashd has released the
/// snapshot, so none stays charged to the account.
pub const LIVE_CORE: u64 = 1;

/// [`LIVE_CORE`]'s `data[3]` flag: the snapshot captured every page it
/// listed, as procmgr's `SNAPSHOT_COMPLETE`.
pub const LIVE_CORE_COMPLETE: u64 = 1;

/// The operations of crashd's live-core endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`LIVE_CORE`].
    LiveCore,
}

const _: () = core::assert!(
    crate::svcmgr_labels::NAME_WORDS + 1 == 9,
    "LIVE_CORE's row admits a length word and 1 to NAME_WORDS name words"
);

/// The live-core endpoint's gate row.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::LiveCore,
    opcode: LIVE_CORE,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Every(LIVE_CORE_AUTHORITY),
    words: Count::between(2, 9),
    caps: Count::exactly(1),
}];

/// The table crashd's live-core endpoint checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label crashd's live-core endpoint serves.
pub const LABELS: [u64; 1] = [LIVE_CORE];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a crashd label has no row, or a row no label"
);

/// The operations of the endpoints crashd takes faults on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultOp
{
    /// A fault the kernel, a pager's forward or a redirect delivers.
    Fault,
}

/// The gate rows of the endpoints crashd takes faults on: a fault on each
/// kind of badge procmgr binds an exception class to the crash endpoint
/// under, the process badge and a registered thread's crash badge
/// ([`THREAD_CRASH_BINDING`]).
const FAULT_ROWS: [Row<FaultOp>; 2] = [
    fault_row(FaultOp::Fault, Kind::CLIENT, Need::Nothing),
    fault_row(FaultOp::Fault, THREAD_CRASH_BINDING, Need::Nothing),
];

/// The table crashd checks every message on its crash endpoint and on each
/// endpoint it holds a fault on against (docs/ipc-design.md § Fault
/// endpoints).
pub const FAULT_TABLE: Table<FaultOp, BadgeLayout> = Table::new(&FAULT_ROWS);

const _: () = core::assert!(FAULT_TABLE.serves_labels(&[]));

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_request_is_decided_by_the_first_failing_check`], over the
    /// fault table.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_fault_message_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::FAULT_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;
    use syscall_abi::FAULT_LABEL;

    /// The badge of kind `kind` carrying `rights`.
    fn badge(kind: Kind, rights: Rights) -> u64
    {
        Badge::new(kind, rights, 1).unwrap().raw()
    }

    // Defect caught: a row that serves a live core on a badge without its
    // right, on another kind or on the un-badged 0, or refuses one its right
    // admits; or a request without its name or its account, or with a cap past
    // it, which would stay in crashd's CSpace.
    #[test]
    fn a_live_core_is_admitted_on_its_right_words_and_cap_alone()
    {
        let holder = badge(Kind::CLIENT, LIVE_CORE_AUTHORITY);
        let others = Rights::from_raw(Rights::first::<12>().raw() & !LIVE_CORE_AUTHORITY.raw());
        let without = badge(Kind::CLIENT, others.unwrap());
        let other_kind = badge(Kind::new::<1>(), Rights::first::<12>());
        let decide = |badge, words, caps| TABLE.admit(LIVE_CORE, badge, words, caps).map(|_| ());
        for words in 0..=10
        {
            let decision = if (2..=9).contains(&words)
            {
                Ok(())
            }
            else
            {
                Err(Refusal::WordCount)
            };
            assert_eq!(decide(holder, words, 1), decision, "{words} words");
        }
        assert_eq!(decide(without, 2, 1), Err(Refusal::MissingRight));
        assert_eq!(decide(0, 2, 1), Err(Refusal::MissingRight));
        assert_eq!(decide(other_kind, 2, 1), Err(Refusal::WrongKind));
        assert_eq!(decide(holder, 2, 0), Err(Refusal::CapCount));
        assert_eq!(decide(holder, 2, 2), Err(Refusal::CapCount));
        assert_eq!(
            TABLE.admit(LIVE_CORE + 1, holder, 2, 1),
            Err(Refusal::UnknownLabel)
        );
    }

    // Defect caught: a fault on a badge procmgr binds refused, which would
    // kill a thread crashd was to report or hold; or a message that is no
    // fault, or a fault of a debugger's binding, taken as a crash.
    #[test]
    fn a_fault_is_admitted_on_each_crash_binding_alone()
    {
        let decide = |label, kind, words, caps| {
            FAULT_TABLE
                .admit(label, badge(kind, Rights::NONE), words, caps)
                .map(|_| ())
        };
        for kind in [Kind::CLIENT, THREAD_CRASH_BINDING]
        {
            assert_eq!(decide(FAULT_LABEL, kind, 4, 0), Ok(()));
            assert_eq!(decide(FAULT_LABEL, kind, 5, 0), Ok(()));
            assert_eq!(decide(FAULT_LABEL, kind, 3, 0), Err(Refusal::WordCount));
            assert_eq!(decide(FAULT_LABEL, kind, 4, 1), Err(Refusal::CapCount));
        }
        assert_eq!(
            decide(FAULT_LABEL, crate::procmgr_labels::DEBUGGER_BINDING, 4, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            decide(LIVE_CORE, Kind::CLIENT, 4, 0),
            Err(Refusal::UnknownLabel)
        );
    }
}
