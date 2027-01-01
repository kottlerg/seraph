// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/driver_power_labels.rs

//! IPC labels of a kept driver's control endpoint: devmgr takes the driver
//! into a system sleep and back through it (docs/power-management.md §
//! Devices).
//!
//! devmgr creates the endpoint, one for each instance of a driver whose
//! declaration says it is kept, and delivers its RECV in the end round of the
//! driver's resource list (`driver_binding::resources::SLOT_CONTROL`). devmgr
//! alone holds a SEND on it, badged [`DEVMGR_BADGE`]. A thread of the driver
//! that does nothing else receives on it, so the driver takes a request while
//! its service loop is busy with another.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Take the device into a sleep: end the request in flight, start no other,
/// and leave the device quiet with every interrupt line acknowledged, and a
/// line that devmgr may share unbound.
///
/// `data[0]` is the delay in milliseconds after which the machine is to wake,
/// 0 for none; an `rtc` driver alone acts on it. No capability. On
/// [`SUCCESS`], `data[0]` of the reply is [`ALARM_SET`] or 0. On [`BUSY`] or
/// [`FAILED`] the driver may start no request either until [`RESUME`], which
/// follows a refusal too.
pub const SUSPEND: u64 = 1;

/// Set the device up again and serve. No data word and no capability. After a
/// refused [`SUSPEND`] the driver only serves again, or, when the refused
/// request left the device down, sets it up as after a carried-out one. Without
/// a [`SUSPEND`] before it this does nothing and replies [`SUCCESS`]. [`FAILED`]
/// when a device that was down, by a refused [`SUSPEND`] or not, does not come
/// back.
pub const RESUME: u64 = 2;

/// The request was carried out.
pub const SUCCESS: u64 = 0;
/// [`SUSPEND`]: the request in flight did not end within the driver's bound.
pub const BUSY: u64 = 1;
/// The device could not be suspended or resumed.
pub const FAILED: u64 = 2;

/// Reply word of [`SUSPEND`]: the driver has set its alarm. Whether the alarm's
/// interrupt line can wake the machine is devmgr's to say, from the device's
/// record.
pub const ALARM_SET: u64 = 1;

/// Right 0 of a client badge: [`SUSPEND`].
pub const SUSPEND_AUTHORITY: Rights = Rights::bit::<0>();
/// Right 1 of a client badge: [`RESUME`].
pub const RESUME_AUTHORITY: Rights = Rights::bit::<1>();

/// Every right a client badge on a control endpoint may carry.
pub const CLIENT_RIGHTS: Rights = SUSPEND_AUTHORITY.union(RESUME_AUTHORITY);

/// The badge of devmgr's SEND on a control endpoint: both rights over
/// identity 0, which names nothing.
pub const DEVMGR_BADGE: u64 = Badge::with_identity_bits(Kind::CLIENT, CLIENT_RIGHTS, 0).raw();

/// The operations of the control endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`SUSPEND`].
    Suspend,
    /// [`RESUME`].
    Resume,
}

/// The endpoint's gate rows.
const ROWS: [Row<Op>; 2] = [
    Row {
        op: Op::Suspend,
        opcode: SUSPEND,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(SUSPEND_AUTHORITY),
        words: Count::exactly(1),
        caps: Count::exactly(0),
    },
    Row {
        op: Op::Resume,
        opcode: RESUME,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(RESUME_AUTHORITY),
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
];

/// The table a kept driver checks every request on its control endpoint
/// against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a control endpoint serves.
pub const LABELS: [u64; 2] = [SUSPEND, RESUME];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a control label has no row, or a row no label"
);

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails; the longest loop is the
    /// byte compare of the admitted request's 6 data words, 48 bytes, so an
    /// unwind bound of 50 covers it.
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
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;

    // Defect caught: a verb served without its own right, on another kind or
    // on the un-badged 0, or one that takes a word or a cap it has no use for.
    #[test]
    fn each_verb_is_admitted_on_its_own_right()
    {
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let decide = |label, badge, words, caps| {
            TABLE
                .admit(label, badge, words, caps)
                .map(|admitted| admitted.op)
        };
        for (label, op, right, other, words) in [
            (SUSPEND, Op::Suspend, SUSPEND_AUTHORITY, RESUME_AUTHORITY, 1),
            (RESUME, Op::Resume, RESUME_AUTHORITY, SUSPEND_AUTHORITY, 0),
        ]
        {
            assert_eq!(decide(label, DEVMGR_BADGE, words, 0), Ok(op));
            assert_eq!(decide(label, badge(Kind::CLIENT, right), words, 0), Ok(op));
            for without in [0, badge(Kind::CLIENT, other)]
            {
                assert_eq!(decide(label, without, words, 0), Err(Refusal::MissingRight));
            }
            assert_eq!(
                decide(label, badge(Kind::new::<1>(), CLIENT_RIGHTS), words, 0),
                Err(Refusal::WrongKind)
            );
            assert_eq!(
                decide(label, DEVMGR_BADGE, words + 1, 0),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                decide(label, DEVMGR_BADGE, words, 1),
                Err(Refusal::CapCount)
            );
        }
    }
}
