// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/rtc_labels.rs

//! IPC labels for RTC chip drivers (`services/drivers/cmos`,
//! `services/drivers/goldfish-rtc`, and future per-board chip drivers).
//!
//! Every RTC driver implements exactly one operation: return the current
//! wall-clock time, as `u64` microseconds since the Unix epoch. devmgr
//! owns the per-board RTC and hands clients a
//! [`READ_AUTHORITY`](crate::rtc_labels::READ_AUTHORITY)-badged SEND via
//! [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the `rtc` class. `timed` is the sole client
//! today: it resolves a SEND at startup and after each system sleep, computes
//! `offset = rtc_us - kernel_monotonic_us`, and serves
//! [`timed_labels::GET_WALL_TIME`](crate::timed_labels::GET_WALL_TIME) without further driver IPC until
//! the next sleep.
//!
//! **Acquisition path**: the RTC driver binary lives on the rootfs disk
//! under `/system/services/drivers/` and is loaded by devmgr from there. svcmgr
//! walks its system root to `/system/services/drivers/` and hands devmgr a
//! `LOOKUP | READ | READDIR`-attenuated subtree cap via
//! [`devmgr_labels::SET_DRIVERS_DIR`](crate::devmgr_labels::SET_DRIVERS_DIR); devmgr replies before any spawn
//! work. No step names an RTC driver: in the drivers-directory pass, on
//! devmgr's control thread while its registry workers go on serving,
//! devmgr binds the driver whose declaration (`rtc` class) matches the
//! RTC's platform device record (`PNP0B00`, `PNP0B01` or `PNP0B02` on
//! x86-64, the `google,goldfish-rtc` key on RISC-V), spawns it through
//! [`procmgr_labels::CREATE_PROCESS`](crate::procmgr_labels::CREATE_PROCESS) from the run procmgr
//! read and verified for its file, and delivers the record's
//! hardware authority cap (ISA `IoPort` for CMOS; MMIO aperture for
//! goldfish-rtc) through the bootstrap protocol. An `rtc`
//! [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) that would find no driver waits until
//! the pass and its settle are done. Each spawn is attempted once per boot,
//! with two exceptions: devmgr's restart of a served driver that dies, which
//! it serves at the class's next ordinal
//! (`services/devmgr/docs/responsibilities.md` § Driver Restart), and its
//! bounded retry of a start whose verified read or create procmgr refused
//! with an error a later one can outlive (§ Create retry there), so the RTC
//! at ordinal 0 need not last the boot, and a first start's failure need not
//! be final. A client finds the RTC as it finds
//! any driver of its class, by probing the ordinals
//! ([`first_device`](crate::first_device)): the ordinal of a driver that died replies
//! [`devmgr_errors::WITHDRAWN`](crate::devmgr_errors::WITHDRAWN), and an
//! ordinal past the last served driver replies
//! [`devmgr_errors::NO_DEVICE`](crate::devmgr_errors::NO_DEVICE), whose retry
//! rule is `NO_DEVICE`'s. RTC drivers are **not** carried in the boot bundle.
//!
//! Adding a new RTC chip is a matter of writing a driver crate that
//! answers this single label and binding it through devmgr's per-board
//! discovery path under the `rtc` class; clients reach it via the same
//! `rtc` class SEND. `timed` itself never sees the chip-specific details.
//!
//! An RTC driver's request gate admits a request by [`TABLE`] and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Request the current wall-clock time.
///
/// Wire format: no data word and no capability. Reply:
/// `data[0]` is `u64` microseconds since the Unix epoch. Reply
/// label carries a status code in the lower 16 bits. Caller's
/// badge must carry [`READ_AUTHORITY`] (devmgr stamps it on every
/// SEND its `rtc` class `QUERY_DEVICE` replies carry).
pub const RTC_GET_EPOCH_TIME: u64 = 1;

/// Right of a client badge on an RTC driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr mints
/// it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the `rtc` class
/// returns, as the class file grants; it gates [`RTC_GET_EPOCH_TIME`]. The
/// check is defence in depth: only a holder of the `rtc` class SEND reaches
/// a driver through devmgr.
pub const READ_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on an RTC driver's endpoint may carry:
/// [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = READ_AUTHORITY;

/// The operations of the RTC protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`RTC_GET_EPOCH_TIME`].
    GetEpochTime,
}

/// The endpoint's gate row.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::GetEpochTime,
    opcode: RTC_GET_EPOCH_TIME,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Every(READ_AUTHORITY),
    words: Count::exactly(0),
    caps: Count::exactly(0),
}];

/// The table an RTC driver checks every request on its service endpoint
/// against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label an RTC driver's service endpoint serves.
pub const LABELS: [u64; 1] = [RTC_GET_EPOCH_TIME];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "an RTC label has no row, or a row no label"
);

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
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;

    // Defect caught: a row that serves the label without its right, on another
    // kind or on the un-badged 0, or one that admits a word or a cap, which
    // would stay in the driver's CSpace.
    #[test]
    fn the_label_is_admitted_on_its_right_with_no_word_or_cap()
    {
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let holder = badge(Kind::CLIENT, READ_AUTHORITY);
        let decide = |badge, words, caps| {
            TABLE
                .admit(RTC_GET_EPOCH_TIME, badge, words, caps)
                .map(|admitted| admitted.op)
        };
        assert_eq!(decide(holder, 0, 0), Ok(Op::GetEpochTime));
        assert_eq!(
            decide(badge(Kind::CLIENT, Rights::bit::<1>()), 0, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(decide(0, 0, 0), Err(Refusal::MissingRight));
        assert_eq!(
            decide(badge(Kind::new::<1>(), Rights::first::<12>()), 0, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(decide(holder, 1, 0), Err(Refusal::WordCount));
        assert_eq!(decide(holder, 0, 1), Err(Refusal::CapCount));
        assert_eq!(
            TABLE.admit(RTC_GET_EPOCH_TIME + 1, holder, 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }
}
