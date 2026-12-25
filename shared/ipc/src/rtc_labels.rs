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
//! today: it resolves the SEND once at startup, computes
//! `offset = rtc_us - kernel_monotonic_us`, and serves
//! [`timed_labels::GET_WALL_TIME`](crate::timed_labels::GET_WALL_TIME) thereafter without further driver IPC.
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

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Request the current wall-clock time.
///
/// Wire format: empty body (no data words, no caps). Reply:
/// `data[0]` is `u64` microseconds since the Unix epoch. Reply
/// label carries a status code in the lower 16 bits. Caller's
/// badge must carry [`READ_AUTHORITY`] (devmgr stamps it on every
/// SEND its `rtc` class `QUERY_DEVICE` replies carry); the driver replies
/// [`rtc_errors::UNAUTHORIZED`] otherwise.
pub const RTC_GET_EPOCH_TIME: u64 = 1;

/// Right of a client badge on an RTC driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr mints
/// it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the `rtc` class
/// returns, as the class file grants; it gates [`RTC_GET_EPOCH_TIME`]. The
/// cmos and goldfish-rtc drivers check it at the service loop
/// (defence-in-depth alongside the upstream gate: only a holder of the
/// `rtc` class SEND reaches the driver through devmgr).
pub const READ_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on an RTC driver's endpoint may carry:
/// [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = READ_AUTHORITY;

/// Whether an RTC driver serves the label whose ID is `label` on `badge`:
/// [`RTC_GET_EPOCH_TIME`] on a client badge carrying [`READ_AUTHORITY`]; no
/// other label.
#[must_use]
pub const fn served_on(label: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label
    {
        RTC_GET_EPOCH_TIME => badge.grants(Kind::CLIENT, READ_AUTHORITY),
        _ => false,
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the endpoint's gate (`crate::property`) on every label,
    //! badge and added rights.

    use crate::property;

    /// The gate serves each label on a client badge with its right alone, and
    /// adding a right to a badge never refuses a label. Loops only over the
    /// fixed label table.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::drivers::rtc_gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that serves a label on a badge without its right,
    // on another kind or on the un-badged 0, or refuses one its right admits,
    // or serves a label the endpoint does not define.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let holder = Badge::new(Kind::CLIENT, READ_AUTHORITY, 1).unwrap().raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let without = Badge::new(
            Kind::CLIENT,
            Rights::from_raw(Rights::first::<12>().raw() & !READ_AUTHORITY.raw()).unwrap(),
            1,
        )
        .unwrap()
        .raw();
        for label in 0..=0x40
        {
            let gated = label == RTC_GET_EPOCH_TIME;
            assert_eq!(served_on(label, holder), gated, "label {label}");
            assert!(!served_on(label, other_kind), "label {label}");
            assert!(!served_on(label, without), "label {label}");
            assert!(!served_on(label, 0), "label {label}");
        }
    }
}
