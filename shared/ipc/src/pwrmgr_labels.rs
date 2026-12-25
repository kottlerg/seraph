// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/pwrmgr_labels.rs

//! IPC labels for the power manager (`pwrmgr`).
//!
//! pwrmgr owns the platform shutdown surface: ACPI S5 and the FADT reset
//! register on x86-64, which it reaches through acpid
//! ([`acpid_labels::SLEEP`](crate::acpid_labels::SLEEP), [`acpid_labels::RESET`](crate::acpid_labels::RESET)), and SBI SRST on
//! RISC-V, through the `SbiControl` cap it acquires from devmgr at startup
//! via [`devmgr_labels::QUERY_SHUTDOWN_DEVICE`](crate::devmgr_labels::QUERY_SHUTDOWN_DEVICE). Callers that may invoke
//! shutdown receive a SEND on pwrmgr's service endpoint with a client badge
//! carrying the right [`SHUTDOWN_AUTHORITY`].
//!
//! The module also names the correlators of the core-death queue's entries
//! ([`CORE_DEATH_SVCMGR`], [`CORE_DEATH_MEMMGR`], [`CORE_DEATH_PROCMGR`]),
//! which svcmgr binds the death observers of the core set under, with
//! [`CORE_DEATH_ADDRESS_SPACE`] on each address-space observer's, and pwrmgr
//! reads.
//!
//! See `services/pwrmgr/README.md` for the authoritative description.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Power off the platform.
///
/// Wire format: `data[0]` the request's flags, 0 or
/// [`SHUTDOWN_AFTER_FAILURE`]; an empty body is 0. The handler verifies the
/// caller's badge carries [`SHUTDOWN_AUTHORITY`] and replies
/// [`pwrmgr_errors::UNAUTHORIZED`] otherwise, and replies
/// [`pwrmgr_errors::INVALID_REQUEST`] to a flag it does not know. On the
/// success path the platform powers off and no reply is delivered (QEMU exits
/// the process). A reply arrives only on a rejection, when pwrmgr has no
/// actuator, or when the platform call fails (see
/// [`pwrmgr_errors::INVALID_REQUEST`]).
pub const SHUTDOWN: u64 = 1;
/// [`SHUTDOWN`]'s `data[0]` flag: the power-off follows a failure (svcmgr's
/// graceful shutdown after a `system_critical` service died unrecoverably),
/// not a request to end the system in order. pwrmgr's log flush is then a
/// plain barrier, so logd keeps its persistent store and the next boot shows
/// the failure, and acpid is told the end is abrupt. It needs no authority
/// beyond [`SHUTDOWN_AUTHORITY`]: a holder can already end the system, and
/// the flag only keeps more of its record.
pub const SHUTDOWN_AFTER_FAILURE: u64 = 1;

/// The log flush, and with it the kind of end, of a [`SHUTDOWN`] whose
/// `data[0]` is `flags`: an orderly end with none, a plain barrier with
/// [`SHUTDOWN_AFTER_FAILURE`]. `None` for any other flag, which pwrmgr
/// refuses rather than read as an orderly end.
#[must_use]
pub const fn shutdown_flush(flags: u64) -> core::option::Option<crate::log_flush::Flush>
{
    use core::option::Option::{None, Some};
    match flags
    {
        0 => Some(crate::log_flush::Flush::OrderlyEnd),
        SHUTDOWN_AFTER_FAILURE => Some(crate::log_flush::Flush::Barrier),
        _ => None,
    }
}
/// Cold reboot the platform.
///
/// Same authorization gate as [`SHUTDOWN`]. On the success path the
/// machine cold-boots back through the bootloader.
pub const REBOOT: u64 = 2;

/// The correlator of the death observer on svcmgr's own main thread, and
/// the base of the one on its address space, which has
/// [`CORE_DEATH_ADDRESS_SPACE`] set too; both post to the core-death queue
/// svcmgr serves pwrmgr, the shutdown actuator, a receive-only derivation
/// of (`docs/supervision.md` § Core Set and System Death). A consumer masks
/// the flag off before it matches a member.
pub const CORE_DEATH_SVCMGR: u64 = 0;
/// The correlator of the death observer svcmgr binds on memmgr's main
/// thread, and the base of the one on its address space
/// ([`CORE_DEATH_ADDRESS_SPACE`] set too), on the same queue.
pub const CORE_DEATH_MEMMGR: u64 = 1;
/// The correlator of the death observer svcmgr binds on procmgr's main
/// thread, and the base of the one on its address space
/// ([`CORE_DEATH_ADDRESS_SPACE`] set too), on the same queue.
pub const CORE_DEATH_PROCMGR: u64 = 2;
/// The flag svcmgr ORs into a member's correlator for the observer it binds
/// on the member's address space, and leaves clear for the one on its main
/// thread, so an entry says which end it is: the main thread's own end, or
/// the address space's first terminal end, of any of its threads. The two
/// can carry different reasons (`docs/process-lifecycle.md` § Exit reason).
pub const CORE_DEATH_ADDRESS_SPACE: u64 = 1 << 8;

// The flag is clear in every member's correlator.
const _: () = core::assert!(
    (CORE_DEATH_SVCMGR | CORE_DEATH_MEMMGR | CORE_DEATH_PROCMGR) & CORE_DEATH_ADDRESS_SPACE == 0
);

/// Right of a client badge on pwrmgr's service endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern): the authority to
/// call [`SHUTDOWN`] and [`REBOOT`]. svcmgr mints it on the recipe's
/// `pwrmgr.shutdown` entry; without it the handler replies
/// [`pwrmgr_errors::UNAUTHORIZED`].
pub const SHUTDOWN_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on pwrmgr's service endpoint may carry:
/// [`SHUTDOWN_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = SHUTDOWN_AUTHORITY;

/// Whether pwrmgr serves `label` on `badge`: [`SHUTDOWN`] and [`REBOOT`]
/// on a client badge carrying [`SHUTDOWN_AUTHORITY`]; no other label.
#[must_use]
pub const fn served_on(label: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label
    {
        SHUTDOWN | REBOOT => badge.grants(Kind::CLIENT, SHUTDOWN_AUTHORITY),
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
        property::pwrmgr::gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::log_flush::Flush;

    // Defect caught: svcmgr's shutdown after a system_critical death ended the
    // log as an orderly end, so logd cleared its persistent store and the next
    // boot showed none of the failure; and an unknown flag read as orderly.
    #[test]
    fn a_shutdown_after_a_failure_keeps_the_persistent_store()
    {
        assert_eq!(super::shutdown_flush(0), Some(Flush::OrderlyEnd));
        assert_eq!(
            super::shutdown_flush(super::SHUTDOWN_AFTER_FAILURE),
            Some(Flush::Barrier)
        );
        assert_eq!(super::shutdown_flush(2), None);
        assert_eq!(super::shutdown_flush(u64::MAX), None);
    }

    // Defect caught: a gate that serves a label on a badge without its right,
    // on another kind or on the un-badged 0, or refuses one its right admits,
    // or serves a label the endpoint does not define.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let holder = Badge::new(Kind::CLIENT, SHUTDOWN_AUTHORITY, 1)
            .unwrap()
            .raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let without = Badge::new(
            Kind::CLIENT,
            Rights::from_raw(Rights::first::<12>().raw() & !SHUTDOWN_AUTHORITY.raw()).unwrap(),
            1,
        )
        .unwrap()
        .raw();
        for label in 0..=0x40
        {
            let gated = label == SHUTDOWN || label == REBOOT;
            assert_eq!(served_on(label, holder), gated, "label {label}");
            assert!(!served_on(label, other_kind), "label {label}");
            assert!(!served_on(label, without), "label {label}");
            assert!(!served_on(label, 0), "label {label}");
        }
    }
}
