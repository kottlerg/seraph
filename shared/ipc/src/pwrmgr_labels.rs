// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/pwrmgr_labels.rs

//! IPC labels for the power manager (`pwrmgr`).
//!
//! pwrmgr owns the platform shutdown surface: ACPI S5 and the FADT reset
//! register on x86-64, which it reaches through acpid
//! ([`acpid_labels::SLEEP`](crate::acpid_labels::SLEEP), [`acpid_labels::RESET`](crate::acpid_labels::RESET)), and SBI SRST on
//! RISC-V, through the `SbiControl` cap it acquires from devmgr at startup
//! via
//! [`devmgr_labels::QUERY_SHUTDOWN_DEVICE`](crate::devmgr_labels::QUERY_SHUTDOWN_DEVICE).
//! It takes the machine through a sleep too, by the kernel's sleep entry.
//! Callers that may invoke shutdown receive a SEND on pwrmgr's service endpoint
//! with a client badge carrying the right [`SHUTDOWN_AUTHORITY`], and those
//! that may ask for a sleep one carrying [`SUSPEND_AUTHORITY`]. pwrmgr's
//! request gate admits a request by [`TABLE`] and refuses any other with
//! [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.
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

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Power off the platform.
///
/// Wire format: `data[0]` the request's flags, 0 or
/// [`SHUTDOWN_AFTER_FAILURE`], and no capability, on a client badge carrying
/// [`SHUTDOWN_AUTHORITY`]. pwrmgr replies [`pwrmgr_errors::INVALID_REQUEST`]
/// to a flag it does not know. On the
/// success path the platform powers off and no reply is delivered (QEMU exits
/// the process). A reply arrives only on a rejection, when pwrmgr has no
/// actuator, or when the platform call fails (see
/// [`pwrmgr_errors::INVALID_REQUEST`]).
pub const SHUTDOWN: u64 = 1;
/// How long a caller of [`SHUTDOWN`] that must not wait for good (svcmgr) waits
/// for the reply that says the machine still runs: 90 s, at least twice what
/// pwrmgr's own bounds on the steps before that reply add up to (45 s on
/// x86-64, less on RISC-V), which pwrmgr checks at compile time. The rest is
/// for the lines pwrmgr logs between them and for a loaded machine. A caller
/// that gives up leaves the request with pwrmgr, which may still power the
/// machine off.
pub const SHUTDOWN_ANSWER_TIMEOUT_MS: u32 = 90_000;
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
/// Wire format: no data word and no capability, on the badge [`SHUTDOWN`]
/// takes. On the success path the machine cold-boots back through the bootloader.
pub const REBOOT: u64 = 2;
/// Put the machine to sleep, ACPI S3 on x86-64 and SBI System Suspend on
/// riscv64, and answer once it is awake again with its devices back
/// (docs/power-management.md § Overview).
///
/// Wire format: `data[0]` the time to a timed wake in milliseconds, 0 for
/// none, and no capability, on a client badge carrying [`SUSPEND_AUTHORITY`].
/// The machine may wake later than asked, by up to the two seconds a real-time
/// clock's alarm takes to the next whole one, and earlier, by another source.
/// Every status leaves the machine running:
/// [`pwrmgr_errors::SUCCESS`](crate::pwrmgr_errors::SUCCESS) after a wake, and
/// any other when it did not sleep or, for
/// [`pwrmgr_errors::FAILED`](crate::pwrmgr_errors::FAILED), when it did not
/// come back whole. A power button press while the request is served does not
/// shut the machine down: before the sleep it ends the request with
/// [`pwrmgr_errors::INTERRUPTED`](crate::pwrmgr_errors::INTERRUPTED). So does a
/// [`SHUTDOWN`] or a [`REBOOT`], which goes on.
pub const SUSPEND: u64 = 3;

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
/// `pwrmgr.shutdown` entry; without it the gate refuses both.
pub const SHUTDOWN_AUTHORITY: Rights = Rights::bit::<0>();

/// Right of a client badge on pwrmgr's service endpoint, right 1 of kind 0:
/// the authority to call [`SUSPEND`]. svcmgr mints it on the recipe's
/// `pwrmgr.suspend` entry. It does not admit [`SHUTDOWN`] or [`REBOOT`], and
/// [`SHUTDOWN_AUTHORITY`] does not admit [`SUSPEND`].
pub const SUSPEND_AUTHORITY: Rights = Rights::bit::<1>();

/// Every right a client badge on pwrmgr's service endpoint may carry:
/// [`SHUTDOWN_AUTHORITY`] and [`SUSPEND_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = SHUTDOWN_AUTHORITY.union(SUSPEND_AUTHORITY);

/// The operations of pwrmgr's service endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`SHUTDOWN`].
    Shutdown,
    /// [`REBOOT`].
    Reboot,
    /// [`SUSPEND`].
    Suspend,
}

/// The row of a label: a client badge carrying `right`, `words` data words
/// and no capability.
const fn row(op: Op, opcode: u64, right: Rights, words: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(right),
        words: Count::exactly(words),
        caps: Count::exactly(0),
    }
}

/// The service endpoint's gate rows.
const ROWS: [Row<Op>; 3] = [
    row(Op::Shutdown, SHUTDOWN, SHUTDOWN_AUTHORITY, 1),
    row(Op::Reboot, REBOOT, SHUTDOWN_AUTHORITY, 0),
    row(Op::Suspend, SUSPEND, SUSPEND_AUTHORITY, 1),
];

/// The table pwrmgr's service endpoint checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label pwrmgr's service endpoint serves.
pub const LABELS: [u64; 3] = [SHUTDOWN, REBOOT, SUSPEND];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a pwrmgr label has no row, or a row no label"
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

    // Defect caught: a row that serves a label on a badge without its right,
    // on another kind or on the un-badged 0, or refuses one its right admits;
    // or a request with words or caps its handler does not read.
    #[test]
    fn each_label_is_admitted_on_its_right_words_and_caps_alone()
    {
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let other_kind = badge(Kind::new::<1>(), Rights::first::<12>());
        for (label, right, words) in [
            (SHUTDOWN, SHUTDOWN_AUTHORITY, 1),
            (REBOOT, SHUTDOWN_AUTHORITY, 0),
            (SUSPEND, SUSPEND_AUTHORITY, 1),
        ]
        {
            let holder = badge(Kind::CLIENT, right);
            let others = Rights::from_raw(Rights::first::<12>().raw() & !right.raw());
            let without = badge(Kind::CLIENT, others.unwrap());
            let decide = |badge, words, caps| TABLE.admit(label, badge, words, caps).map(|_| ());
            assert_eq!(decide(holder, words, 0), Ok(()), "label {label}");
            assert_eq!(decide(without, words, 0), Err(Refusal::MissingRight));
            assert_eq!(decide(0, words, 0), Err(Refusal::MissingRight));
            assert_eq!(decide(other_kind, words, 0), Err(Refusal::WrongKind));
            assert_eq!(decide(holder, words + 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(holder, 1 - words, 0), Err(Refusal::WordCount));
            assert_eq!(decide(holder, words, 1), Err(Refusal::CapCount));
        }
        assert_eq!(
            TABLE.admit(SUSPEND + 1, badge(Kind::CLIENT, CLIENT_RIGHTS), 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }
}
