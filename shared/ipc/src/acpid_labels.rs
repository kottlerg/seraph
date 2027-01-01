// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/acpid_labels.rs

//! IPC labels for acpid's power surface, which pwrmgr calls.
//!
//! acpid runs the firmware's AML and holds the FADT's fixed register blocks
//! and the interrupts the firmware's events come on
//! (`services/acpid/README.md`), so the ACPI sleep and reset sequences run in
//! it and the power button reaches the OS through it: pwrmgr,
//! the power policy, reaches them through a SEND badged
//! [`acpid_labels::POWER_AUTHORITY`](crate::acpid_labels::POWER_AUTHORITY) (`acpid.power`). acpid checks
//! every request against [`TABLE`] and then the words the operation carries.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Enter a sleep state: write `SLP_TYP` and then `SLP_TYP | SLP_EN` to
/// `PM1a_CNT`, the `SLP_TYP` read from the state's `\_Sx_` package,
/// after `\_PTS` of the state when the tables define it and after
/// acpid disables the events it armed but the power button and clears
/// every event status. On a hardware-reduced platform, which has no
/// `PM1a_CNT`, write [`SLEEP_STATUS_WAK_STS`] to the FADT's
/// `SLEEP_STATUS_REG` when devmgr serves it, then
/// [`sleep_control_value`] to its `SLEEP_CONTROL_REG` (ACPI 6.5
/// § 4.8.3.7), after `\_PTS` as above.
///
/// Request: `data[0]` = the state, of which only [`STATE_S5`]
/// (soft-off) is served; `data[1]` = the end
/// ([`END_ORDERLY`] or [`END_ABRUPT`]). On the success path the
/// platform powers off and no reply arrives; a
/// [`super::acpid_errors::SUCCESS`] reply means the platform still runs
/// 10 s after the writes, when acpid has enabled its GPEs again, and the
/// caller decides how long to wait.
/// Replies [`super::acpid_errors::INVALID_REQUEST`] for another state or
/// end and [`super::acpid_errors::NO_DEVICE`] when the platform has neither
/// `PM1a_CNT` nor `SLEEP_CONTROL_REG`, the tables no usable `\_S5_`,
/// or no AML loaded (always on RISC-V, whose platforms power off through
/// SBI).
pub const SLEEP: u64 = 1;
/// Reset the platform: write the FADT's `RESET_VALUE` to its
/// `RESET_REG`.
///
/// Request: `data[0]` = the end
/// ([`END_ORDERLY`] or [`END_ABRUPT`]). On the success path the machine
/// resets and no reply arrives; a [`super::acpid_errors::SUCCESS`]
/// reply means the write returned and the platform still runs. Replies
/// [`super::acpid_errors::INVALID_REQUEST`] for another end and
/// [`super::acpid_errors::NO_DEVICE`] when acpid holds no `RESET_REG`:
/// devmgr serves none, in the memory or the I/O space, or acpid cannot bind
/// its port or map its page (always on RISC-V).
pub const RESET: u64 = 2;
/// Wait for a power event: acpid holds the call until one is pending,
/// with no bound, then replies with every event pending.
///
/// Request: no words. Reply
/// ([`super::acpid_errors::SUCCESS`]): `data[0]` = the events, a mask of
/// [`EVENT_POWER_BUTTON`]. An event is consumed by the reply that
/// delivers it; one whose reply cannot be delivered (the caller died) is
/// kept for the next `WAIT_EVENT`. A press of the fixed button that acpid had
/// not delivered when it died stays latched in the hardware and is delivered
/// by the restarted acpid, unless its status was cleared first: by a [`SLEEP`]
/// that returned, by a [`SLEEP_PREPARE`], which takes the press it finds and
/// keeps it in acpid's memory alone once it is refused for it, or by a
/// [`SLEEP_LEFT`] after a wake; a press of a control-method button is lost with
/// the acpid whose method reported it, and one signalled by an edge while no
/// acpid runs can be lost too.
/// One caller waits at a time: a `WAIT_EVENT` that arrives while
/// another waits takes its place, and the earlier one is replied
/// [`super::acpid_errors::SUPERSEDED`]. Replies
/// [`super::acpid_errors::NO_DEVICE`] when acpid has no event to wait
/// for: no fixed power button that the FADT declares and whose SCI and `PM1a`
/// event block devmgr served, and no control-method button (`PNP0C0C`) that a
/// Generic Event Device's line acpid took, or a GPE it handles, can report.
pub const WAIT_EVENT: u64 = 3;

/// Hand the caller what it needs to enter a sleep state itself, with no
/// further call on acpid: a derivation of acpid's capability over the
/// register [`SLEEP`] writes, and the state's `SLP_TYPa`, read from its
/// `\_Sx_` package at this request. The caller writes
/// [`pm1_control_writes`]'s two values to `PM1a_CNT`, or
/// [`sleep_control_value`] to `SLEEP_CONTROL_REG` on a hardware-reduced
/// platform, without the `\_PTS`, the quiescing of the events and the
/// clearing of `WAK_STS` that [`SLEEP`] runs first: pwrmgr's power-off on
/// the death of a core service, which may call no service
/// (`docs/supervision.md` § Core Set and System Death).
///
/// Request: `data[0]` = the state, of which only [`STATE_S5`] is
/// served. Reply ([`super::acpid_errors::SUCCESS`]):
/// `caps[0]` = the capability, derived from acpid's on every call: a
/// `Use`-only `IoPort` over the `PM1a_CNT` block or over
/// `SLEEP_CONTROL_REG`'s port, or an `Mmio` with `RIGHTS_MMIO_MAP` and
/// `RIGHTS_MMIO_WRITE` over the page that holds `SLEEP_CONTROL_REG`;
/// `data[0]` = the register's port, the block's first one for
/// `PM1a_CNT`, or its physical address; `data[1]` = the state's
/// `SLP_TYPa`, at most [`SLP_TYP_MAX`]; `data[2]` = which register,
/// [`SLEEP_REGISTER_PM1A_CNT`], [`SLEEP_REGISTER_CONTROL_IO`] or
/// [`SLEEP_REGISTER_CONTROL_MEMORY`]. Replies
/// [`super::acpid_errors::INVALID_REQUEST`] for another state, and
/// [`super::acpid_errors::NO_DEVICE`] when [`SLEEP`] would, or when the
/// derivation fails.
pub const QUERY_SLEEP: u64 = 4;

/// Prepare the platform for the kernel's sleep call (`SYS_SYSTEM_SLEEP`), once
/// the devices are asleep: run `\_PTS` of S3, arm the wake events, and take
/// what the event interrupts still had. From the `SUCCESS` on acpid neither
/// clears an event's status nor acknowledges an event interrupt until
/// [`SLEEP_DONE`] (docs/power-management.md § An event that arrives before the
/// sleep).
///
/// Request: `data[0]` = the wake sources the drivers set, as
/// [`devmgr_labels::SLEEP_STEP`](crate::devmgr_labels::SLEEP_STEP) states them.
/// Reply ([`super::acpid_errors::SUCCESS`]): `data[0]` = the wake sources
/// armed, a mask of [`ARMED_POWER_BUTTON`] and [`ARMED_DEVICE_EVENT`];
/// `data[1]` = the call's operand, 0 on RISC-V. Replies
/// [`super::acpid_errors::EVENT_PENDING`] when an event has arrived that was
/// not delivered, or not finished with,
/// [`super::acpid_errors::ALARM_NOT_ARMED`] when the sources name the clock's
/// alarm, which needs the fixed RTC event, and acpid holds no fixed event, and
/// [`super::acpid_errors::NO_DEVICE`] when the tables describe no S3 (never
/// on RISC-V, where the firmware's SBI decides); nothing is then armed or held.
pub const SLEEP_PREPARE: u64 = 5;
/// The kernel's sleep call has returned, after a wake or without a sleep:
/// return the hardware to ACPI mode, clear the wake status and the button's,
/// and run `\_WAK`. The event interrupts stay unacknowledged. Does nothing
/// without a [`SLEEP_PREPARE`] before it.
///
/// Request: `data[0]` = 1 after a wake, 0 when the machine did not sleep, which
/// clears no status, since an event that ended the attempt is still to be
/// handled. Replies [`super::acpid_errors::SUCCESS`].
pub const SLEEP_LEFT: u64 = 6;
/// The devices are back: handle and acknowledge the event interrupts again,
/// those that came since [`SLEEP_PREPARE`] first. Replied to once they are
/// acknowledged. Does nothing without a [`SLEEP_PREPARE`] before it, so a
/// restarted pwrmgr sends it at its start.
///
/// Request: no words. Replies [`super::acpid_errors::SUCCESS`].
pub const SLEEP_DONE: u64 = 7;

/// [`SLEEP_PREPARE`]'s armed source: a power button, fixed or control-method.
pub const ARMED_POWER_BUTTON: u64 = 1;
/// [`SLEEP_PREPARE`]'s armed source: an event a device's `_PRW` names, or a
/// wake-capable interrupt of a Generic Event Device.
pub const ARMED_DEVICE_EVENT: u64 = 2;

/// [`QUERY_SLEEP`]'s register: `PM1a_CNT`, a 16-bit I/O-port register.
pub const SLEEP_REGISTER_PM1A_CNT: u64 = 0;
/// [`QUERY_SLEEP`]'s register: `SLEEP_CONTROL_REG`, an 8-bit register in
/// the I/O space.
pub const SLEEP_REGISTER_CONTROL_IO: u64 = 1;
/// [`QUERY_SLEEP`]'s register: `SLEEP_CONTROL_REG`, an 8-bit register in
/// the memory space.
pub const SLEEP_REGISTER_CONTROL_MEMORY: u64 = 2;

/// [`SLEEP`]'s and [`QUERY_SLEEP`]'s state argument for S5, soft-off.
pub const STATE_S5: u64 = 5;

/// [`SLEEP`]'s and [`RESET`]'s end: the power-off or reset is
/// not an orderly end of the system (pwrmgr's ordinary shutdown after a
/// core service died). acpid's wait for logd before its writes is a plain
/// flush barrier (`super::log_flush::Flush::Barrier`).
pub const END_ABRUPT: u64 = 0;
/// [`SLEEP`]'s and [`RESET`]'s end: an orderly end of the
/// system, one an operator or a client asked for. acpid's wait for logd
/// before its writes asks for the orderly end
/// (`super::log_flush::Flush::OrderlyEnd`), so logd clears its persistent
/// store and the next boot shows no previous boot.
pub const END_ORDERLY: u64 = 1;

/// `PM1_CNT` bit 13, `SLP_EN`: the write that sets it enters the state
/// `SLP_TYP` names.
pub const SLP_EN: u16 = 1 << 13;

/// The position of `PM1_CNT`'s three-bit `SLP_TYP` field (bits 12:10).
const SLP_TYP_SHIFT: u16 = 10;

/// The largest `SLP_TYP`, the field being three bits wide.
pub const SLP_TYP_MAX: u64 = 7;

/// The two values written to `PM1a_CNT`, which reads `current`, to enter
/// the state of `SLP_TYPa` `slp_typ`: `SLP_TYP` with
/// `SLP_EN` clear, then with it set, every other bit kept. `slp_typ` is at
/// most [`SLP_TYP_MAX`]; higher bits are dropped. acpid's [`SLEEP`] and
/// the holder of a [`QUERY_SLEEP`] answer both write them.
#[must_use]
pub const fn pm1_control_writes(current: u16, slp_typ: u16) -> [u16; 2]
{
    let field = 0b111 << SLP_TYP_SHIFT;
    let typed = (current & !(field | SLP_EN)) | ((slp_typ << SLP_TYP_SHIFT) & field);
    [typed, typed | SLP_EN]
}

/// `SLEEP_CONTROL_REG` bit 5, `SLP_EN` (ACPI 6.5 § 4.8.3.7): the write
/// that sets it enters the state the register's `SLP_TYPx` field names.
pub const SLEEP_CONTROL_SLP_EN: u8 = 1 << 5;

/// The position of `SLEEP_CONTROL_REG`'s three-bit `SLP_TYPx` field
/// (bits 4:2).
const SLEEP_CONTROL_TYP_SHIFT: u16 = 2;

/// `SLEEP_STATUS_REG` bit 7, `WAK_STS`: set by the platform on a wake
/// event, cleared by writing 1.
pub const SLEEP_STATUS_WAK_STS: u8 = 1 << 7;

/// The one value written to `SLEEP_CONTROL_REG` to enter the state of
/// `SLP_TYPa` `slp_typ`: `SLP_TYPx` and `SLP_EN` together, the
/// reserved bits 0, 1, 6 and 7 clear. `slp_typ` is at most
/// [`SLP_TYP_MAX`]; higher bits are dropped. acpid's [`SLEEP`] and the
/// holder of a [`QUERY_SLEEP`] answer both write it.
#[must_use]
pub const fn sleep_control_value(slp_typ: u16) -> u8
{
    let field = 0b111 << SLEEP_CONTROL_TYP_SHIFT;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the field is bits 4:2, so the masked value fits a byte"
    )]
    let typed = ((slp_typ << SLEEP_CONTROL_TYP_SHIFT) & field) as u8;
    typed | SLEEP_CONTROL_SLP_EN
}

/// [`WAIT_EVENT`]'s event bit: the power button was pressed, the fixed one
/// (`PWRBTN_STS`) or a control-method one (`Notify` value 0x80).
pub const EVENT_POWER_BUTTON: u64 = 1;

/// Right of a client badge on acpid's service endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern), which svcmgr mints
/// on the recipe's `acpid.power` entry. Every label needs it ([`TABLE`]).
pub const POWER_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on acpid's service endpoint may carry:
/// [`POWER_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = POWER_AUTHORITY;

/// The operations of acpid's service endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`SLEEP`].
    Sleep,
    /// [`RESET`].
    Reset,
    /// [`WAIT_EVENT`].
    WaitEvent,
    /// [`QUERY_SLEEP`].
    QuerySleep,
    /// [`SLEEP_PREPARE`].
    SleepPrepare,
    /// [`SLEEP_LEFT`].
    SleepLeft,
    /// [`SLEEP_DONE`].
    SleepDone,
}

/// The row of a label: a client badge carrying [`POWER_AUTHORITY`], and no
/// cap.
const fn row(op: Op, opcode: u64, words: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(POWER_AUTHORITY),
        words: Count::exactly(words),
        caps: Count::exactly(0),
    }
}

/// The endpoint's gate rows.
const ROWS: [Row<Op>; 7] = [
    row(Op::Sleep, SLEEP, 2),
    row(Op::Reset, RESET, 1),
    row(Op::WaitEvent, WAIT_EVENT, 0),
    row(Op::QuerySleep, QUERY_SLEEP, 1),
    row(Op::SleepPrepare, SLEEP_PREPARE, 1),
    row(Op::SleepLeft, SLEEP_LEFT, 1),
    row(Op::SleepDone, SLEEP_DONE, 0),
];

/// The table acpid checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label acpid serves.
pub const LABELS: [u64; 7] = [
    SLEEP,
    RESET,
    WAIT_EVENT,
    QUERY_SLEEP,
    SLEEP_PREPARE,
    SLEEP_LEFT,
    SLEEP_DONE,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "an acpid label has no row, or a row no label"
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

    // Defect caught: a row that serves a label without its right, on another
    // kind or on the un-badged 0, or with other words than its handler reads.
    #[test]
    fn each_label_is_admitted_on_its_right_with_its_words_alone()
    {
        let holder = Badge::new(Kind::CLIENT, POWER_AUTHORITY, 1).unwrap().raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let without = Badge::new(
            Kind::CLIENT,
            Rights::from_raw(Rights::first::<12>().raw() & !POWER_AUTHORITY.raw()).unwrap(),
            1,
        )
        .unwrap()
        .raw();
        for (label, words) in [
            (SLEEP, 2),
            (RESET, 1),
            (WAIT_EVENT, 0),
            (QUERY_SLEEP, 1),
            (SLEEP_PREPARE, 1),
            (SLEEP_LEFT, 1),
            (SLEEP_DONE, 0),
        ]
        {
            for sent in 0..=3
            {
                let refusal = (sent != words).then_some(Refusal::WordCount);
                assert_eq!(
                    TABLE.admit(label, holder, sent, 0).err(),
                    refusal,
                    "label {label}, {sent} words"
                );
            }
            assert_eq!(TABLE.admit(label, holder, words, 1), Err(Refusal::CapCount));
            assert_eq!(
                TABLE.admit(label, other_kind, words, 0),
                Err(Refusal::WrongKind)
            );
            for badge in [without, 0]
            {
                assert_eq!(
                    TABLE.admit(label, badge, words, 0),
                    Err(Refusal::MissingRight)
                );
            }
        }
        assert_eq!(TABLE.admit(0x77, holder, 0, 0), Err(Refusal::UnknownLabel));
    }

    // Defect caught: a write that loses SCI_EN or another bit, keeps a stale
    // SLP_TYP or SLP_EN, or lets an oversized type spill out of its field.
    #[test]
    fn pm1_writes_set_slp_typ_then_slp_en_and_keep_the_other_bits()
    {
        // SCI_EN (bit 0) and a stale SLP_TYP and SLP_EN.
        assert_eq!(pm1_control_writes(0x3C01, 0), [0x0001, 0x2001]);
        assert_eq!(pm1_control_writes(0x0001, 5), [0x1401, 0x3401]);
        assert_eq!(pm1_control_writes(0x0000, 7), [0x1C00, 0x3C00]);
        // A value past the field is cut to it.
        assert_eq!(pm1_control_writes(0x0000, 0xF), [0x1C00, 0x3C00]);
    }

    // Defect caught: SLP_TYPx at the wrong bits, SLP_EN missing, or an
    // oversized type spilling into SLP_EN or the reserved bits.
    #[test]
    fn sleep_control_value_is_slp_typ_in_bits_4_to_2_with_slp_en()
    {
        assert_eq!(sleep_control_value(0), 0x20);
        assert_eq!(sleep_control_value(5), 0x34);
        assert_eq!(sleep_control_value(7), 0x3C);
        // A value past the field is cut to it.
        assert_eq!(sleep_control_value(0xF), 0x3C);
        assert_eq!(sleep_control_value(0xFFFF), 0x3C);
        assert_eq!(SLEEP_STATUS_WAK_STS, 0x80);
    }
}
