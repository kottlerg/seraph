// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/test_fault_labels.rs

//! The `test-fault` fixture driver's service labels and roles
//! (services/drivers/test-fault/README.md).
//!
//! devmgr binds the fixture to QEMU's `pci-testdev` functions (PCI `1b36:0005`)
//! only through [`devmgr_labels::BIND_DRIVERS`](crate::devmgr_labels::BIND_DRIVERS), since it is installed outside
//! `/system/services/drivers/`. Each instance takes its role from the resource list
//! devmgr delivers it: a function with no BAR 2 serves; one whose BAR 2 is
//! [`HANG_BAR_BYTES`] long holds [`HOLD_BYTES`], leaves devmgr's settle a wake
//! whose call has expired ([`CALL_LAPSED`]), and never reports ready; one
//! whose BAR 2 is [`ORPHAN_BAR_BYTES`] long holds [`HOLD_BYTES`] and fails its
//! bootstrap's terminal round, so devmgr destroys it mid-bootstrap; one whose
//! BAR 2 is [`DIE_BAR_BYTES`] long exits before its next bootstrap request, so
//! devmgr abandons the bind while it waits for that request. A serving
//! instance answers [`FAULT_PING`] with `SUCCESS`, [`FAULT_EXIT`] with `SUCCESS`
//! before it receives nothing more and exits once [`FAULT_EXIT_DELAY_MS`] has
//! passed, and [`FAULT_WORKER`] with `SUCCESS` before it receives nothing more
//! and a thread of its own faults once that delay has passed, so a call sent on
//! the endpoint after either reply stays queued until devmgr withdraws the dead
//! fixture. The request gate admits a request by [`TABLE`], which asks a
//! client badge and no right, and refuses any other with
//! [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::Kind;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Length of the BAR 2 (QEMU `membar=4K`) of a function whose fixture
/// holds [`HOLD_BYTES`] and never reports ready.
pub const HANG_BAR_BYTES: u64 = 4 << 10;
/// The line that fixture logs once a call it made on its settle batch's driver
/// endpoint has expired with devmgr woken by it and kept from receiving it.
pub const CALL_LAPSED: &str = "a call to devmgr expired before its receive";
/// Length of the BAR 2 (QEMU `membar=8K`) of a function whose fixture
/// holds [`HOLD_BYTES`] and fails its bootstrap's terminal round.
pub const ORPHAN_BAR_BYTES: u64 = 8 << 10;
/// Length of the BAR 2 (QEMU `membar=16K`) of a function whose fixture
/// exits once that BAR's round arrives, before its next bootstrap request.
pub const DIE_BAR_BYTES: u64 = 16 << 10;
/// Bytes a hanging or orphaned fixture holds until devmgr destroys it, so
/// a harness sees the destruction as their return to memmgr's free pool
/// (4 MiB, well above the pool's incidental movement in a test boot).
pub const HOLD_BYTES: usize = 4 << 20;
/// Reply `SUCCESS`.
pub const FAULT_PING: u64 = 1;
/// Reply `SUCCESS`, then exit after [`FAULT_EXIT_DELAY_MS`] without
/// receiving again.
pub const FAULT_EXIT: u64 = 2;
/// Reply `SUCCESS`, then receive nothing more and start a thread that
/// takes a terminal fault after [`FAULT_EXIT_DELAY_MS`], while the main
/// thread lives on: the death of a driver whose worker thread faults.
pub const FAULT_WORKER: u64 = 3;
/// How long the fixture waits between its `FAULT_EXIT` reply and its
/// exit, so the caller's next call is queued before the fixture dies.
pub const FAULT_EXIT_DELAY_MS: u64 = 200;

/// The operations of the test-fault protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`FAULT_PING`].
    Ping,
    /// [`FAULT_EXIT`].
    Exit,
    /// [`FAULT_WORKER`].
    Worker,
}

/// A row of the test-fault protocol: `op` on the whole label `opcode`, from a client
/// badge, with no data word and no capability.
const fn row(op: Op, opcode: u64) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Nothing,
        words: Count::exactly(0),
        caps: Count::exactly(0),
    }
}

/// The endpoint's gate rows.
const ROWS: [Row<Op>; 3] = [
    row(Op::Ping, FAULT_PING),
    row(Op::Exit, FAULT_EXIT),
    row(Op::Worker, FAULT_WORKER),
];

/// The table the fixture checks every request on its service endpoint
/// against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label the fixture's service endpoint serves.
pub const LABELS: [u64; 3] = [FAULT_PING, FAULT_EXIT, FAULT_WORKER];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a test-fault label has no row, or a row no label"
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
    use crate::badge::{Badge, Rights};
    use crate::gate::Refusal;

    // Defect caught: a label admitted with a word or a cap, which the fixture
    // reads nowhere and never deletes, or on a badge its class does not mint.
    #[test]
    fn each_label_is_admitted_from_a_client_with_no_word_or_cap()
    {
        let client = crate::devmgr_labels::driver_badge(Rights::NONE);
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        for row in &ROWS
        {
            let decide = |badge, words, caps| {
                TABLE
                    .admit(row.opcode, badge, words, caps)
                    .map(|admitted| admitted.op)
            };
            assert_eq!(decide(client, 0, 0), Ok(row.op));
            assert_eq!(decide(other_kind, 0, 0), Err(Refusal::WrongKind));
            assert_eq!(decide(client, 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(client, 0, 1), Err(Refusal::CapCount));
        }
        assert_eq!(TABLE.admit(0, client, 0, 0), Err(Refusal::UnknownLabel));
    }
}
