// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/restart_probe_labels.rs

//! The service labels of the `crasher` fixture's `worker-fault` role, and of
//! its `boot-fault` role once an instance lives through its bootstrap
//! (services/fixtures/service-modes/README.md#crasher), through which svctest checks that svcmgr
//! restarts a supervised service whose worker thread faults, and one whose
//! instance died before its bootstrap request.
//!
//! The fixture serves them on the endpoint of the name its recipe provides:
//! [`NAME`] for `worker-fault`, `crasher.boot` for `boot-fault`, on any client
//! badge. Every request carries no data. Its request gate admits a request by
//! [`TABLE`] and refuses any other with [`crate::gate::REQUEST_REFUSED`],
//! deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::Kind;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// The name the `worker-fault` recipe provides
/// (`rootfs/system/config/svcmgr/tests/crasher-worker.svc`).
pub const NAME: &[u8] = b"crasher.worker";
/// Reply `SUCCESS` with data word 0 the instance's nonce: a random value
/// the process draws once at startup, so a caller tells two instances
/// apart.
pub const PROBE_INSTANCE: u64 = 1;
/// Reply `SUCCESS`, then receive nothing more and start a thread that
/// takes a terminal fault after [`FAULT_DELAY_MS`] while the main thread
/// lives on.
pub const PROBE_FAULT_WORKER: u64 = 2;
/// How long the fixture's worker thread waits before it faults, so the
/// caller's next call is queued before the fixture dies.
pub const FAULT_DELAY_MS: u64 = 200;
/// The reply label of a handled request.
pub const SUCCESS: u64 = 0;

/// The operations of the fixture's endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`PROBE_INSTANCE`].
    ProbeInstance,
    /// [`PROBE_FAULT_WORKER`].
    FaultWorker,
}

/// The row of one label: any client badge, no data word and no capability.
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
const ROWS: [Row<Op>; 2] = [
    row(Op::ProbeInstance, PROBE_INSTANCE),
    row(Op::FaultWorker, PROBE_FAULT_WORKER),
];

/// The table the fixture's endpoint checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label the fixture's endpoint serves.
pub const LABELS: [u64; 2] = [PROBE_INSTANCE, PROBE_FAULT_WORKER];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a restart probe label has no row, or a row no label"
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
    use crate::gate::Refusal;

    // Defect caught: a request with a word or a capability its handler does
    // not read, or on a badge of another kind, served.
    #[test]
    fn each_label_is_admitted_alone_on_a_client_badge()
    {
        for label in LABELS
        {
            let decide = |badge, words, caps| TABLE.admit(label, badge, words, caps).map(|_| ());
            assert_eq!(decide(0, 0, 0), Ok(()), "label {label}");
            assert_eq!(decide(1 << 60, 0, 0), Err(Refusal::WrongKind));
            assert_eq!(decide(0, 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(0, 0, 1), Err(Refusal::CapCount));
        }
    }
}
