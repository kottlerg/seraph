// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/test_dma_labels.rs

//! The `test-dma` fixture driver's service label
//! (services/drivers/test-dma/README.md).
//!
//! The fixture drives QEMU's `edu` device, whose DMA engine copies between
//! a 4 KiB buffer inside the device and a device address the driver
//! programs. A harness reaches it through the `test-dma` class
//! (`devmgr_labels::QUERY_DEVICE`). The fixture's request gate admits a
//! request by [`TABLE`], which asks a client badge and no right, and refuses
//! any other with [`crate::gate::REQUEST_REFUSED`], deleting its
//! capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::Kind;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Run the DMA probe: map one page of the driver's memory for the
/// device (`devmgr_dma_labels::DMA_MAP`), copy a pattern from it into
/// the device's buffer and back to the page's second half, unmap the
/// page (`DMA_UNMAP`), and copy the buffer to the page's second half once
/// more at the withdrawn device address. Request: no data. Reply:
/// `SUCCESS` with `data[0]` = [`PROBE_PASSED`] when the mapped copies
/// arrived, [`PROBE_SKIPPED`] when the device address lies past the
/// device's 28-bit DMA reach (no IOMMU, and the page above 256 MiB), or
/// [`PROBE_FAILED`] when a mapped copy did not arrive or the device did
/// not complete a transfer; `data[1]` = whether the copy after the unmap
/// reached the page (1) or not (0); `data[2]` = the device address the
/// page was mapped at; `data[3]` = whether an IOMMU confines the device
/// (`devmgr_dma_labels::DMA_CONFINED`) or not (0); `data[4]` = the IOMMU
/// faults devmgr has taken for the device and `data[5]` the IOVA of the
/// latest (`devmgr_dma_labels::DMA_FAULTS`), which, for a confined
/// device, the fixture asks for until the copy after the unmap is
/// counted, within [`FAULT_WAIT_MS`]; `data[6]` = the faults it counted
/// before that copy, so the copy's fault is counted when `data[4]` is
/// greater. Any other reply label is a setup failure.
pub const DMA_PROBE: u64 = 1;
/// How long a confined fixture asks for its faults before it replies
/// with the count it has: past devmgr's take of the IOMMU driver's
/// recorded faults, which a `DMA_FAULTS` request makes itself.
pub const FAULT_WAIT_MS: u64 = 3000;
/// [`DMA_PROBE`] outcome: the mapped copies arrived.
pub const PROBE_PASSED: u64 = 0;
/// [`DMA_PROBE`] outcome: a mapped copy did not arrive, or the device did
/// not complete a transfer within the driver's bound.
pub const PROBE_FAILED: u64 = 1;
/// [`DMA_PROBE`] outcome: the device address lies past the device's DMA
/// reach, so no transfer was made.
pub const PROBE_SKIPPED: u64 = 2;
/// Run the interrupt probe: have the device raise its interrupt (the
/// `edu` interrupt-raise register), wait for it on the notification the
/// fixture bound its `Interrupt` resource to, for at most
/// [`INTERRUPT_WAIT_MS`], then acknowledge it at the device and with
/// `SYS_IRQ_ACK`. Request: no data. Reply: `SUCCESS` with `data[0]` =
/// whether the interrupt reached the notification (1) or not (0), and
/// `data[1]` = the kind of interrupt devmgr gave the fixture, a
/// `driver_binding::resources::InterruptKind` value, or 0 for none. Any
/// other reply label is a setup failure.
pub const INTERRUPT_PROBE: u64 = 2;
/// How long the [`INTERRUPT_PROBE`] waits for the interrupt it raised.
pub const INTERRUPT_WAIT_MS: u64 = 2000;
/// Run the interrupt churn: while a thread of the fixture has the device
/// raise its interrupt in a loop, delete the bound `Interrupt` cap (case
/// [`CHURN_BOUND_CAP`]), then the bound notification's last cap and the
/// binding's cap (case [`CHURN_NOTIFICATION`]); after each case, bind a
/// copy of the interrupt, derived before the case, to a new notification
/// and run the [`INTERRUPT_PROBE`] through it, which the binding left
/// after the churn then serves. Request: no data. Reply: `SUCCESS` with
/// `data[0]` = the cases whose next binding received the device's
/// interrupt, one bit each, `data[1]` = the kind of interrupt held (as
/// for [`INTERRUPT_PROBE`]), and `data[2]` = the raises the loop made.
/// Any other reply label is a setup failure.
pub const INTERRUPT_CHURN: u64 = 3;
/// [`INTERRUPT_CHURN`] case bit: the bound `Interrupt` cap deleted.
pub const CHURN_BOUND_CAP: u64 = 1 << 0;
/// [`INTERRUPT_CHURN`] case bit: the bound notification's last cap
/// deleted, then the binding's cap.
pub const CHURN_NOTIFICATION: u64 = 1 << 1;
/// Reply `SUCCESS`, have the device raise its interrupt and leave it
/// raised, and exit after [`EXIT_DELAY_MS`] without receiving again, so
/// devmgr releases the device and frees its message-signaled target.
/// Request: no data. No fixture serves the class for the rest of the
/// boot.
pub const FIXTURE_EXIT: u64 = 4;
/// How long the fixture waits between its [`FIXTURE_EXIT`] reply and its
/// exit.
pub const EXIT_DELAY_MS: u64 = 100;
/// Run the forged-message probe, when an IOMMU confines the device and
/// the fixture holds an MSI vector: have the device's DMA engine write
/// the fixture's own message (`SYS_CAP_INFO`'s
/// `CAP_INFO_IRQ_MSG_ADDRESS` and `CAP_INFO_IRQ_MSG_DATA`) to its own
/// address and wait for it on the fixture's notification for at most
/// [`INTERRUPT_WAIT_MS`], then write the same data to a forged message
/// address the device's targets do not allow and wait as long again. On
/// riscv64 the forged address is the interrupt file page beside the
/// target's (the paired hart's file, its own address with bit 12
/// flipped), and the fixture then asks for its faults as [`DMA_PROBE`]
/// does, until one more names that page. On `x86_64` it is a remappable
/// message naming handle `0xFFFF`, which no remapping table holds, made
/// only when the fixture's own message is remappable; QEMU records no
/// requester for a fault the DMA engine's write raises, so devmgr
/// cannot count it for the device, and no fault is asked for. Request:
/// no data. Reply: `SUCCESS` with `data[0]` = whether an IOMMU confines
/// the device (`devmgr_dma_labels::DMA_CONFINED`) or not (0); `data[1]`
/// = whether the forged write was made (1) or not (0: the device is not
/// confined, the fixture holds no MSI vector, or on `x86_64` its message
/// is not remappable); `data[2]` = whether the device's write of the
/// fixture's own message reached the notification (1) or not (0);
/// `data[3]` = whether the forged write reached it (1) or not (0);
/// `data[4]` = the fixture's own message address, 0 when the device is
/// not confined or holds no MSI vector; `data[5]` = the forged address;
/// `data[6]` = the IOMMU faults devmgr has taken for the device,
/// `data[7]` = the IOVA of the latest and `data[8]` = the faults devmgr had
/// taken before the forged write, all three 0 when it was not made, whatever
/// devmgr has counted. Any other reply label is a setup failure.
pub const MSI_FORGE: u64 = 5;
/// Start the DMA stream: map one page of the fixture's memory for the
/// device (`devmgr_dma_labels::DMA_MAP`, as [`DMA_PROBE`] maps its page),
/// which stays mapped, and start a thread of the fixture that copies in a
/// loop through it. Each round writes a fresh pattern, derived from the
/// round number, to the page's first half, has the device copy it into its
/// buffer and back to the page's second half (as the mapped copies of the
/// [`DMA_PROBE`] do), and checks the second half; a round whose copy does
/// not arrive, or whose transfer does not complete within the driver's
/// bound, counts as failed. The reply comes once the stream started.
/// Request: no data. Reply: `SUCCESS` with `data[0]` = 1 when the stream
/// started, or 0 when the page's device address lies past the device's
/// 28-bit DMA reach (no transfer made, nothing started, the page
/// unmapped); `data[1]` = the device address of the page; `data[2]` =
/// whether an IOMMU confines the device
/// (`devmgr_dma_labels::DMA_CONFINED`) or not (0); `data[3]` = the IOMMU
/// faults devmgr has taken for the device (`devmgr_dma_labels::DMA_FAULTS`,
/// one request, no waiting). A second start while a stream runs, or any
/// setup failure, replies another label. While a stream runs the fixture
/// refuses [`DMA_PROBE`], [`INTERRUPT_PROBE`], [`INTERRUPT_CHURN`] and
/// [`MSI_FORGE`] with a label other than `SUCCESS`, so only the stream
/// thread drives the device's DMA engine.
pub const DMA_STREAM_START: u64 = 6;
/// The stream's rounds so far. Request: no data. Reply: `SUCCESS` with
/// `data[0]` = the rounds whose copy arrived and `data[1]` = the rounds
/// that failed. Another label when no stream runs.
pub const DMA_STREAM_COUNT: u64 = 7;
/// Stop the stream: wait for its thread to end its round, unmap the page
/// (`devmgr_dma_labels::DMA_UNMAP`), and reply. Request: no data. Reply:
/// `SUCCESS` with `data[0]` = the rounds whose copy arrived, `data[1]` =
/// the rounds that failed, `data[2]` = the device address of the page, and
/// `data[3]` = the IOMMU faults devmgr has taken for the device
/// (`devmgr_dma_labels::DMA_FAULTS`, one request). Another label when no
/// stream runs.
pub const DMA_STREAM_STOP: u64 = 8;
/// Hand out a copy of the `SEND|GRANT` the fixture holds on devmgr's DMA
/// endpoint (`devmgr_dma_labels`), badged with the fixture's device, so the
/// harness can send devmgr the requests its gate refuses. Request: no data.
/// Reply: `SUCCESS` with `caps[0]` = the copy; any other reply label is a
/// failed derivation.
pub const DMA_SEND_COPY: u64 = 9;
/// Hand out a copy of the `Interrupt` cap the fixture holds, so the harness
/// can check that it ends with the fixture's withdrawal. Request: no data.
/// Reply: `SUCCESS` with `caps[0]` = the copy; any other reply label when the
/// fixture holds no interrupt or none is derived.
pub const INTERRUPT_COPY: u64 = 10;
/// Hand out a copy of the `Mmio` cap of the device's registers the fixture
/// holds, so the harness can check that its withdrawal ends the copy and all
/// derived from it. Request: no data. Reply: `SUCCESS` with `caps[0]` = the
/// copy; any other reply label is a failed derivation.
pub const REGISTERS_COPY: u64 = 11;

/// The operations of the test-dma protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`DMA_PROBE`].
    Probe,
    /// [`INTERRUPT_PROBE`].
    InterruptProbe,
    /// [`INTERRUPT_CHURN`].
    InterruptChurn,
    /// [`FIXTURE_EXIT`].
    Exit,
    /// [`MSI_FORGE`].
    MsiForge,
    /// [`DMA_STREAM_START`].
    StreamStart,
    /// [`DMA_STREAM_COUNT`].
    StreamCount,
    /// [`DMA_STREAM_STOP`].
    StreamStop,
    /// [`DMA_SEND_COPY`].
    SendCopy,
    /// [`INTERRUPT_COPY`].
    InterruptCopy,
    /// [`REGISTERS_COPY`].
    RegistersCopy,
}

/// A row of the test-dma protocol: `op` on the whole label `opcode`, from a client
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
const ROWS: [Row<Op>; 11] = [
    row(Op::Probe, DMA_PROBE),
    row(Op::InterruptProbe, INTERRUPT_PROBE),
    row(Op::InterruptChurn, INTERRUPT_CHURN),
    row(Op::Exit, FIXTURE_EXIT),
    row(Op::MsiForge, MSI_FORGE),
    row(Op::StreamStart, DMA_STREAM_START),
    row(Op::StreamCount, DMA_STREAM_COUNT),
    row(Op::StreamStop, DMA_STREAM_STOP),
    row(Op::SendCopy, DMA_SEND_COPY),
    row(Op::InterruptCopy, INTERRUPT_COPY),
    row(Op::RegistersCopy, REGISTERS_COPY),
];

/// The table the fixture checks every request on its service endpoint
/// against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label the fixture's service endpoint serves.
pub const LABELS: [u64; 11] = [
    DMA_PROBE,
    INTERRUPT_PROBE,
    INTERRUPT_CHURN,
    FIXTURE_EXIT,
    MSI_FORGE,
    DMA_STREAM_START,
    DMA_STREAM_COUNT,
    DMA_STREAM_STOP,
    DMA_SEND_COPY,
    INTERRUPT_COPY,
    REGISTERS_COPY,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a test-dma label has no row, or a row no label"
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
