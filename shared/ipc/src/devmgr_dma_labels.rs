// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/devmgr_dma_labels.rs

//! IPC labels for devmgr's DMA endpoint: the DMA-authorising capability of a
//! DMA-capable driver.
//!
//! devmgr gives each driver of a DMA-capable device a SEND on its DMA
//! endpoint badged with the device's badge, and serves it on a thread of its
//! own. A driver programs its device only with the device addresses
//! [`DMA_MAP`] returns, never with a physical address: devmgr chooses the
//! address, an IOVA in the device's IOMMU domain when an IOMMU confines the
//! device and the frames' physical address when none does. devmgr checks
//! every request against [`TABLE`] before it acts on it. Specified in
//! `docs/device-management.md` § DMA Authorisation.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::devmgr_labels::DEVICE;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Make the frames of a Memory cap reachable by the caller's device.
///
/// Request: `data[0]` = the access the device needs, a nonzero
/// combination of [`ACCESS_DEVICE_READ`] and [`ACCESS_DEVICE_WRITE`];
/// `caps[0]` = a Memory cap over the frames, which the request moves to
/// devmgr: a driver sends a derivation of its own cap and keeps the
/// original. The cap must carry `MAP` rights, and `MAP|WRITE` when the
/// device writes. The whole cap is made reachable. devmgr keeps the cap
/// while the mapping stands, holds its frames by a read-only mapping of
/// the whole region in its hold space, and unmaps the hold and deletes
/// the cap at the mapping's [`DMA_UNMAP`], at the device's withdrawal,
/// or at once when it refuses the request. Reply: label `SUCCESS` with
/// `data[0]` = the device address of the cap's first byte, the cap's
/// frames lying contiguous from it; or an error code. A reply the caller
/// cannot take undoes the mapping.
pub const DMA_MAP: u64 = 1;
/// Withdraw a mapping [`DMA_MAP`] made: the device can no longer reach
/// its frames through it.
///
/// Request: `data[0]` = the device address a `DMA_MAP` of this device
/// returned. Reply: empty body, label `SUCCESS`,
/// `devmgr_dma_errors::NO_MAPPING` (no mapping of the device at that
/// address), `devmgr_dma_errors::UNAUTHORIZED` (the device is withdrawn
/// or was never given DMA), or `devmgr_dma_errors::IOMMU_FAILED` (the IOMMU
/// driver that confines the device did not remove the mapping, which
/// stays standing).
pub const DMA_UNMAP: u64 = 2;
/// Report the DMA translation faults devmgr has taken for the caller's
/// device; an interrupt-remapping fault is logged only.
///
/// devmgr first takes the faults the IOMMU driver has recorded
/// (`iommu_labels::TAKE_FAULTS`) and logs each, as it does periodically.
/// Request: no words. Reply: label `SUCCESS` with
/// `data[0]` = [`DMA_CONFINED`] when an IOMMU confines the device and 0
/// when none does; `data[1]` = the faults devmgr has taken for the device
/// since its DMA grant, 0 for an unconfined device; `data[2]` = the IOVA of the
/// latest, page aligned, 0 with none. Or `devmgr_dma_errors::UNAUTHORIZED`
/// (the device is withdrawn or was never given DMA).
pub const DMA_FAULTS: u64 = 3;
/// [`DMA_FAULTS`] reply word: an IOMMU confines the device.
pub const DMA_CONFINED: u64 = 1;
/// [`DMA_MAP`] access bit: the device reads the frames.
pub const ACCESS_DEVICE_READ: u64 = 1 << 0;
/// [`DMA_MAP`] access bit: the device writes the frames.
pub const ACCESS_DEVICE_WRITE: u64 = 1 << 1;
/// Every [`DMA_MAP`] access bit.
pub const ACCESS_MASK: u64 = ACCESS_DEVICE_READ | ACCESS_DEVICE_WRITE;

/// The operations of devmgr's DMA endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`DMA_MAP`].
    Map,
    /// [`DMA_UNMAP`].
    Unmap,
    /// [`DMA_FAULTS`].
    Faults,
}

/// The row of a label: a device badge, whose kind has no right.
const fn row(op: Op, opcode: u64, words: u8, caps: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: DEVICE,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps: Count::exactly(caps),
    }
}

/// The endpoint's gate rows.
const ROWS: [Row<Op>; 3] = [
    row(Op::Map, DMA_MAP, 1, 1),
    row(Op::Unmap, DMA_UNMAP, 1, 0),
    row(Op::Faults, DMA_FAULTS, 0, 0),
];

/// The table devmgr's DMA endpoint checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label the DMA endpoint serves.
pub const LABELS: [u64; 3] = [DMA_MAP, DMA_UNMAP, DMA_FAULTS];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a DMA label has no row, or a row no label"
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
    use crate::badge::{Badge, Kind, Rights};
    use crate::devmgr_labels::{CLASS, device_badge};
    use crate::gate::Refusal;

    // Defect caught: a row that admits a `DMA_MAP` with no cap or a second
    // one, a request short of the word its handler reads, or a badge that
    // names no device: a client's, a class's, or the un-badged 0.
    #[test]
    fn each_label_is_admitted_on_a_device_badge_with_its_words_and_caps_alone()
    {
        let device = device_badge::encode(3).unwrap();
        for (label, words, caps) in [(DMA_MAP, 1, 1), (DMA_UNMAP, 1, 0), (DMA_FAULTS, 0, 0)]
        {
            for sent_words in 0..=2
            {
                for sent_caps in 0..=2
                {
                    let refusal = if sent_words != words
                    {
                        Some(Refusal::WordCount)
                    }
                    else if sent_caps != caps
                    {
                        Some(Refusal::CapCount)
                    }
                    else
                    {
                        None
                    };
                    assert_eq!(
                        TABLE.admit(label, device, sent_words, sent_caps).err(),
                        refusal,
                        "label {label}, {sent_words} words, {sent_caps} caps"
                    );
                }
            }
            for kind in [Kind::CLIENT, CLASS]
            {
                let other = Badge::new(kind, Rights::NONE, 3).unwrap().raw();
                assert_eq!(
                    TABLE.admit(label, other, words, caps),
                    Err(Refusal::WrongKind)
                );
            }
            assert_eq!(TABLE.admit(label, 0, words, caps), Err(Refusal::WrongKind));
        }
        assert_eq!(TABLE.admit(99, device, 0, 0), Err(Refusal::UnknownLabel));
    }
}
