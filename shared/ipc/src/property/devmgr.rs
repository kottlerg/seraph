// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/devmgr.rs

//! devmgr's protocols: its gate over its labels ([`devmgr_gate_holds`]), a PCI
//! function word (`PciLocation::from_word`), a `MINT_CLASS_SEND` request's
//! class name ([`class_name_of`]), and the replies a driver reads to its ready,
//! class and DMA calls ([`devmgr_replies_hold`], [`dma_replies_hold`]).

use super::{Input, block_at, client_gate_holds, wider_still_served, word_of};
use crate::badge::{Badge, Rights};
use crate::devmgr_client::{
    ClassCallError, ClassWatch, ReadyError, class_call_cap, class_call_location, class_name_of,
    decline_reply, ready_reply, watch_reply,
};
use crate::devmgr_dma_client::{DmaError, DmaFaults, faults_reply, map_reply, unmap_reply};
use crate::devmgr_labels::{MAX_CLASS_NAME_BYTES, PciLocation};
use crate::{IpcMessage, devmgr_dma_labels, devmgr_errors, devmgr_labels};

/// The checks of devmgr's protocols on `input`, its label and each data word
/// read as a PCI function word too.
pub(super) fn holds(input: &Input<'_>)
{
    let msg = input.message();
    devmgr_gate_holds(input.label(), input.badge(), input.more_rights(2));
    class_name_holds(msg, 2);
    class_name_holds(msg, usize::from(input.shape_byte(6)));
    input.gate_holds(&devmgr_dma_labels::TABLE);
    devmgr_replies_hold(msg);
    dma_replies_hold(msg);
    pci_location_holds(input.label());
    for &word in input.data()
    {
        pci_location_holds(word);
    }
}

/// [`class_name_of`] reads the class name at word `at` of `req` as a
/// name block of at most [`MAX_CLASS_NAME_BYTES`] bytes ([`block_at`]):
/// devmgr reads it at word 2 of every `MINT_CLASS_SEND` request.
pub(crate) fn class_name_holds(req: &IpcMessage, at: usize)
{
    let expected = block_at(req, at, MAX_CLASS_NAME_BYTES);
    let got = class_name_of(req, at);
    assert_eq!(
        got.map(<[u8]>::len),
        expected.map(<[u8]>::len),
        "a class name's length was misread"
    );
    if let (Some(got), Some(expected)) = (got, expected)
    {
        assert!(
            core::ptr::eq(got, expected),
            "a class name's bytes were misplaced"
        );
    }
}

/// [`devmgr_labels::served_on`] serves each client label of the registry
/// as [`client_gate_holds`] says, and each class label on a badge of the
/// class kind whose rights are within [`devmgr_labels::CLASS_RIGHTS`] and whose identity is a slot below
/// [`devmgr_labels::class_badge::MAX_SLOTS`], a class badge with more rights
/// within those still served; no label on the device kind
/// (`services/devmgr/docs/responsibilities.md`).
pub(crate) fn devmgr_gate_holds(opcode: u64, raw: u64, more: u16)
{
    use devmgr_labels as d;
    let class_labels = [
        d::QUERY_DEVICE,
        d::WATCH_CLASS,
        d::DECLINE_RESTART,
        d::QUERY_DEVICE_LOCATION,
    ];
    if !class_labels.contains(&opcode)
    {
        client_gate_holds(
            d::served_on,
            &[
                (
                    &[d::QUERY_ACPI_TABLE, d::QUERY_HOST_BRIDGE],
                    d::REGISTRY_QUERY_AUTHORITY,
                ),
                (&[d::SET_DRIVERS_DIR], d::DRIVERS_DIR_AUTHORITY),
                (&[d::QUERY_SHUTDOWN_DEVICE], d::SHUTDOWN_DEVICE_AUTHORITY),
                (&[d::BIND_DRIVERS], d::BIND_AUTHORITY),
                (&[d::MINT_CLASS_SEND], d::CLASS_AUTHORITY),
                (
                    &[
                        d::QUERY_ACPI_RESOURCES,
                        d::ACPI_REGION_GRANT,
                        d::ACPI_PCI_CONFIG,
                        d::OSC_RESULT,
                        d::BRIDGE_WINDOWS,
                        d::PRT_TABLE,
                        d::ACPI_HOTPLUG,
                    ],
                    d::ACPI_AUTHORITY,
                ),
            ],
            opcode,
            raw,
            more,
        );
        return;
    }
    if !d::served_on(opcode, raw)
    {
        return;
    }
    let badge = Badge::from_raw(raw);
    assert!(
        badge.kind() == d::CLASS,
        "a class label was served on another kind"
    );
    assert!(
        d::CLASS_RIGHTS.contains(badge.rights()),
        "a class label was served on rights no class grants"
    );
    assert!(
        usize::try_from(badge.identity()).is_ok_and(|slot| slot < d::class_badge::MAX_SLOTS),
        "a class label was served on a slot past the table"
    );
    let more = Rights::from_raw(more & d::CLASS_RIGHTS.raw()).unwrap_or(Rights::NONE);
    wider_still_served(d::served_on, opcode, badge, more.raw());
}

/// [`PciLocation::from_word`] refuses a word with a bit set past bit 31 and
/// else reads the segment in bits 16..32, the bus in 8..16, the device in
/// 3..8 and the function in 0..3; the word [`PciLocation::word`] packs of it
/// reads the same.
pub(crate) fn pci_location_holds(word: u64)
{
    let expected = (word >> 32 == 0).then_some(PciLocation {
        segment: (word >> 16) as u16,
        bus: (word >> 8) as u8,
        device: ((word >> 3) & 0x1F) as u8,
        function: (word & 0x7) as u8,
    });
    assert_eq!(
        PciLocation::from_word(word),
        expected,
        "a PCI function word was misread"
    );
    if let Some(pci) = expected
    {
        assert_eq!(pci.word(), word, "a PCI function word does not round-trip");
    }
}

/// The replies of devmgr's driver-facing calls: each reads its label
/// against `SUCCESS` (0), refusing with the label otherwise; a class call
/// needs a first cap that is not `0`; a watch takes the ordinals in
/// `data[0]`, a location the PCI word in `data[0]`.
pub(crate) fn devmgr_replies_hold(reply: &IpcMessage)
{
    let ok = reply.label == 0;
    let refusal = reply.label;
    assert!(
        ready_reply(reply)
            == if ok
            {
                Ok(())
            }
            else
            {
                Err(ReadyError::Refused(refusal))
            },
        "a driver-ready reply was misread"
    );
    assert!(
        decline_reply(reply)
            == if ok
            {
                Ok(())
            }
            else
            {
                Err(ClassCallError::Refused(refusal))
            },
        "a decline-restart reply was misread"
    );
    let first_cap = reply.caps().first().copied().unwrap_or(0);
    let cap = if !ok
    {
        Err(ClassCallError::Refused(refusal))
    }
    else if first_cap == 0
    {
        Err(ClassCallError::NoCap)
    }
    else
    {
        Ok(first_cap)
    };
    assert!(
        class_call_cap(reply) == cap,
        "a class call's cap was misread"
    );
    assert!(
        watch_reply(reply)
            == cap.map(|note| ClassWatch {
                note,
                ordinals: word_of(reply, 0),
            }),
        "a watch reply was misread"
    );
    let location = if ok
    {
        PciLocation::from_word(word_of(reply, 0))
            .ok_or(ClassCallError::Refused(devmgr_errors::INVALID_REQUEST))
    }
    else
    {
        Err(ClassCallError::Refused(refusal))
    };
    assert!(
        class_call_location(reply) == location,
        "a location reply was misread"
    );
}

/// [`map_reply`], [`unmap_reply`] and [`faults_reply`] read a `SUCCESS`
/// (0) reply as the device address in `data[0]`, done, or the faults: confined
/// when `data[0]` is `DMA_CONFINED`, the count in `data[1]` and the latest
/// IOVA in `data[2]`; and any other label as devmgr's refusal.
pub(crate) fn dma_replies_hold(reply: &IpcMessage)
{
    let ok = reply.label == 0;
    let dma_refusal = DmaError::Refused(reply.label);
    assert!(
        map_reply(reply)
            == if ok
            {
                Ok(word_of(reply, 0))
            }
            else
            {
                Err(dma_refusal)
            },
        "a DMA map reply was misread"
    );
    assert!(
        unmap_reply(reply) == if ok { Ok(()) } else { Err(dma_refusal) },
        "a DMA unmap reply was misread"
    );
    let faults = DmaFaults {
        confined: word_of(reply, 0) == devmgr_dma_labels::DMA_CONFINED,
        count: word_of(reply, 1),
        last_iova: word_of(reply, 2),
    };
    assert!(
        faults_reply(reply) == if ok { Ok(faults) } else { Err(dma_refusal) },
        "a DMA faults reply was misread"
    );
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::seed_messages;
    use crate::IpcMessage;
    use crate::devmgr_client::{class_call_cap, class_call_location, class_name_of};
    use crate::devmgr_dma_client::faults_reply;
    use crate::devmgr_labels::MINT_CLASS_SEND;

    // Defect caught: seeds that no longer reach devmgr's class name decoder or
    // the decoders of its class and DMA replies (a changed format leaves each
    // refused at its first check), so the search starts from no input past
    // that refusal.
    #[test]
    fn the_seeds_reach_the_class_and_dma_decoders()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(
            &|m, _| m.label == MINT_CLASS_SEND && class_name_of(m, 2).is_some()
        ));
        assert!(reaches(&|m, _| class_call_cap(m).is_ok()
            && class_call_location(m).is_ok()
            && faults_reply(m).is_ok_and(|f| f.confined)));
    }
}
