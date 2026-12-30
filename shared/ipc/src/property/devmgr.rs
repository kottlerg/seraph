// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/devmgr.rs

//! devmgr's protocols: the gate tables of its registry, private driver and
//! DMA endpoints, a PCI function word (`PciLocation::from_word`), the registry
//! requests of a variable length ([`registry_requests_hold_on`]) with the
//! client's build of a `MINT_CLASS_SEND` ([`mint_round_trip_holds`]), and the
//! replies a driver reads to its ready, class and DMA calls
//! ([`devmgr_replies_hold`], [`dma_replies_hold`]).

use super::{Input, block_at, word_of};
use crate::badge::Rights;
use crate::devmgr_client::{
    ClassCallError, ClassSend, ClassWatch, ReadyError, class_call_cap, class_call_location,
    class_call_phase, decline_reply, mint_reply, ready_reply, watch_reply,
};
use crate::devmgr_dma_client::{DmaError, DmaFaults, faults_reply, map_reply, unmap_reply};
use crate::devmgr_labels::{
    CLASS_RIGHTS, CLIENT_RIGHTS, DRIVERS_DIR_PATH_MAX, DRIVERS_DIR_PATH_WORD, DevicePhase,
    MAX_CLASS_NAME_BYTES, MintRequest, PciLocation, REGISTRY_TABLE, RegistryOp, authority_badge,
    decode_dir_path, decode_mint, mint_message,
};
use crate::gate::{BadgeLayout, Table, gate_with};
use crate::{IpcMessage, devmgr_dma_labels, devmgr_errors, devmgr_labels};

/// The checks of devmgr's protocols on `input`, its label and each data word
/// read as a PCI function word too.
pub(super) fn holds(input: &Input<'_>)
{
    let msg = input.message();
    input.gate_holds(&REGISTRY_TABLE);
    input.gate_holds(&devmgr_labels::DRIVER_TABLE);
    input.gate_holds(&devmgr_dma_labels::TABLE);
    registry_requests_hold_on(&REGISTRY_TABLE, msg);
    mint_round_trip_holds(input.body(), input.datum(0));
    devmgr_replies_hold(msg);
    dma_replies_hold(msg);
    pci_location_holds(input.label());
    for &word in input.data()
    {
        pci_location_holds(word);
    }
}

/// A `SET_DRIVERS_DIR`, `BIND_DRIVERS` or `MINT_CLASS_SEND` that `table`, the
/// registry endpoint's or rows of it, admits of `req` on a client badge with
/// every right is read as its layout says, by this property's own reading:
/// the path or the name is the block at its word ([`block_at`]), which ends
/// the words, every byte after it zero, and a mint's rights are the first
/// word, within [`CLASS_RIGHTS`]; and the request is `INVALID_REQUEST` else.
pub(crate) fn registry_requests_hold_on(table: &Table<RegistryOp, BadgeLayout>, req: &IpcMessage)
{
    let sent = IpcMessage {
        badge: authority_badge(CLIENT_RIGHTS),
        ..*req
    };
    let Ok(admitted) = gate_with(table, &sent, |_| {})
    else
    {
        return;
    };
    match admitted.op()
    {
        RegistryOp::SetDriversDir | RegistryOp::BindDrivers =>
        {
            let expected = last_block_at(&sent, DRIVERS_DIR_PATH_WORD, DRIVERS_DIR_PATH_MAX);
            same_block(decode_dir_path(&admitted), expected);
        }
        RegistryOp::MintClassSend =>
        {
            let word = word_of(&sent, 0);
            let within = word & !u64::from(CLASS_RIGHTS.raw()) == 0;
            let expected = last_block_at(&sent, 1, MAX_CLASS_NAME_BYTES).filter(|_| within);
            let got = decode_mint(&admitted);
            assert!(
                got.is_ok_and(|mint| u64::from(mint.rights.raw()) == word) || expected.is_none(),
                "a mint's rights were misread"
            );
            same_block(got.map(|mint| mint.name), expected);
        }
        RegistryOp::Device
        | RegistryOp::WatchClass
        | RegistryOp::DeclineRestart
        | RegistryOp::DeviceLocation
        | RegistryOp::DevicePhase
        | RegistryOp::AcpiTable
        | RegistryOp::ShutdownDevice
        | RegistryOp::AcpiResources
        | RegistryOp::RegionGrant
        | RegistryOp::PciConfig
        | RegistryOp::OscResult
        | RegistryOp::BridgeWindows
        | RegistryOp::PrtTable
        | RegistryOp::HostBridge
        | RegistryOp::Hotplug
        | RegistryOp::SleepStep
        | RegistryOp::WakeStep
        | RegistryOp::AbortStep =>
        {}
    }
}

/// The block at word `at` of `req` ([`block_at`]) when its words are the
/// message's last and every byte after it is zero.
fn last_block_at(req: &IpcMessage, at: usize, max: usize) -> Option<&[u8]>
{
    let block = block_at(req, at, max)?;
    let start = at.saturating_add(1);
    let ends = req.words().len() == start.saturating_add(block.len().div_ceil(8));
    let after = start.saturating_mul(8).saturating_add(block.len());
    let clear = req.data_bytes().get(after..)?.iter().all(|&b| b == 0);
    (ends && clear).then_some(block)
}

/// `got` is `expected`, in place, or `INVALID_REQUEST` when there is none.
fn same_block(got: Result<&[u8], u64>, expected: Option<&[u8]>)
{
    let in_place = |got: &[u8], expected: &[u8]| {
        got.len() == expected.len() && core::ptr::eq(got.as_ptr(), expected.as_ptr())
    };
    assert!(
        match got
        {
            Ok(got) => expected.is_some_and(|expected| in_place(got, expected)),
            Err(status) => expected.is_none() && status == devmgr_errors::INVALID_REQUEST,
        },
        "a registry request's block was misread"
    );
}

/// The client builds a `MINT_CLASS_SEND` ([`mint_message`]) of every name of
/// 1 to [`MAX_CLASS_NAME_BYTES`] bytes and of no other, and devmgr admits it
/// and reads the same name and rights: `name`, cut to one byte past the bound,
/// with the rights within [`CLASS_RIGHTS`] that `rights`'s low bits name.
pub(crate) fn mint_round_trip_holds(name: &[u8], rights: u64)
{
    let name = name.get(..=MAX_CLASS_NAME_BYTES).unwrap_or(name);
    let rights =
        Rights::from_raw((rights & u64::from(CLASS_RIGHTS.raw())) as u16).unwrap_or(Rights::NONE);
    let Some(msg) = mint_message(name, rights)
    else
    {
        assert!(
            name.is_empty() || name.len() > MAX_CLASS_NAME_BYTES,
            "a class name within the bound was not built"
        );
        return;
    };
    let sent = IpcMessage {
        badge: authority_badge(devmgr_labels::CLASS_AUTHORITY),
        ..msg
    };
    assert!(
        gate_with(&REGISTRY_TABLE, &sent, |_| {})
            .is_ok_and(|admitted| decode_mint(&admitted) == Ok(MintRequest { rights, name })),
        "a mint does not read back as its client built it"
    );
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
/// `data[0]`, a location the PCI word in `data[0]`, and a phase the state in
/// `data[0]` (0 none, 1 open, 2 ended) with the time since in `data[1]`.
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
    assert!(
        mint_reply(reply)
            == cap.map(|cap| ClassSend {
                cap,
                badge: word_of(reply, 0),
            }),
        "a mint reply was misread"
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
    let phase = if ok
    {
        match word_of(reply, 0)
        {
            0 => Ok(DevicePhase::Never),
            1 => Ok(DevicePhase::Open),
            2 => Ok(DevicePhase::Ended {
                ago_ms: word_of(reply, 1),
            }),
            _ => Err(ClassCallError::Refused(devmgr_errors::INVALID_REQUEST)),
        }
    }
    else
    {
        Err(ClassCallError::Refused(refusal))
    };
    assert!(
        class_call_phase(reply) == phase,
        "a phase reply was misread"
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
    use super::super::seeds::{input_message, named_seeds, reach, seed_messages};
    use crate::IpcMessage;
    use crate::devmgr_client::{class_call_cap, class_call_location};
    use crate::devmgr_dma_client::faults_reply;
    use crate::devmgr_labels::{
        CLIENT_RIGHTS, REGISTRY_TABLE, RegistryOp, authority_badge, decode_dir_path, decode_mint,
    };
    use crate::gate::{Admitted, gate_with};

    // Defect caught: seeds that no longer reach the decoders of devmgr's class
    // and DMA replies (a changed format leaves each refused at its first
    // check), so the search starts from no input past that refusal.
    #[test]
    fn the_seeds_reach_the_class_and_dma_decoders()
    {
        assert!(
            seed_messages()
                .iter()
                .any(|(m, _)| class_call_cap(m).is_ok()
                    && class_call_location(m).is_ok()
                    && faults_reply(m).is_ok_and(|f| f.confined))
        );
    }

    // Defect caught: no seed that reaches a row of the registry's or the DMA
    // endpoint's table, so the search starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_the_registry_and_dma_tables()
    {
        assert!(reach(&REGISTRY_TABLE));
        assert!(reach(&crate::devmgr_dma_labels::TABLE));
    }

    // Defect caught: seeds that no longer reach a decoder of the registry's
    // variable-length requests past its gate, so the search starts at the
    // refusal.
    #[test]
    fn the_seeds_reach_the_registry_decoders()
    {
        let reaches = |reads: fn(&Admitted<'_, RegistryOp>) -> bool| {
            named_seeds().iter().any(|(_, bytes)| {
                let msg = IpcMessage {
                    badge: authority_badge(CLIENT_RIGHTS),
                    ..input_message(bytes)
                };
                gate_with(&REGISTRY_TABLE, &msg, |_| {}).is_ok_and(|a| reads(&a))
            })
        };
        for (op, reads) in [
            (
                RegistryOp::SetDriversDir,
                (|a| a.op() == RegistryOp::SetDriversDir && decode_dir_path(a).is_ok())
                    as fn(&Admitted<'_, RegistryOp>) -> bool,
            ),
            (RegistryOp::BindDrivers, |a| {
                a.op() == RegistryOp::BindDrivers && decode_dir_path(a).is_ok()
            }),
            (RegistryOp::MintClassSend, |a| {
                a.op() == RegistryOp::MintClassSend && decode_mint(a).is_ok()
            }),
        ]
        {
            assert!(reaches(reads), "{op:?}");
        }
    }
}
