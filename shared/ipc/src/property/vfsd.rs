// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/vfsd.rs

//! vfsd's protocols: its gate over its labels ([`vfsd_labels::served_on`]), its
//! session minters' requests, an owners notice and state, and its boot device
//! record ([`BootDevice::from_words`]).

use super::{BADGE_IDENTITY, Input, same_bytes, wider_still_served};
use crate::badge::{Badge, Kind};
use crate::gate;
use crate::vfsd_bootstrap::{BOOT_DEVICE_WORDS, BootDevice};
use crate::{IpcMessage, vfsd_labels};

/// The checks of vfsd's protocols on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    vfsd_gate_holds(input.label(), input.badge(), input.more_rights(7));
    input.gate_holds(&vfsd_labels::MINTER_TABLE);
    // Four session-minter requests carry no data word, so no input whose
    // `data[0]` is a minter's badge reaches their decode: each request is
    // also checked on both minters' badges.
    for minter in [
        input.badge(),
        vfsd_labels::SESSION_MINTER_BADGE,
        vfsd_labels::SESSION_MINTER_TEST_BADGE,
    ]
    {
        minter_requests_hold(input.message(), minter);
    }
    boot_device_holds(input.data());
}

/// [`vfsd_labels::served_on`] serves each service label on a client badge
/// carrying the label's right (mount for `MOUNT` and `UNMOUNT`, seed for
/// `GET_SYSTEM_ROOT_CAP`, swap for `GET_SWAP_PARTITION`); no label on another
/// kind, the session minter among them; and a badge carrying more rights of
/// its kind is served every label the badge is
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Service endpoint badges).
pub(crate) fn vfsd_gate_holds(opcode: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    if !vfsd_labels::served_on(opcode, raw)
    {
        return;
    }
    let defined = match opcode
    {
        vfsd_labels::MOUNT | vfsd_labels::UNMOUNT => Some(vfsd_labels::MOUNT_AUTHORITY),
        vfsd_labels::GET_SYSTEM_ROOT_CAP => Some(vfsd_labels::SEED_AUTHORITY),
        vfsd_labels::GET_SWAP_PARTITION => Some(vfsd_labels::SWAP_AUTHORITY),
        _ => None,
    };
    assert!(defined.is_some(), "vfsd served a label it does not define");
    let Some(right) = defined
    else
    {
        return;
    };
    assert!(
        badge.kind() == Kind::CLIENT,
        "a label was served on another kind"
    );
    assert!(
        badge.rights().contains(right),
        "a label was served without its right"
    );
    wider_still_served(vfsd_labels::served_on, opcode, badge, more);
}

/// vfsd's session-minter requests and replies
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Session minter), on `msg`
/// badged `badge`: a request [`vfsd_labels::MINTER_TABLE`] admits is read by
/// [`vfsd_labels::decode_minter`] as the badge's minter, or refused with one
/// of its three codes; what it reads, sent again as
/// [`vfsd_labels::minter_message`] builds it, is read back the same; an
/// owner id's name is 32 lower-case hexadecimal digits that spell its bytes;
/// `data[0]` read as an owners notice holds exactly the bits it names; and a
/// reply [`vfsd_labels::OwnersState::from_reply`] reads is the reply of the
/// state it reads.
pub(crate) fn minter_requests_hold(msg: &IpcMessage, badge: u64)
{
    minter_request_reads_back(msg, badge);
    owner_name_spells_its_bytes(msg);
    owners_wire_reads_what_it_carries(msg);
}

/// [`minter_requests_hold`]'s first part: a request the minter table admits
/// is read as its badge's minter and back as it was built, or refused with
/// one of the decoder's codes.
pub(crate) fn minter_request_reads_back(msg: &IpcMessage, badge: u64)
{
    use vfsd_labels::{MINTER_TABLE, decode_minter, minter_message};
    let Some((minter, request)) = minter_request_decodes(msg, badge)
    else
    {
        return;
    };
    let sent = IpcMessage {
        badge,
        ..minter_message(&request)
    };
    assert!(
        sent.label == msg.label && sent.caps() == msg.caps(),
        "a session-minter request was built with another label or other caps"
    );
    let again = gate::gate_with(&MINTER_TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| decode_minter(&admitted).ok());
    assert!(
        again == Some((minter, request)),
        "a session-minter request was not read back as it was built"
    );
}

/// A request on `msg` badged `badge` that the minter table admits is read
/// as its badge's minter, or refused with one of the decoder's codes: the
/// read, when there is one.
pub(crate) fn minter_request_decodes(
    msg: &IpcMessage,
    badge: u64,
) -> Option<(vfsd_labels::Minter, vfsd_labels::MinterRequest)>
{
    use vfsd_labels::{MINTER_TABLE, Minter, decode_minter};
    let msg = IpcMessage { badge, ..*msg };
    let admitted = gate::gate_with(&MINTER_TABLE, &msg, |_| {}).ok()?;
    match decode_minter(&admitted)
    {
        Ok((minter, request)) =>
        {
            assert!(
                Minter::from_identity(badge & BADGE_IDENTITY) == Some(minter),
                "a session-minter request was read as another minter's"
            );
            Some((minter, request))
        }
        Err(code) =>
        {
            assert!(
                matches!(
                    code,
                    crate::vfsd_errors::UNAUTHORIZED
                        | crate::vfsd_errors::INVALID_ARGUMENT
                        | crate::vfsd_errors::NO_SESSION
                ),
                "a session-minter request was refused with another code"
            );
            None
        }
    }
}

/// The value of the lower-case hexadecimal digit `d`.
fn hex_digit(d: u8) -> Option<u8>
{
    match d
    {
        b'0'..=b'9' => d.checked_sub(b'0'),
        b'a'..=b'f' => d.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// [`minter_requests_hold`]'s second part: the owner id `data[0]` and
/// `data[1]` carry round-trips its words, and its name spells its bytes.
pub(crate) fn owner_name_spells_its_bytes(msg: &IpcMessage)
{
    use vfsd_labels::OwnerId;
    let owner = OwnerId::from_words(msg.word(0), msg.word(1));
    let [low, high] = owner.words();
    assert!(
        OwnerId::from_words(low, high) == owner,
        "an owner id did not round-trip its words"
    );
    let hex = owner.hex();
    for ([high, low], byte) in hex.as_chunks::<2>().0.iter().zip(owner.0)
    {
        let spelled = hex_digit(*high)
            .zip(hex_digit(*low))
            .map(|(h, l)| (h << 4) | l);
        assert!(
            spelled == Some(byte),
            "an owner id's name did not spell its bytes"
        );
    }
}

/// [`minter_requests_hold`]'s third part: `data[0]` read as an owners
/// notice holds exactly the bits it names, and a reply read as an owners
/// state is the reply of that state.
pub(crate) fn owners_wire_reads_what_it_carries(msg: &IpcMessage)
{
    use vfsd_labels::{OWNERS_LOST, OWNERS_RETURNED, OwnersNotice, OwnersState};
    let bits = msg.word(0);
    match OwnersNotice::from_bits(bits)
    {
        Some(notice) =>
        {
            let lost = if notice.lost { OWNERS_LOST } else { 0 };
            let returned = if notice.returned { OWNERS_RETURNED } else { 0 };
            assert!(
                lost | returned == bits,
                "an owners notice did not read its bits"
            );
        }
        None =>
        {
            assert!(
                bits == 0 || bits & !(OWNERS_LOST | OWNERS_RETURNED) != 0,
                "an owners notice was refused"
            );
        }
    }
    if let Some(state) = OwnersState::from_reply(msg)
    {
        let reply = state.reply();
        assert!(
            OwnersState::from_reply(&reply) == Some(state) && reply.words() == msg.words(),
            "an owners state reply was not the reply of the state it read"
        );
    }
}

/// [`BootDevice::from_words`] reads the record of the first
/// [`BOOT_DEVICE_WORDS`] words: the ESP when flag bit 0 of `data[0]` is set,
/// its partition number in bits 32..64, nonzero, its first block and its size
/// in `data[1]` and `data[2]`, the size nonzero and the extent inside the
/// 64-bit block range, its GUID in `data[3]` and `data[4]`; the PCI location
/// when flag bit 1 is set, from `data[5]` (segment 0..16, bus 16..24, device
/// 24..32 at most 31, function 32..40 at most 7). It refuses fewer words,
/// another flag bit or a bit of `data[5]` past 40, and a field of an absent
/// part that is not zero. The words [`BootDevice::to_words`] writes of the
/// record read the same.
pub(crate) fn boot_device_holds(words: &[u64])
{
    let got = BootDevice::from_words(words);
    let Some(w) = words.get(..BOOT_DEVICE_WORDS)
    else
    {
        assert!(got.is_none(), "a short boot device record was taken");
        return;
    };
    let at = |i: usize| w.get(i).copied().unwrap_or(0);
    let flags = at(0) & 0xFFFF_FFFF;
    let esp_ok = if flags & 1 == 0
    {
        at(0) >> 32 == 0 && (1..5).all(|i| at(i) == 0)
    }
    else
    {
        at(0) >> 32 != 0 && at(2) != 0 && at(1).checked_add(at(2).saturating_sub(1)).is_some()
    };
    let pci_ok = if flags & 2 == 0
    {
        at(5) == 0
    }
    else
    {
        (at(5) >> 24) & 0xFF <= 31 && (at(5) >> 32) & 0xFF <= 7
    };
    let valid = flags >> 2 == 0 && at(5) >> 40 == 0 && esp_ok && pci_ok;
    assert_eq!(got.is_some(), valid, "a boot device record was misjudged");
    let Some(device) = got
    else
    {
        return;
    };
    let esp = device.esp;
    assert_eq!(esp.is_some(), flags & 1 != 0, "a boot ESP was misread");
    if let Some(esp) = esp
    {
        let mut guid = [0u8; 16];
        guid.iter_mut()
            .zip(at(3).to_le_bytes().into_iter().chain(at(4).to_le_bytes()))
            .for_each(|(d, s)| *d = s);
        assert!(
            u64::from(esp.partition_number) == at(0) >> 32
                && esp.start_lba == at(1)
                && esp.size_lba == at(2)
                && same_bytes(&esp.partition_guid, &guid),
            "a boot ESP's fields were misread"
        );
    }
    let location = device.location;
    assert_eq!(
        location.is_some(),
        flags & 2 != 0,
        "a boot PCI location was misread"
    );
    if let Some(pci) = location
    {
        assert!(
            u64::from(pci.segment) == at(5) & 0xFFFF
                && u64::from(pci.bus) == (at(5) >> 16) & 0xFF
                && u64::from(pci.device) == (at(5) >> 24) & 0xFF
                && u64::from(pci.function) == (at(5) >> 32) & 0xFF,
            "a boot PCI location's fields were misread"
        );
    }
    assert!(
        device.to_words().iter().zip(w).all(|(a, b)| a == b),
        "a boot device record does not round-trip"
    );
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::seed_messages;
    use crate::IpcMessage;
    use crate::vfsd_bootstrap::BootDevice;
    use crate::vfsd_labels::{MINTER_TABLE, MinterRequest, decode_minter};

    // Defect caught: seeds that no longer reach a whole boot device record or
    // a session minter's OPEN_SESSION (a changed format leaves each refused at
    // its first check), so the search starts from no input past that refusal.
    #[test]
    fn the_seeds_reach_the_boot_device_and_an_open_session()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(&|_, d| BootDevice::from_words(d)
            .is_some_and(|b| b.esp.is_some() && b.location.is_some())));
        // A session-minter request on the minter's badge, as
        // `ipc_holds` checks it.
        assert!(reaches(&|m, _| {
            let badged = IpcMessage {
                badge: crate::vfsd_labels::SESSION_MINTER_BADGE,
                ..*m
            };
            crate::gate::gate_with(&MINTER_TABLE, &badged, |_| {})
                .ok()
                .and_then(|admitted| decode_minter(&admitted).ok())
                .is_some_and(|(_, request)| matches!(request, MinterRequest::Open { .. }))
        }));
    }
}
