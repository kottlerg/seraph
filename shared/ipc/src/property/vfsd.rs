// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/vfsd.rs

//! vfsd's protocols: the request gate decides each request on vfsd's table
//! ([`vfsd_labels::TABLE`]), its mount and unmount requests, its session
//! minters' requests, an owners notice and state, and its boot device record
//! ([`BootDevice::from_words`]).

use super::{BADGE_IDENTITY, Input, block_at, same, same_bytes, word_of};
use crate::gate;
use crate::vfsd_bootstrap::{BOOT_DEVICE_WORDS, BootDevice};
use crate::{IpcMessage, vfsd_labels};

/// The checks of vfsd's protocols on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&vfsd_labels::TABLE);
    // A mount's first word is its role and an unmount's its path length, so
    // no input whose `data[0]` is a client's badge reaches their decode past
    // its first field: each request is also checked on the mount authority's
    // badge.
    for badge in [
        input.badge(),
        vfsd_labels::authority_badge(vfsd_labels::MOUNT_AUTHORITY),
    ]
    {
        mount_request_decodes(input.message(), badge);
    }
    // Four session-minter requests carry no data word, so their badge is the
    // last word before it, which the search seldom makes a minter's: each
    // request is also checked on both minters' badges.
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

/// A `MOUNT` or an `UNMOUNT` on `msg` badged `badge` that
/// [`vfsd_labels::TABLE`] admits is read by [`vfsd_labels::decode_mount`] or
/// [`vfsd_labels::decode_unmount`] as it was sent, or refused `NOT_FOUND`:
/// a mount's role is the low byte of its first word, 0 the root's and 1 the
/// data partition's, and its path the block at its second word; an unmount's
/// force flag is bit 16 of its label, and its path the block at its first
/// word; a path is 1 to 496 bytes, all of them carried
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Label 10, § Label 11).
pub(crate) fn mount_request_decodes(msg: &IpcMessage, badge: u64)
{
    use vfsd_labels::{MountRole, TABLE, VfsdOp, decode_mount, decode_unmount};
    let msg = IpcMessage { badge, ..*msg };
    let Ok(admitted) = gate::gate_with(&TABLE, &msg, |_| {})
    else
    {
        return;
    };
    let not_found = crate::vfsd_errors::NOT_FOUND;
    match admitted.op()
    {
        VfsdOp::Mount =>
        {
            let role = word_of(&msg, 0) & 0xFF;
            let path = block_at(&msg, 1, 496);
            match decode_mount(&admitted)
            {
                Ok(request) => assert!(
                    (request.role == MountRole::Root) == (role == 0)
                        && role <= 1
                        && path.is_some_and(|path| same(path, request.path)),
                    "a mount was misread"
                ),
                Err(code) => assert!(
                    code == not_found && (role > 1 || path.is_none()),
                    "a mount was misjudged"
                ),
            }
        }
        VfsdOp::Unmount =>
        {
            let path = block_at(&msg, 0, 496);
            match decode_unmount(&admitted)
            {
                Ok(request) => assert!(
                    request.force == (msg.label & 0x1_0000 != 0)
                        && path.is_some_and(|path| same(path, request.path)),
                    "an unmount was misread"
                ),
                Err(code) => assert!(
                    code == not_found && path.is_none(),
                    "an unmount was misjudged"
                ),
            }
        }
        VfsdOp::GetSystemRootCap | VfsdOp::GetSwapPartition | VfsdOp::Minter(_) =>
        {}
    }
}

/// vfsd's session-minter requests and replies
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Session minter), on `msg`
/// badged `badge`: a request [`vfsd_labels::TABLE`] admits is read by
/// [`vfsd_labels::decode_minter`] as the badge's minter and the fields it
/// carries, or refused with the code its first fault has; what it reads, sent
/// again as [`vfsd_labels::minter_message`] builds it, is read back the same;
/// an owner id is its words' bytes, and its name 32 lower-case hexadecimal
/// digits that spell them; `data[0]` read as an owners notice holds exactly
/// the bits it names; and [`vfsd_labels::OwnersState::from_reply`] takes
/// exactly the replies of the protocol's shape, as the state they carry.
pub(crate) fn minter_requests_hold(msg: &IpcMessage, badge: u64)
{
    minter_request_reads_back(msg, badge);
    owner_name_spells_its_bytes(msg);
    owners_wire_reads_what_it_carries(msg);
}

/// [`minter_requests_hold`]'s first part: a request vfsd's table admits
/// is read as it was sent and back as it was built, or refused with the code
/// its first fault has.
pub(crate) fn minter_request_reads_back(msg: &IpcMessage, badge: u64)
{
    use vfsd_labels::minter_message;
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
    let again = minter_request_decodes(&sent, badge);
    assert!(
        again == Some((minter, request)),
        "a session-minter request was not read back as it was built"
    );
}

/// The code a session-minter request on `msg` badged `badge`, admitted by
/// vfsd's table, is refused with, or `None` for one that is read. The first
/// fault decides: a badge's identity other than 0 and 1; a session id whose
/// generation, bits 16 to 47, is 0 or that has a bit above them; rights above
/// bit 31; a path that is empty, longer than 240 bytes or longer than the
/// words that carry it; and, for the two requests of capabilities, a count
/// other than the request's.
fn minter_refusal(msg: &IpcMessage, badge: u64) -> Option<u64>
{
    use crate::vfsd_errors::{INVALID_ARGUMENT, NO_SESSION, UNAUTHORIZED};
    use vfsd_labels::{END_SESSION, OPEN_SESSION, OWNER_ROOT, PATH_ROOT, WATCH_OWNERS};
    if badge & BADGE_IDENTITY > 1
    {
        return Some(UNAUTHORIZED);
    }
    let id = word_of(msg, 0);
    let no_session = id >> 48 != 0 || id >> 16 == 0;
    let bad_rights = word_of(msg, 1) >> 32 != 0;
    match msg.label
    {
        OPEN_SESSION if msg.caps().len() != 3 => Some(INVALID_ARGUMENT),
        WATCH_OWNERS if msg.caps().len() != 1 => Some(INVALID_ARGUMENT),
        END_SESSION | PATH_ROOT | OWNER_ROOT if no_session => Some(NO_SESSION),
        PATH_ROOT | OWNER_ROOT if bad_rights => Some(INVALID_ARGUMENT),
        PATH_ROOT if block_at(msg, 2, 240).is_none() => Some(INVALID_ARGUMENT),
        _ => None,
    }
}

/// Whether `request` is the session-minter request `msg` carries: the
/// operation of its label, with each field as the words and capabilities hold
/// it (`services/vfsd/docs/vfs-ipc-interface.md` § Session minter).
fn minter_request_is_as_sent(msg: &IpcMessage, request: &vfsd_labels::MinterRequest) -> bool
{
    use vfsd_labels::{MinterRequest, SessionId};
    let id = word_of(msg, 0);
    let names = |session: SessionId| {
        u64::from(session.slot) == id & 0xFFFF && u64::from(session.generation) == id >> 16
    };
    let allows = |rights: u32| u64::from(rights) == word_of(msg, 1);
    match (msg.label, request)
    {
        (
            vfsd_labels::OPEN_SESSION,
            &MinterRequest::Open {
                receive,
                mint,
                charge,
            },
        ) => matches!(msg.caps(), &[a, b, c] if a == receive && b == mint && c == charge),
        (vfsd_labels::END_SESSION, &MinterRequest::End { session }) => names(session),
        (
            vfsd_labels::PATH_ROOT,
            MinterRequest::PathRoot {
                session,
                rights,
                path,
            },
        ) =>
        {
            names(*session)
                && allows(*rights)
                && block_at(msg, 2, 240).is_some_and(|sent| same_path(path.as_bytes(), sent))
        }
        (
            vfsd_labels::OWNER_ROOT,
            &MinterRequest::OwnerRoot {
                session,
                rights,
                owner,
            },
        ) =>
        {
            names(session)
                && allows(rights)
                && owner_is_the_words(owner, word_of(msg, 2), word_of(msg, 3))
        }
        (vfsd_labels::RESET_SESSIONS, MinterRequest::Reset)
        | (vfsd_labels::OWNERS_STATE, MinterRequest::OwnersState) => true,
        (vfsd_labels::WATCH_OWNERS, &MinterRequest::Watch { notification }) =>
        {
            matches!(msg.caps(), &[cap] if cap == notification)
        }
        (vfsd_labels::UNWATCH_OWNERS, &MinterRequest::Unwatch { watch }) => watch == id,
        _ => false,
    }
}

/// Whether `path` and `sent` hold the same bytes. A bounded proof compares
/// them at one position, any of the 240 a path has, which is each of them: a
/// loop over a path's whole length passes the memory a proof is given.
fn same_path(path: &[u8], sent: &[u8]) -> bool
{
    #[cfg(kani)]
    {
        let at: usize = kani::any();
        path.len() == sent.len() && path.get(at) == sent.get(at)
    }
    #[cfg(not(kani))]
    {
        path == sent
    }
}

/// Whether `owner`'s bytes are those of `low` and then `high`, each word's
/// low byte first.
fn owner_is_the_words(owner: vfsd_labels::OwnerId, low: u64, high: u64) -> bool
{
    u128::from_le_bytes(owner.0) == u128::from(low) | (u128::from(high) << 64)
}

/// A session-minter request on `msg` badged `badge` that vfsd's table
/// admits is read as its badge's minter and as it was sent
/// ([`minter_request_is_as_sent`]) exactly when it has no fault, and is
/// otherwise refused with its first fault's code ([`minter_refusal`]): the
/// read, when there is one.
pub(crate) fn minter_request_decodes(
    msg: &IpcMessage,
    badge: u64,
) -> Option<(vfsd_labels::Minter, vfsd_labels::MinterRequest)>
{
    use vfsd_labels::{Minter, TABLE, VfsdOp, decode_minter};
    let msg = IpcMessage { badge, ..*msg };
    let admitted = gate::gate_with(&TABLE, &msg, |_| {}).ok()?;
    let VfsdOp::Minter(op) = admitted.op()
    else
    {
        return None;
    };
    let refusal = minter_refusal(&msg, badge);
    match decode_minter(op, &admitted)
    {
        Ok((minter, request)) =>
        {
            assert!(
                refusal.is_none(),
                "a session-minter request was read that is to be refused"
            );
            let named = match badge & BADGE_IDENTITY
            {
                0 => minter == Minter::Sessiond,
                1 => minter == Minter::Test,
                _ => false,
            };
            assert!(
                named,
                "a session-minter request was read as another minter's"
            );
            assert!(
                minter_request_is_as_sent(&msg, &request),
                "a session-minter request was not read as it was sent"
            );
            Some((minter, request))
        }
        Err(code) =>
        {
            assert!(
                refusal == Some(code),
                "a session-minter request was refused that is to be read, or with another code"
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
/// `data[1]` carry is their bytes and round-trips them, and its name spells
/// its bytes.
pub(crate) fn owner_name_spells_its_bytes(msg: &IpcMessage)
{
    use vfsd_labels::OwnerId;
    let owner = OwnerId::from_words(msg.word(0), msg.word(1));
    assert!(
        owner_is_the_words(owner, word_of(msg, 0), word_of(msg, 1)),
        "an owner id was not its words' bytes"
    );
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
/// notice holds exactly the bits it names, and a reply is read as an owners
/// state exactly when it is `SUCCESS` with two data words, the first 0 or 1,
/// and no capability: the state's two words, whose reply it is.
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
    let expected = match (msg.label, msg.words(), msg.caps())
    {
        (0, &[present @ (0 | 1), losses], []) => Some(OwnersState {
            present: present == 1,
            losses,
        }),
        _ => None,
    };
    assert!(
        OwnersState::from_reply(msg) == expected,
        "an owners state reply was misjudged"
    );
    if let Some(state) = expected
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
    extern crate std;

    use std::vec::Vec;

    use super::super::seeds::seed_messages;
    use crate::IpcMessage;
    use crate::vfsd_bootstrap::BootDevice;
    use crate::vfsd_labels::{
        MOUNT_AUTHORITY, MinterRequest, MountRole, SESSION_MINTER_BADGE, TABLE, authority_badge,
        decode_mount, decode_unmount,
    };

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
        assert!(reaches(&|m, _| super::minter_request_decodes(
            m,
            SESSION_MINTER_BADGE
        )
        .is_some_and(|(_, request)| matches!(
            request,
            MinterRequest::Open { .. }
        ))));
    }

    // Defect caught: seeds that no longer reach a whole mount of each role or
    // an unmount with and without its flag, on the badge `ipc_holds` checks
    // them on, so the search starts from no request past the decoders' first
    // refusal.
    #[test]
    fn the_seeds_reach_both_mount_decoders()
    {
        let mut roles = Vec::new();
        let mut forced = Vec::new();
        for (m, _) in seed_messages()
        {
            let msg = IpcMessage {
                badge: authority_badge(MOUNT_AUTHORITY),
                ..m
            };
            let Ok(admitted) = crate::gate::gate_with(&TABLE, &msg, |_| {})
            else
            {
                continue;
            };
            match admitted.op()
            {
                crate::vfsd_labels::VfsdOp::Mount =>
                {
                    roles.extend(decode_mount(&admitted).ok().map(|request| request.role));
                }
                crate::vfsd_labels::VfsdOp::Unmount =>
                {
                    forced.extend(decode_unmount(&admitted).ok().map(|request| request.force));
                }
                crate::vfsd_labels::VfsdOp::GetSystemRootCap
                | crate::vfsd_labels::VfsdOp::GetSwapPartition
                | crate::vfsd_labels::VfsdOp::Minter(_) =>
                {}
            }
        }
        assert!(roles.contains(&MountRole::Root) && roles.contains(&MountRole::Data));
        assert!(forced.contains(&true) && forced.contains(&false));
    }
}
