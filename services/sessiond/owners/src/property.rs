// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/owners/src/property.rs

//! The contract of the registry's reader and rules as one property over any
//! input, [`owner_registry_holds`], which the fuzz target `sessiond-owners`
//! (`xtask/fuzz/targets`) drives and the replay test of the checked-in inputs
//! under `fuzz/sessiond-owners/` runs on every `cargo xtask test`
//! (docs/testing.md § Fuzzing). Each record is judged by a reading of the
//! format written apart from the decoder's, with a CRC-32C computed bit by
//! bit from its definition. The sequence record (`crate::sequence`) is judged
//! the same way, on the whole input and on each 32 bytes of it.

use alloc::vec::Vec;

use crate::{
    Attached, Damage, Damaged, Key, Kind, LABEL_MAX, Label, Origin, OwnerId, RECORD_SIZE,
    RECORDS_MAX, Record, Refusal, Registry, Source, decode, decode_fields, encode, encode_fields,
    sequence,
};

/// The offset of a record's checksum.
const CHECKSUM_AT: usize = RECORD_SIZE - 4;

/// Check the reader's and the rules' contract on `input`: each whole record
/// of it read alone, then the whole input read as the registry's file.
///
/// # Panics
///
/// When the reader or a rule breaks its contract on `input`: a defect of the
/// crate.
pub fn owner_registry_holds(input: &[u8])
{
    for bytes in input.as_chunks::<RECORD_SIZE>().0
    {
        record_holds(bytes);
    }
    registry_holds(input);
    sequence_holds(input);
    for bytes in input.as_chunks::<{ sequence::SIZE }>().0
    {
        sequence_holds(bytes);
    }
}

/// [`sequence::decode`] refuses a file of another size than the sequence
/// record's, and a record whose stored CRC-32C is not that of the bytes
/// before it, and otherwise reads its fields; a record it takes is the one
/// [`sequence::encode`] writes for its sequence.
pub(crate) fn sequence_holds(bytes: &[u8])
{
    use sequence::Damage;
    let decoded = sequence::decode(bytes);
    let Ok(record) = <&[u8; sequence::SIZE]>::try_from(bytes)
    else
    {
        assert_eq!(
            decoded,
            Err(Damage::Size),
            "a sequence file of another size read"
        );
        return;
    };
    let stored = u32::from_le_bytes([record[24], record[25], record[26], record[27]]);
    if crc32c_by_definition(&record[..24]) == stored
    {
        assert_eq!(
            decoded,
            sequence::decode_fields(record),
            "a sound checksum changed the sequence's reading"
        );
    }
    else
    {
        assert_eq!(
            decoded,
            Err(Damage::Checksum),
            "a sequence record past a bad checksum read"
        );
    }
    sequence_fields_hold(record);
    if let Ok(sequence) = decoded
    {
        assert_eq!(
            sequence::encode(sequence),
            *record,
            "a sequence record with two encodings"
        );
    }
}

/// [`sequence::decode_fields`] reads the sequence record `record` byte by
/// byte apart from the decoder: the magic `SRPHSSEQ`, the version 1, six
/// bytes of zero, the sequence at byte 16, and the four bytes after the
/// checksum zero.
pub(crate) fn sequence_fields_hold(record: &[u8; sequence::SIZE])
{
    use sequence::Damage;
    let reading = if record[..8] != *b"SRPHSSEQ"
    {
        Err(Damage::Magic)
    }
    else if record[8] != 1 || record[9] != 0
    {
        Err(Damage::Version)
    }
    else if record[10..16]
        .iter()
        .chain(&record[28..32])
        .any(|&b| b != 0)
    {
        Err(Damage::Padding)
    }
    else
    {
        let mut word = [0u8; 8];
        word.copy_from_slice(&record[16..24]);
        Ok(u64::from_le_bytes(word))
    };
    assert_eq!(
        sequence::decode_fields(record),
        reading,
        "a sequence record's fields misread"
    );
}

/// CRC-32C of `bytes` from its definition: the message, reflected, divided
/// bit by bit by the reflected Castagnoli polynomial from a register of all
/// ones, the remainder inverted.
fn crc32c_by_definition(bytes: &[u8]) -> u32
{
    let mut register = u32::MAX;
    for &byte in bytes
    {
        for bit in 0..8
        {
            let feed = ((register ^ u32::from(byte >> bit)) & 1) == 1;
            register >>= 1;
            if feed
            {
                register ^= 0x82F6_3B78;
            }
        }
    }
    !register
}

/// [`decode`] refuses a record whose stored CRC-32C is not that of its other
/// bytes and otherwise reads its fields, and a record it takes encodes back
/// to its bytes.
pub(crate) fn record_holds(bytes: &[u8; RECORD_SIZE])
{
    let body = &bytes[..CHECKSUM_AT];
    let stored = u32::from_le_bytes([bytes[252], bytes[253], bytes[254], bytes[255]]);
    let decoded = decode(bytes);
    if crc32c_by_definition(body) == stored
    {
        assert_eq!(
            decoded,
            decode_fields(bytes),
            "a sound checksum changed the reading"
        );
    }
    else
    {
        assert_eq!(
            decoded,
            Err(Damage::Checksum),
            "a record past a bad checksum read"
        );
    }
    if let Ok(record) = decoded
    {
        assert_eq!(encode(&record), *bytes, "a record with two encodings");
    }
    fields_hold(bytes);
}

/// The damage of the first field of `bytes` out of its form, read byte by
/// byte apart from the decoder: the magic, the version, the kind, the
/// origin, the label's length and form, and every byte the format holds at
/// zero.
fn fields_damage(bytes: &[u8; RECORD_SIZE]) -> Option<Damage>
{
    if bytes[..8] != *b"SRPHOWNR"
    {
        return Some(Damage::Magic);
    }
    if bytes[8] != 1 || bytes[9] != 0
    {
        return Some(Damage::Version);
    }
    if bytes[10] != 1 && bytes[10] != 2
    {
        return Some(Damage::Kind);
    }
    if bytes[11] != 1 && bytes[11] != 2
    {
        return Some(Damage::Origin);
    }
    let len = usize::from(bytes[12]);
    let in_form = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+-".contains(&b);
    let mut label_out = len == 0
        || len > LABEL_MAX
        || !(bytes[96].is_ascii_lowercase() || bytes[96].is_ascii_digit());
    let mut past_label = false;
    for (at, &b) in bytes[96..160].iter().enumerate()
    {
        if at < len
        {
            label_out |= !in_form(b);
        }
        else
        {
            past_label |= b != 0;
        }
    }
    if label_out
    {
        return Some(Damage::Label);
    }
    if past_label
        || bytes[13..16]
            .iter()
            .chain(&bytes[160..CHECKSUM_AT])
            .any(|&b| b != 0)
    {
        return Some(Damage::Padding);
    }
    None
}

/// [`decode_fields`] takes exactly the records whose fields are in their
/// form, reads each field from its place, and refuses any other for its
/// first field out of form; a record it takes encodes back to its bytes but
/// the checksum's.
pub(crate) fn fields_hold(bytes: &[u8; RECORD_SIZE])
{
    fields_judged(bytes);
    fields_read(bytes);
}

/// [`decode_fields`] takes exactly the records whose fields are in their
/// form, and refuses any other for its first field out of form.
pub(crate) fn fields_judged(bytes: &[u8; RECORD_SIZE])
{
    assert_eq!(
        decode_fields(bytes).err(),
        fields_damage(bytes),
        "a record judged other than by its fields"
    );
}

/// A record [`decode_fields`] takes holds each field from its place, and
/// encodes back to its bytes but the checksum's.
pub(crate) fn fields_read(bytes: &[u8; RECORD_SIZE])
{
    let Ok(record) = decode_fields(bytes)
    else
    {
        return;
    };
    assert_eq!(record.owner.to_bytes()[..], bytes[16..32], "an owner read");
    assert_eq!(record.key.source.pin[..], bytes[32..96], "a pin read");
    let label = record.key.label;
    assert_eq!([label.len], [bytes[12]], "a label's length read");
    assert_eq!(label.bytes[..], bytes[96..160], "a label read");
    let kind = match record.key.kind
    {
        Kind::MachineProfile => 1,
        Kind::Space => 2,
    };
    let origin = match record.key.source.origin
    {
        Origin::Image => 1,
        Origin::Machine => 2,
    };
    assert_eq!(
        [kind, origin],
        [bytes[10], bytes[11]],
        "a kind or origin read"
    );
    assert_eq!(
        encode_fields(&record)[..CHECKSUM_AT],
        bytes[..CHECKSUM_AT],
        "a record with two encodings"
    );
}

/// A key no record of `records` holds.
fn absent_key(records: &[Record]) -> Key
{
    let mut key = Key {
        kind: Kind::Space,
        label: Label {
            len: 1,
            bytes: {
                let mut bytes = [0; LABEL_MAX];
                bytes[0] = b'a';
                bytes
            },
        },
        source: Source {
            origin: Origin::Image,
            pin: [0xa5; 64],
        },
    };
    // More pins than the registry holds records, so the walk ends.
    for n in 0..=u16::MAX
    {
        [key.source.pin[0], key.source.pin[1]] = n.to_le_bytes();
        if !records.iter().any(|record| record.key == key)
        {
            break;
        }
    }
    key
}

/// An owner no record of `records` holds.
fn absent_owner(records: &[Record]) -> OwnerId
{
    let mut bytes = [0x5a; 16];
    // More identifiers than the registry holds records, so the walk ends.
    for n in 0..=u16::MAX
    {
        [bytes[0], bytes[1]] = n.to_le_bytes();
        if !records
            .iter()
            .any(|record| record.owner.to_bytes() == bytes)
        {
            break;
        }
    }
    OwnerId::from_bytes(bytes)
}

/// [`Registry::read`] reads each record alone, in order, within its bound,
/// and its rules answer as they are stated on what it read.
fn registry_holds(input: &[u8])
{
    // A reservation refused leaves no reading to check.
    let Ok(registry) = Registry::read(input)
    else
    {
        return;
    };
    let mut records = Vec::new();
    let mut damage = Vec::new();
    for (index, chunk) in input.chunks(RECORD_SIZE).take(RECORDS_MAX).enumerate()
    {
        let outcome = match <&[u8; RECORD_SIZE]>::try_from(chunk)
        {
            Ok(bytes) => decode(bytes),
            Err(_) => Err(Damage::Short),
        };
        match outcome
        {
            Ok(record) => records.push(record),
            Err(why) => damage.push(Damaged { index, damage: why }),
        }
    }
    if input.len() > RECORDS_MAX * RECORD_SIZE
    {
        damage.push(Damaged {
            index: RECORDS_MAX,
            damage: Damage::PastBound,
        });
    }
    assert_eq!(
        registry.records(),
        records,
        "a record read other than alone"
    );
    assert_eq!(registry.damage(), damage, "damage read other than alone");

    finds_hold(&registry, &records);
    makes_hold(&registry, &records, &damage, input);
}

/// [`Registry::find`] gives each key `records` hold its owner by the rule, and
/// refuses it as a conflict once its owner is reserved.
fn finds_hold(registry: &Registry, records: &[Record])
{
    // The first record's owner reserved, as an image profile's would be.
    let reserved = records.first().map(|record| record.owner);
    let mut reserving = registry.clone();
    assert!(reserving.reserve(reserved).is_ok(), "an owner not reserved");
    for record in records
    {
        let holders = records.iter().filter(|r| r.key == record.key).count();
        let sharers = records.iter().filter(|r| r.owner == record.owner).count();
        let expected = if holders == 1 && sharers == 1
        {
            Ok(Some(record.owner))
        }
        else
        {
            Err(Refusal::Conflict)
        };
        assert_eq!(
            registry.find(&record.key),
            expected,
            "a recorded key's owner"
        );
        let expected = if Some(record.owner) == reserved
        {
            Err(Refusal::Conflict)
        }
        else
        {
            expected
        };
        assert_eq!(
            reserving.find(&record.key),
            expected,
            "a recorded key's owner beside a reserved one"
        );
    }
}

/// [`Registry::attach`] makes an owner for a key no record holds exactly when
/// the registry is undamaged and below its bound, writing the file as it was
/// then the new record, never takes a reserved owner, and leaves the registry
/// as it was when the write fails.
fn makes_hold(registry: &Registry, records: &[Record], damage: &[Damaged], input: &[u8])
{
    // The first record's owner reserved, as an image profile's would be.
    let reserved = records.first().map(|record| record.owner);
    let mut reserving = registry.clone();
    assert!(reserving.reserve(reserved).is_ok(), "an owner not reserved");
    let key = absent_key(records);
    let fresh = absent_owner(records);
    let expected = if !damage.is_empty()
    {
        Err(Refusal::Damaged)
    }
    else if records.len() >= RECORDS_MAX
    {
        Err(Refusal::Full)
    }
    else
    {
        Err(Refusal::Unwritten)
    };
    let mut failed = registry.clone();
    assert_eq!(
        failed.attach(key, fresh, |_| Err(())),
        expected,
        "a failed write"
    );
    assert_eq!(failed, *registry, "a failed write changed the registry");

    if let Some(owner) = reserved
        && expected == Err(Refusal::Unwritten)
    {
        let mut drawn = reserving.clone();
        assert_eq!(
            drawn.attach(key, owner, |_| Ok::<(), ()>(())),
            Err(Refusal::IdInUse),
            "a new owner drawn as a reserved one"
        );
    }

    let mut made = registry.clone();
    let mut written = Vec::new();
    let outcome = made.attach(key, fresh, |bytes| {
        written.extend_from_slice(bytes);
        Ok::<(), ()>(())
    });
    if expected == Err(Refusal::Unwritten)
    {
        assert_eq!(outcome, Ok(Attached::Made(fresh)));
        let (old, new) = written.split_at_checked(input.len()).unwrap_or_default();
        assert_eq!(old, input, "the file rewritten other than it was");
        let record = Record { owner: fresh, key };
        assert_eq!(new, encode(&record), "the new record");
        assert_eq!(made.find(&key), Ok(Some(fresh)), "a made owner not found");
    }
    else
    {
        assert_eq!(outcome, expected);
        assert_eq!(written, Vec::<u8>::new(), "a refused owner written");
    }
}
