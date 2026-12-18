// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/owners/src/sequence.rs

//! The record of the highest provisioning-statement `sequence` sessiond has
//! applied (docs/session-supervision.md § The configuration reader): one
//! [`SIZE`]-byte record at [`PATH`], in sessiond's machine state beside the
//! owner registry, read once at start and rewritten after each apply. sessiond
//! refuses a statement whose `sequence` is below the recorded one. An absent
//! record is no floor, a machine's first statement; a damaged one refuses
//! every statement until the statement's writer rewrites or removes it with
//! the statement (docs/signing.md § Scopes). The format, byte by byte, is
//! services/sessiond/docs/owner-registry.md § The sequence record's.

use crate::crc32c;

/// The record's path, in sessiond's state directory.
pub const PATH: &str = "/data/machine/state/sessiond/statement";

/// The size of the record in bytes.
pub const SIZE: usize = 32;

/// The record's first bytes.
pub const MAGIC: [u8; 8] = *b"SRPHSSEQ";

/// The record version this crate writes and reads.
pub const VERSION: u16 = 1;

/// The offset of the version, a `u16` in little-endian order.
const VERSION_AT: usize = 8;
/// The offset of the sequence, a `u64` in little-endian order, after six
/// bytes held at zero.
const SEQUENCE_AT: usize = 16;
/// The offset of the CRC-32C of every byte before it, in little-endian order,
/// after which the record's last four bytes are held at zero.
const CHECKSUM_AT: usize = 24;

/// Why the record does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Damage
{
    /// The file is not [`SIZE`] bytes.
    Size,
    /// The stored CRC-32C is not the CRC-32C of the bytes before it.
    Checksum,
    /// The record does not begin with [`MAGIC`].
    Magic,
    /// The version is not [`VERSION`].
    Version,
    /// A byte the format holds at zero is not zero.
    Padding,
}

/// Copy `bytes` into `out` at `at`; the offsets are the format's.
fn put(out: &mut [u8; SIZE], at: usize, bytes: &[u8])
{
    if let Some(to) = out.get_mut(at..at.saturating_add(bytes.len()))
    {
        to.copy_from_slice(bytes);
    }
}

/// The `N` bytes of `record` at `at`; the offsets are the format's.
fn field<const N: usize>(record: &[u8; SIZE], at: usize) -> [u8; N]
{
    let mut out = [0u8; N];
    if let Some(from) = record.get(at..at.saturating_add(N))
    {
        out.copy_from_slice(from);
    }
    out
}

/// The record of `sequence`.
#[must_use]
pub fn encode(sequence: u64) -> [u8; SIZE]
{
    let mut out = [0u8; SIZE];
    put(&mut out, 0, &MAGIC);
    put(&mut out, VERSION_AT, &VERSION.to_le_bytes());
    put(&mut out, SEQUENCE_AT, &sequence.to_le_bytes());
    let sum = crc32c(out.get(..CHECKSUM_AT).unwrap_or_default());
    put(&mut out, CHECKSUM_AT, &sum.to_le_bytes());
    out
}

/// The sequence the file `bytes` records. A record decodes exactly when
/// [`encode`] writes its bytes.
///
/// # Errors
///
/// [`Damage::Size`], then [`Damage::Checksum`], then the first field out
/// of its form.
pub fn decode(bytes: &[u8]) -> Result<u64, Damage>
{
    let record: &[u8; SIZE] = bytes.try_into().map_err(|_| Damage::Size)?;
    let stored = u32::from_le_bytes(field(record, CHECKSUM_AT));
    if crc32c(record.get(..CHECKSUM_AT).unwrap_or_default()) != stored
    {
        return Err(Damage::Checksum);
    }
    decode_fields(record)
}

/// The sequence `record` holds once its checksum has matched: its magic,
/// its version and the bytes held at zero, in that order.
///
/// # Errors
///
/// [`Damage::Magic`], [`Damage::Version`], [`Damage::Padding`].
pub(crate) fn decode_fields(record: &[u8; SIZE]) -> Result<u64, Damage>
{
    if field::<8>(record, 0) != MAGIC
    {
        return Err(Damage::Magic);
    }
    if u16::from_le_bytes(field(record, VERSION_AT)) != VERSION
    {
        return Err(Damage::Version);
    }
    let held = [
        VERSION_AT.saturating_add(2)..SEQUENCE_AT,
        CHECKSUM_AT.saturating_add(4)..SIZE,
    ];
    if held.into_iter().any(|range| {
        record
            .get(range)
            .is_none_or(|bytes| bytes.iter().any(|&b| b != 0))
    })
    {
        return Err(Damage::Padding);
    }
    Ok(u64::from_le_bytes(field(record, SEQUENCE_AT)))
}

/// The sequence decoder, proved over every input. [`decode`] is the size
/// check, the CRC-32C of the record's first 24 bytes compared with the stored
/// one, then [`decode_fields`], which
/// `every_sequence_record_is_judged_by_its_fields` proves over every 32
/// bytes. The CRC-32C is the registry's fold of `crc32c_update`, proved by
/// its step in the crate root's proofs; the fold and the compare are the loop
/// and the read the replay test and the fuzz target check, as the property
/// compares each record's checksum with one computed bit by bit.
#[cfg(kani)]
mod proofs
{
    use super::SIZE;
    use crate::property;

    /// Every record's 32 bytes are judged by their fields: the magic, the
    /// version, the bytes held at zero, and the sequence read from its
    /// place. The longest walk is the 6 bytes held at zero after the
    /// version.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_sequence_record_is_judged_by_its_fields()
    {
        let bytes: [u8; SIZE] = kani::any();
        property::sequence_fields_hold(&bytes);
    }
}

#[cfg(test)]
mod tests
{
    use super::{Damage, SIZE, decode, encode};

    #[test]
    fn a_sequence_reads_back_as_written()
    {
        for sequence in [0, 1, 7, u64::MAX]
        {
            assert_eq!(decode(&encode(sequence)), Ok(sequence));
        }
    }

    #[test]
    fn every_bit_flip_is_refused()
    {
        let record = encode(0x0123_4567_89ab_cdef);
        for bit in 0..SIZE * 8
        {
            let mut flipped = record;
            if let Some(byte) = flipped.get_mut(bit / 8)
            {
                *byte ^= 1 << (bit % 8);
            }
            assert!(decode(&flipped).is_err(), "bit {bit}");
        }
    }

    #[test]
    fn a_file_of_another_size_is_refused()
    {
        let record = encode(3);
        assert_eq!(
            decode(record.get(..SIZE - 1).unwrap_or_default()),
            Err(Damage::Size)
        );
        assert_eq!(decode(&[]), Err(Damage::Size));
        let mut long = record.to_vec();
        long.push(0);
        assert_eq!(decode(&long), Err(Damage::Size));
    }
}
