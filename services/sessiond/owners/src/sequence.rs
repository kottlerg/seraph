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
//!
//! [`Bounds`] holds what a statement's `sequence` is compared with: the
//! recorded [`Floor`], and the mark, the highest `sequence` a session of
//! this boot was started on.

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

/// The floor a statement's `sequence` is held to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Floor
{
    /// No record: the machine's first statement, which any `sequence`
    /// passes.
    Absent,
    /// The recorded `sequence`, which a statement's must reach.
    At(u64),
    /// The record did not read or decode: every statement is refused until
    /// it is rewritten or removed with the statement.
    Damaged,
}

/// What the `sequence` of a statement sessiond opens is held to: the
/// [`Floor`], which outlives the boot, and the mark, which does not. A
/// session runs on the statement it finds, which sessiond need not have
/// applied: one put in place after the boot's read is applied by the next
/// boot, and a boot's sessions start before its read. The mark orders the
/// statements such sessions run on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds
{
    floor: Floor,
    /// The highest `sequence` a session of this boot was started on; 0
    /// before the first.
    mark: u64,
}

impl Bounds
{
    /// The bounds at sessiond's start, before any session.
    #[must_use]
    pub const fn new(floor: Floor) -> Self
    {
        Self { floor, mark: 0 }
    }

    /// Whether a statement of `sequence` reaches the floor and the mark.
    #[must_use]
    pub const fn passes(&self, sequence: u64) -> bool
    {
        let floor = match self.floor
        {
            Floor::Absent => true,
            Floor::At(floor) => sequence >= floor,
            Floor::Damaged => false,
        };
        floor && sequence >= self.mark
    }

    /// Whether a session starts on a statement of `sequence`, which must
    /// pass ([`Self::passes`]); one that does raises the mark to it.
    pub const fn start(&mut self, sequence: u64) -> bool
    {
        let passes = self.passes(sequence);
        if passes
        {
            self.mark = sequence;
        }
        passes
    }

    /// Whether the floor is below `sequence`, an applied statement's, so
    /// the record is to be written.
    #[must_use]
    pub const fn records(&self, sequence: u64) -> bool
    {
        !matches!(self.floor, Floor::At(at) if at >= sequence)
    }

    /// Raise the floor to `sequence`, once the record holds it.
    pub const fn recorded(&mut self, sequence: u64)
    {
        if self.records(sequence)
        {
            self.floor = Floor::At(sequence);
        }
    }
}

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
    use super::{Bounds, Damage, Floor, SIZE, decode, encode};

    // Defect caught: a mark that no session's start raises, that a refused
    // start or a read raises, that takes the floor's record for written, or
    // that lets a statement older than a session's pass.
    #[test]
    fn a_statement_older_than_a_sessions_is_refused()
    {
        let mut bounds = Bounds::new(Floor::Absent);
        assert!(bounds.passes(0) && bounds.passes(9));
        assert!(bounds.start(5));
        assert!(!bounds.passes(4) && bounds.passes(5) && bounds.passes(9));
        assert!(!bounds.start(4));
        assert!(bounds.start(5) && bounds.start(7));
        assert!(!bounds.start(5));
        assert!(bounds.records(7), "the mark is no record");
        bounds.recorded(7);
        assert!(!bounds.records(7) && !bounds.records(6) && bounds.records(8));
    }

    // Defect caught: a floor that lets a statement below the record pass,
    // that falls, or that a damaged record does not close.
    #[test]
    fn a_statement_below_the_floor_is_refused()
    {
        let mut bounds = Bounds::new(Floor::At(3));
        assert!(!bounds.start(2) && bounds.passes(3));
        bounds.recorded(2);
        assert!(!bounds.passes(2));
        bounds.recorded(4);
        assert!(!bounds.passes(3) && bounds.start(4));
        let mut damaged = Bounds::new(Floor::Damaged);
        assert!(!damaged.start(0) && !damaged.start(u64::MAX));
        assert!(damaged.records(0));
    }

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
