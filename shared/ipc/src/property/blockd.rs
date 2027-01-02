// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/blockd.rs

//! blockd's protocol: the request gate decides each request on its table
//! ([`blockd_labels::TABLE`]), and vfsd reads the disk and partition records of a
//! blockd it does not trust ([`DiskRecord::from_words`],
//! [`PartitionRecord::from_words`]).

use super::Input;
use crate::blk_location::SubLocation;
use crate::blockd_labels::{
    self, DISK_WORDS, DiskRecord, DiskState, MAX_DISKS_PER_SERVER, MAX_PARTITIONS, PARTITION_WORDS,
    PartitionRecord,
};

/// The checks of blockd's protocol on `input`: on its message, and on its first
/// data words as each record.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&blockd_labels::TABLE);
    disk_record_holds(&core::array::from_fn(|at| input.datum(at)));
    partition_record_holds(&core::array::from_fn(|at| input.datum(at)));
}

/// [`DiskRecord::from_words`] of `words` takes exactly the words a record has: a
/// state from 1 to 3, a disk number and a partition count within their bounds, no
/// partition of a disk that is not held, a PCI location in the low 32 bits under
/// bit 32, or zero, and a sub-location's words. Each record writes the same words.
pub(crate) fn disk_record_holds(words: &[u64; DISK_WORDS])
{
    let &[state, _, number, at, count, kind, first, second] = words;
    let stands = (1..=3).contains(&state)
        && number < MAX_DISKS_PER_SERVER
        && (at == 0 || at >> 32 == 1)
        && count <= MAX_PARTITIONS as u64
        && (count == 0 || state == 2)
        && SubLocation::from_words([kind, first, second]).is_some();
    let got = DiskRecord::from_words(words);
    assert!(
        got.is_some() == stands,
        "a disk record was taken out of its form, or refused in it"
    );
    if let Some(got) = got
    {
        assert!(
            got.to_words() == *words && (got.state == DiskState::Held) == (state == 2),
            "a disk record does not write back"
        );
    }
}

/// [`PartitionRecord::from_words`] of `words` takes exactly the words a record
/// has: a type GUID not all zero, a range of at least one block whose last block a
/// `u64` holds, and a number from 1 to `u32::MAX`. Each record writes the same
/// words.
pub(crate) fn partition_record_holds(words: &[u64; PARTITION_WORDS])
{
    let &[type_low, type_high, _, _, first, length, _, number] = words;
    let end = u128::from(first).saturating_add(u128::from(length));
    let stands = (type_low != 0 || type_high != 0)
        && length != 0
        && end <= 1 << 64
        && (1..=u64::from(u32::MAX)).contains(&number);
    let got = PartitionRecord::from_words(words);
    assert!(
        got.is_some() == stands,
        "a partition record was taken out of its form, or refused in it"
    );
    assert!(
        got.is_none_or(|got| got.to_words() == *words),
        "a partition record does not write back"
    );
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::super::seeds::named_seeds;
    use crate::blockd_labels::{DISK_WORDS, DiskRecord, PARTITION_WORDS, PartitionRecord};

    // Defect caught: no seed that is a record of either kind, so the search starts
    // from no input either read takes.
    #[test]
    fn the_seeds_hold_a_record_of_each_kind()
    {
        let seeds = named_seeds();
        let words = |name: &str| {
            let (_, bytes) = seeds.iter().find(|(seed, _)| seed == name).unwrap();
            let words: Vec<u64> = bytes[48..]
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word))
                .collect();
            words
        };
        let disk: [u64; DISK_WORDS] = words("blockd-disk-record").try_into().unwrap();
        assert!(DiskRecord::from_words(&disk).is_some());
        let partition: [u64; PARTITION_WORDS] =
            words("blockd-partition-record").try_into().unwrap();
        assert!(PartitionRecord::from_words(&partition).is_some());
    }
}
