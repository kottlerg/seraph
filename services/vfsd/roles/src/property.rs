// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/roles/src/property.rs

//! The contract of the resolutions as one property over any partitions,
//! [`roles_hold`], which the fuzz target `vfsd-roles` (`xtask/fuzz/targets`)
//! drives and the replay test of the checked-in inputs under `fuzz/vfsd-roles/`
//! runs on every `cargo xtask test` (docs/testing.md § Fuzzing).

use alloc::vec::Vec;

use ipc::blockd_labels::{MAX_PARTITIONS, PARTITION_WORDS, PartitionRecord};

use crate::{
    BootDiskError, BoundDisk, LookupError, PartitionDescriptor, PartitionLocation, find_boot_disk,
    lookup_on_disk, resolve_named,
};

/// The most partitions of an input the checks take as the wanted one.
const LOOKUPS: usize = 8;

/// The partitions `input` states, at most [`MAX_PARTITIONS`]: each run of
/// [`PARTITION_WORDS`] little-endian words that a record encodes.
#[must_use]
pub fn records(input: &[u8]) -> Vec<PartitionRecord>
{
    let (words, _) = input.as_chunks::<8>();
    let (records, _) = words.as_chunks::<PARTITION_WORDS>();
    records
        .iter()
        .filter_map(|words| PartitionRecord::from_words(&words.map(u64::from_le_bytes)))
        .take(MAX_PARTITIONS)
        .collect()
}

/// Check the resolutions of a role over a disk of the partitions `input` states
/// ([`records`]), with each of the first [`LOOKUPS`] as the one wanted.
///
/// # Panics
///
/// When a resolution breaks its contract on `input`: a defect of the crate.
pub fn roles_hold(input: &[u8])
{
    let entries = records(input);
    for wanted in entries.iter().take(LOOKUPS)
    {
        lookup_holds(&entries, wanted);
        boot_disk_holds(&entries, wanted);
        named_holds(&entries, wanted);
    }
}

/// The DPS priority of `entry`: attribute bits 48-63.
fn priority(entry: &PartitionRecord) -> u64
{
    entry.attributes.wrapping_shr(48)
}

/// The location of `entry` on the disk at position `disk`.
fn located(disk: usize, entry: &PartitionRecord) -> PartitionLocation
{
    PartitionLocation {
        disk,
        first_lba: entry.first_lba,
        length_lba: entry.length_lba,
    }
}

/// [`lookup_on_disk`] over `entries` finds `wanted`'s type on the disk it
/// is given: the one entry of its highest priority, or a tie when two share
/// it.
fn lookup_holds(entries: &[PartitionRecord], wanted: &PartitionRecord)
{
    let matching: Vec<&PartitionRecord> = entries
        .iter()
        .filter(|entry| entry.type_guid == wanted.type_guid)
        .collect();
    let top = matching
        .iter()
        .map(|entry| priority(entry))
        .max()
        .unwrap_or(0);
    let at_top: Vec<&&PartitionRecord> = matching
        .iter()
        .filter(|entry| priority(entry) == top)
        .collect();
    for disk in [0, 5]
    {
        match lookup_on_disk(disk, &wanted.type_guid, entries)
        {
            Ok(found) =>
            {
                assert_eq!(at_top.len(), 1, "a tie at the top priority was resolved");
                assert!(
                    at_top.iter().any(|entry| located(disk, entry) == found),
                    "the lookup returned a partition below the top priority, or off its disk"
                );
            }
            Err(LookupError::DuplicateTie) =>
            {
                assert!(at_top.len() > 1, "a lone partition was called a tie");
            }
            Err(
                error @ (LookupError::NotFound
                | LookupError::WrongType
                | LookupError::Elsewhere { .. }),
            ) =>
            {
                assert_eq!(
                    error,
                    LookupError::NotFound,
                    "a lookup by type reported a wrong type or another disk"
                );
                assert!(matching.is_empty(), "a present type was not found");
            }
        }
    }
}

/// [`find_boot_disk`] with `wanted` as the described ESP finds the disk of
/// `entries` only at the reported location, whatever other disks carry it,
/// and finds none when two at the location carry it, or when the description
/// differs from every entry in one field.
fn boot_disk_holds(entries: &[PartitionRecord], wanted: &PartitionRecord)
{
    type Loc = (u16, u8, u8, u8);
    let (here, there): (Loc, Loc) = ((0, 0, 3, 0), (1, 0, 3, 0));
    let esp = PartitionDescriptor {
        type_guid: wanted.type_guid,
        unique_guid: wanted.unique_guid,
        number: wanted.number,
        first_lba: wanted.first_lba,
        length_lba: wanted.length_lba,
    };
    let find = |location: Option<&Loc>,
                esp: &PartitionDescriptor,
                disks: &[(Option<&Loc>, &[PartitionRecord])]| {
        find_boot_disk(location, esp, disks.iter().copied())
    };
    assert_eq!(
        find(
            Some(&here),
            &esp,
            &[
                (Some(&there), entries),
                (None, entries),
                (Some(&here), entries)
            ]
        ),
        Ok(2),
        "the disk at the location carrying the ESP was not the boot disk"
    );
    assert_eq!(
        find(
            Some(&here),
            &esp,
            &[(Some(&here), entries), (Some(&here), entries)]
        ),
        Err(BootDiskError::Ambiguous),
        "two disks at the location carrying the ESP left a boot disk"
    );
    assert_eq!(
        find(
            Some(&here),
            &esp,
            &[(Some(&there), entries), (None, entries)]
        ),
        Err(BootDiskError::NoDiskAtLocation),
        "a disk at another location stood in for the boot disk"
    );
    assert_eq!(
        find(None, &esp, &[(Some(&there), entries)]),
        Ok(0),
        "with no location, the one disk carrying the ESP was not the boot disk"
    );
    let mut renumbered = esp;
    renumbered.number = esp.number.wrapping_add(1);
    let carried = entries.iter().any(|entry| {
        entry.number == renumbered.number
            && entry.type_guid == esp.type_guid
            && entry.unique_guid == esp.unique_guid
            && entry.first_lba == esp.first_lba
            && entry.length_lba == esp.length_lba
    });
    assert_eq!(
        find(Some(&here), &renumbered, &[(Some(&here), entries)]),
        if carried
        {
            Ok(0)
        }
        else
        {
            Err(BootDiskError::NotCarried)
        },
        "a disk was taken for a partition it does not carry"
    );
}

/// [`resolve_named`] of `wanted`'s unique GUID under its type reads only the
/// place a statement binds it to (the boot disk, or the disks at a location):
/// it takes the one typed match there over any copy outside it, ties two
/// there, refuses one there of another type, and with none there reports a
/// typed one outside it as seen there, never taking it.
fn named_holds(entries: &[PartitionRecord], wanted: &PartitionRecord)
{
    const A: u8 = 1;
    const B: u8 = 2;
    let typed: Vec<&PartitionRecord> = entries
        .iter()
        .filter(|entry| {
            entry.unique_guid == wanted.unique_guid && entry.type_guid == wanted.type_guid
        })
        .collect();
    let empty: &[PartitionRecord] = &[];
    let resolve = |type_guid: &[u8; 16],
                   bound: BoundDisk<u8>,
                   boot_disk: usize,
                   disks: &[(Option<&u8>, &[PartitionRecord])]| {
        resolve_named(
            type_guid,
            &wanted.unique_guid,
            &bound,
            boot_disk,
            disks.iter().copied(),
        )
    };
    let one = |disk: usize| match typed.as_slice()
    {
        [entry] => Ok(located(disk, entry)),
        _ => Err(LookupError::DuplicateTie),
    };
    let wanted_type = &wanted.type_guid;
    assert_eq!(
        resolve(
            wanted_type,
            BoundDisk::Boot,
            1,
            &[(Some(&A), entries), (Some(&B), entries)]
        ),
        one(1),
        "the boot disk's named partition was not taken over its copy"
    );
    assert_eq!(
        resolve(
            wanted_type,
            BoundDisk::At(B),
            0,
            &[(Some(&A), entries), (Some(&B), entries)]
        ),
        one(1),
        "a named partition at its location was not taken over a copy elsewhere"
    );
    assert_eq!(
        resolve(
            wanted_type,
            BoundDisk::At(B),
            0,
            &[(Some(&A), entries), (Some(&B), empty), (None, entries)]
        ),
        Err(LookupError::Elsewhere { disk: 0 }),
        "a named partition off its location was taken, or not reported seen there"
    );
    assert_eq!(
        resolve(
            wanted_type,
            BoundDisk::At(B),
            0,
            &[(Some(&B), entries), (Some(&B), entries)]
        ),
        Err(LookupError::DuplicateTie),
        "a named partition on two disks at its location was resolved"
    );
    let mut other_type = wanted.type_guid;
    if let Some(byte) = other_type.first_mut()
    {
        *byte ^= 1;
    }
    let retyped = entries
        .iter()
        .any(|entry| entry.unique_guid == wanted.unique_guid && entry.type_guid == other_type);
    if !retyped
    {
        assert_eq!(
            resolve(&other_type, BoundDisk::At(A), 0, &[(Some(&A), entries)]),
            Err(LookupError::WrongType),
            "a named partition was taken under another type"
        );
        assert_eq!(
            resolve(&other_type, BoundDisk::At(B), 0, &[(Some(&A), entries)]),
            Err(LookupError::NotFound),
            "a partition of another type outside the place bore on the role"
        );
    }
}
