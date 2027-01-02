// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/roles/src/lib.rs

//! vfsd's choice of the partition that takes a role, over the partitions of the
//! disks it knows of.
//!
//! Finds the boot disk ([`find_boot_disk`]), resolves a role's partition by type
//! GUID on one disk with Discoverable-Partitions-Specification priority
//! tie-breaking ([`lookup_on_disk`]), and resolves a partition the storage
//! statement names by its unique GUID ([`resolve_named`]). The rules are
//! docs/storage.md § GPT Role-GUID Discovery's. The crate reads no partition table
//! and performs no I/O: it takes the partitions as the records they come to vfsd in
//! (`ipc::blockd_labels::PartitionRecord`), and a disk's location as whatever its
//! caller compares disks by, so the choice is host-tested (see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

#[cfg(any(test, kani, fuzzing))]
extern crate alloc;

#[cfg(any(test, kani, fuzzing))]
pub mod property;

use ipc::blockd_labels::PartitionRecord;

/// Failure modes of a role's resolution: [`lookup_on_disk`] and
/// [`resolve_named`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError
{
    /// No partition the resolution reads carries the requested type GUID (or,
    /// for a named partition, the requested unique GUID, in its place or a
    /// typed one outside it).
    NotFound,
    /// Two or more partitions answer equally: by the lookup, two share the
    /// highest DPS priority (attribute bits 48-63); by the named resolution,
    /// two carry the named unique GUID and the role's type GUID in the place
    /// the statement binds it to. The caller must not pick arbitrarily.
    DuplicateTie,
    /// The named unique GUID is carried, in the place the named resolution
    /// reads, only by partitions of another type GUID than the role's.
    WrongType,
    /// The named partition is not in the place the statement binds it to,
    /// and a disk outside it, at position `disk`, carries a partition of
    /// the unique GUID and the role's type GUID: the named disk moved, or a
    /// copy of it is attached. The role is not taken.
    Elsewhere
    {
        /// Position of the first such disk in the sequence the caller
        /// passed.
        disk: usize,
    },
}

/// Where a resolution found a partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionLocation
{
    /// Position of the disk holding the partition in the sequence the
    /// caller passed.
    pub disk: usize,
    /// The partition's first LBA, in that disk's logical blocks.
    pub first_lba: u64,
    /// The partition's length in that disk's logical blocks.
    pub length_lba: u64,
}

impl PartitionLocation
{
    /// The location of `entry`, on the disk at position `disk`.
    #[must_use]
    pub fn of(disk: usize, entry: &PartitionRecord) -> Self
    {
        Self {
            disk,
            first_lba: entry.first_lba,
            length_lba: entry.length_lba,
        }
    }
}

/// Look up a partition by GPT type GUID among one disk's `entries`, the
/// disk at position `disk`, using DPS-style priority tie-breaking.
///
/// "Priority" is bits 48-63 of the partition attribute u64. The
/// highest-priority match wins; an exact tie at the highest priority between
/// two or more partitions is a configuration error rather than an arbitrary
/// choice. The lookup reads one disk: which disk may hold a role is the
/// caller's decision ([`find_boot_disk`], [`resolve_named`]), never the
/// priority a disk's own GPT claims.
///
/// # Errors
/// Returns [`LookupError::NotFound`] when no partition carries
/// `type_guid`, or [`LookupError::DuplicateTie`] when two or more matches
/// share the highest priority.
pub fn lookup_on_disk(
    disk: usize,
    type_guid: &[u8; 16],
    entries: &[PartitionRecord],
) -> Result<PartitionLocation, LookupError>
{
    let mut pick = Pick::default();
    for entry in entries.iter().filter(|entry| &entry.type_guid == type_guid)
    {
        pick.consider(PartitionLocation::of(disk, entry), priority(entry));
    }
    pick.result()
}

/// The DPS priority of `entry`: attribute bits 48-63.
fn priority(entry: &PartitionRecord) -> u16
{
    ((entry.attributes >> 48) & 0xFFFF) as u16
}

/// What [`lookup_on_disk`] has found among the matches it has considered:
/// the first of the highest priority, and whether another shares that
/// priority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pick
{
    best: Option<(PartitionLocation, u16)>,
    tied: bool,
}

impl Pick
{
    /// Take one more match, at `location` with `priority`, into account.
    fn consider(&mut self, location: PartitionLocation, priority: u16)
    {
        match self.best
        {
            None => self.best = Some((location, priority)),
            Some((_, best)) if priority > best =>
            {
                self.best = Some((location, priority));
                self.tied = false;
            }
            Some((_, best)) if priority == best => self.tied = true,
            Some(_) =>
            {}
        }
    }

    /// The lookup's answer over the matches considered.
    fn result(self) -> Result<PartitionLocation, LookupError>
    {
        if self.tied
        {
            return Err(LookupError::DuplicateTie);
        }
        self.best
            .map(|(location, _)| location)
            .ok_or(LookupError::NotFound)
    }
}

/// A partition as the firmware's device path names the one the bootloader
/// was loaded from: the UEFI `HardDrive` node's partition number, start,
/// size and unique partition GUID, and the type GUID a boot ESP carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionDescriptor
{
    /// The partition type GUID, in on-disk byte order.
    pub type_guid: [u8; 16],
    /// The unique partition GUID, in on-disk byte order.
    pub unique_guid: [u8; 16],
    /// The 1-based GPT partition number.
    pub number: u32,
    /// The partition's first LBA.
    pub first_lba: u64,
    /// The partition's length in logical blocks.
    pub length_lba: u64,
}

impl PartitionDescriptor
{
    /// Whether `entry` is the partition this describes: every field equal.
    #[must_use]
    pub fn names(&self, entry: &PartitionRecord) -> bool
    {
        entry.number == self.number
            && entry.type_guid == self.type_guid
            && entry.unique_guid == self.unique_guid
            && entry.first_lba == self.first_lba
            && entry.length_lba == self.length_lba
    }

    /// Whether one of a disk's `entries` is the partition this describes.
    /// Entries carry distinct partition numbers, so at most one is.
    #[must_use]
    pub fn on(&self, entries: &[PartitionRecord]) -> bool
    {
        entries.iter().any(|entry| self.names(entry))
    }
}

/// Why [`find_boot_disk`] found no boot disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootDiskError
{
    /// No disk is at the reported location (with no location reported: no
    /// disk at all).
    NoDiskAtLocation,
    /// A disk is at the location (with none reported: a disk is held), but
    /// none of them carries the described partition.
    NotCarried,
    /// Two or more disks at the location (with none reported: anywhere) carry
    /// the described partition.
    Ambiguous,
}

impl core::fmt::Display for BootDiskError
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        f.write_str(match self
        {
            Self::NoDiskAtLocation => "no disk at the reported location",
            Self::NotCarried => "no disk at the location carries the boot ESP",
            Self::Ambiguous => "two or more disks at the location carry the boot ESP",
        })
    }
}

/// The boot disk among `disks`, each given as its location and its used
/// partition entries: the one disk at `location` that carries the partition
/// `esp` describes. With no `location` (a boot controller with none), every
/// disk is a candidate and the one that carries it is the boot disk.
///
/// The location is compared whole: a disk at another location never stands
/// in, whatever it carries, and a disk with no location matches only when
/// none is reported. Returns the disk's position in `disks`.
///
/// # Errors
/// [`BootDiskError`] names why there is none: no candidate, no candidate
/// carrying the partition, or more than one.
pub fn find_boot_disk<'a, L: PartialEq + 'a>(
    location: Option<&L>,
    esp: &PartitionDescriptor,
    disks: impl IntoIterator<Item = (Option<&'a L>, &'a [PartitionRecord])>,
) -> Result<usize, BootDiskError>
{
    let mut pick = BootDiskPick::default();
    for (disk, (at, entries)) in disks.into_iter().enumerate()
    {
        let seen = if !is_candidate(location, at)
        {
            BootDiskSeen::Elsewhere
        }
        else if esp.on(entries)
        {
            BootDiskSeen::Carrying
        }
        else
        {
            BootDiskSeen::Candidate
        };
        pick.consider(disk, seen);
    }
    pick.result()
}

/// Whether a disk at `at` is a boot-disk candidate for the reported
/// `location`: it is at that location, compared whole; with none reported,
/// every disk is.
#[must_use]
pub fn is_candidate<L: PartialEq>(location: Option<&L>, at: Option<&L>) -> bool
{
    location.is_none_or(|wanted| at == Some(wanted))
}

/// What [`find_boot_disk`] learns of one disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootDiskSeen
{
    /// The disk is not a candidate.
    Elsewhere,
    /// The disk is a candidate that does not carry the described partition.
    Candidate,
    /// The disk is a candidate that carries it.
    Carrying,
}

/// What [`find_boot_disk`] has found among the disks it has considered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BootDiskPick
{
    /// A candidate was seen.
    candidate: bool,
    /// The first candidate that carries the partition.
    found: Option<usize>,
    /// A second candidate carries it.
    ambiguous: bool,
}

impl BootDiskPick
{
    /// Take disk `disk` into account, as `seen`.
    fn consider(&mut self, disk: usize, seen: BootDiskSeen)
    {
        match seen
        {
            BootDiskSeen::Elsewhere =>
            {}
            BootDiskSeen::Candidate => self.candidate = true,
            BootDiskSeen::Carrying =>
            {
                self.candidate = true;
                if self.found.is_some()
                {
                    self.ambiguous = true;
                }
                else
                {
                    self.found = Some(disk);
                }
            }
        }
    }

    /// The search's answer over the disks considered.
    fn result(self) -> Result<usize, BootDiskError>
    {
        if self.ambiguous
        {
            return Err(BootDiskError::Ambiguous);
        }
        match (self.found, self.candidate)
        {
            (Some(disk), _) => Ok(disk),
            (None, true) => Err(BootDiskError::NotCarried),
            (None, false) => Err(BootDiskError::NoDiskAtLocation),
        }
    }
}

/// The disk a signed statement binds a named partition to: the boot disk,
/// or the disk at a location of type `L` (a PCI function's), compared whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundDisk<L>
{
    /// The boot disk ([`find_boot_disk`]), wherever it is.
    Boot,
    /// Every disk at this location.
    At(L),
}

/// Whether the disk at position `disk`, at `location` when it has one, is
/// in the place `bound` names: the boot disk when it is `boot_disk`, a
/// location when the disk's equals it whole. A disk with no location is at
/// none.
fn in_place<L: PartialEq>(
    bound: &BoundDisk<L>,
    boot_disk: usize,
    disk: usize,
    location: Option<&L>,
) -> bool
{
    match bound
    {
        BoundDisk::Boot => disk == boot_disk,
        BoundDisk::At(at) => location == Some(at),
    }
}

/// Resolve a role a signed statement names: the partition of unique GUID
/// `unique_guid` that carries the role's `type_guid`, on the disk the
/// statement binds it to (`bound`): the boot disk, at position `boot_disk`
/// in `disks`, or the disks at a location. Each of `disks` is a disk's
/// location, when it has one, and its partitions.
///
/// The resolution reads that place alone. A partition carrying the unique
/// GUID on any other disk never takes the role and never denies it, so a
/// copy of a disk attached beside it is inert, and one partition named on a
/// disk that is not in its place leaves the role unresolved: the role is
/// never taken from a disk the statement does not name. A partition there
/// carrying the unique GUID under another type GUID never takes the role,
/// and two typed matches there leave it unresolved.
///
/// # Errors
/// [`LookupError::DuplicateTie`] when two typed matches are in the
/// place; with none there, [`LookupError::WrongType`] when one of
/// another type is, else [`LookupError::Elsewhere`] naming the first
/// disk outside it that carries a typed match, else
/// [`LookupError::NotFound`].
pub fn resolve_named<'a, L: PartialEq + 'a>(
    type_guid: &[u8; 16],
    unique_guid: &[u8; 16],
    bound: &BoundDisk<L>,
    boot_disk: usize,
    disks: impl IntoIterator<Item = (Option<&'a L>, &'a [PartitionRecord])>,
) -> Result<PartitionLocation, LookupError>
{
    let mut pick = NamedPick::default();
    for (disk, (location, entries)) in disks.into_iter().enumerate()
    {
        let here = in_place(bound, boot_disk, disk, location);
        for entry in entries
            .iter()
            .filter(|entry| &entry.unique_guid == unique_guid)
        {
            let seen = match (here, &entry.type_guid == type_guid)
            {
                (true, true) => NamedSeen::InPlace,
                (true, false) => NamedSeen::Mistyped,
                (false, true) => NamedSeen::Elsewhere,
                (false, false) => continue,
            };
            pick.consider(PartitionLocation::of(disk, entry), seen);
        }
    }
    pick.result()
}

/// One place's matches for [`NamedPick`]: the first, and whether there
/// was another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Matches
{
    first: Option<PartitionLocation>,
    more: bool,
}

impl Matches
{
    fn add(&mut self, location: PartitionLocation)
    {
        if self.first.is_some()
        {
            self.more = true;
        }
        else
        {
            self.first = Some(location);
        }
    }
}

/// What [`resolve_named`] learns of one partition carrying the unique GUID
/// that bears on the role: one in the bound place, or a typed one outside
/// it. A partition of another type outside the place bears on nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NamedSeen
{
    /// It carries another type GUID than the role's, in the place.
    Mistyped,
    /// It carries the role's type GUID, in the place.
    InPlace,
    /// It carries the role's type GUID, on a disk outside the place.
    Elsewhere,
}

/// What [`resolve_named`] has found among the partitions carrying the
/// unique GUID it has considered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NamedPick
{
    /// The typed matches in the place.
    here: Matches,
    /// The disk of the first typed match outside it.
    elsewhere: Option<usize>,
    /// A match of another type GUID was seen in the place.
    mistyped: bool,
}

impl NamedPick
{
    /// Take one partition carrying the unique GUID into account: its
    /// location, and what it is (`seen`).
    fn consider(&mut self, location: PartitionLocation, seen: NamedSeen)
    {
        match seen
        {
            NamedSeen::Mistyped => self.mistyped = true,
            NamedSeen::InPlace => self.here.add(location),
            NamedSeen::Elsewhere =>
            {
                self.elsewhere.get_or_insert(location.disk);
            }
        }
    }

    /// The resolution's answer over the partitions considered.
    fn result(self) -> Result<PartitionLocation, LookupError>
    {
        match (self.here, self.elsewhere)
        {
            (Matches { more: true, .. }, _) => Err(LookupError::DuplicateTie),
            (
                Matches {
                    first: Some(location),
                    ..
                },
                _,
            ) => Ok(location),
            (Matches { first: None, .. }, _) if self.mistyped => Err(LookupError::WrongType),
            (Matches { first: None, .. }, Some(disk)) => Err(LookupError::Elsewhere { disk }),
            (Matches { first: None, .. }, None) => Err(LookupError::NotFound),
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The checked-in inputs under fuzz/vfsd-roles/.
    fn fuzz_inputs() -> Vec<Vec<u8>>
    {
        ["seeds", "regressions"]
            .iter()
            .filter_map(|kind| {
                let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("fuzz/vfsd-roles")
                    .join(kind);
                std::fs::read_dir(dir).ok()
            })
            .flatten()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .collect()
    }

    // Defect caught: a change that breaks the contract on an input the fuzz target
    // once found or started from; and seeds that no longer hold two partitions of
    // one type, so the search starts from no tie and no choice by priority.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_contract()
    {
        let inputs = fuzz_inputs();
        for bytes in &inputs
        {
            property::roles_hold(bytes);
        }
        assert!(inputs.iter().any(|bytes| {
            let records = property::records(bytes);
            records.iter().enumerate().any(|(at, record)| {
                records
                    .iter()
                    .skip(at + 1)
                    .any(|other| other.type_guid == record.type_guid)
            })
        }));
    }

    /// Partition number `number` of type GUID `[tg; 16]`, unique GUID
    /// `[uuid; 16]`, at `first_lba` for `length_lba` blocks, with DPS
    /// priority `priority`.
    fn entry(
        number: u32,
        tg: u8,
        uuid: u8,
        first_lba: u64,
        length_lba: u64,
        priority: u64,
    ) -> PartitionRecord
    {
        PartitionRecord {
            type_guid: [tg; 16],
            unique_guid: [uuid; 16],
            first_lba,
            length_lba,
            attributes: priority << 48,
            number,
        }
    }

    /// A partition of type GUID `[tg; 16]` with DPS priority `priority`.
    fn part(tg: u8, first_lba: u64, length_lba: u64, priority: u64) -> PartitionRecord
    {
        entry(1, tg, 0, first_lba, length_lba, priority)
    }

    fn at(disk: usize, first_lba: u64, length_lba: u64) -> PartitionLocation
    {
        PartitionLocation {
            disk,
            first_lba,
            length_lba,
        }
    }

    #[test]
    fn lookup_returns_not_found_when_no_entry_matches()
    {
        let parts = [part(0x22, 100, 50, 0)];
        assert_eq!(
            lookup_on_disk(0, &[0x11; 16], &parts),
            Err(LookupError::NotFound)
        );
        assert_eq!(
            lookup_on_disk(0, &[0x11; 16], &[]),
            Err(LookupError::NotFound)
        );
    }

    #[test]
    fn lookup_returns_single_match_on_the_disk_it_is_given()
    {
        let parts = [part(0x22, 300, 10, 0), part(0x11, 100, 50, 0)];
        assert_eq!(lookup_on_disk(3, &[0x11; 16], &parts), Ok(at(3, 100, 50)));
    }

    #[test]
    fn lookup_picks_higher_priority_among_matches()
    {
        let parts = [part(0x11, 100, 50, 1), part(0x11, 200, 60, 5)];
        assert_eq!(lookup_on_disk(0, &[0x11; 16], &parts), Ok(at(0, 200, 60)));
        let parts = [part(0x11, 200, 60, 5), part(0x11, 100, 50, 1)];
        assert_eq!(lookup_on_disk(0, &[0x11; 16], &parts), Ok(at(0, 200, 60)));
    }

    #[test]
    fn lookup_reports_duplicate_tie_on_equal_priority()
    {
        let parts = [part(0x11, 100, 50, 3), part(0x11, 200, 60, 3)];
        assert_eq!(
            lookup_on_disk(0, &[0x11; 16], &parts),
            Err(LookupError::DuplicateTie)
        );
    }

    #[test]
    fn lookup_ignores_a_tie_below_the_winner()
    {
        let parts = [
            part(0x11, 100, 50, 1),
            part(0x11, 200, 50, 1),
            part(0x11, 300, 60, 2),
        ];
        assert_eq!(lookup_on_disk(0, &[0x11; 16], &parts), Ok(at(0, 300, 60)));
    }

    /// The boot ESP of the tests: partition 1, type `[0xE5; 16]`, unique
    /// GUID `[0x01; 16]`, LBAs 34 to 99.
    const ESP: PartitionDescriptor = PartitionDescriptor {
        type_guid: [0xE5; 16],
        unique_guid: [0x01; 16],
        number: 1,
        first_lba: 34,
        length_lba: 66,
    };

    /// A disk carrying the test ESP and a root of type `[0x77; 16]`.
    fn boot_entries() -> Vec<PartitionRecord>
    {
        vec![
            entry(1, 0xE5, 0x01, 34, 66, 0),
            entry(2, 0x77, 0x02, 100, 900, 0),
        ]
    }

    /// A PCI-like location: (segment, bus, device, function).
    type Loc = (u16, u8, u8, u8);

    // Defect caught: a boot disk chosen by anything but its location and the
    // described ESP, so another disk carrying the same partitions (a copy of
    // the boot image) takes the root.
    #[test]
    fn the_boot_disk_is_the_disk_at_the_location_carrying_the_esp()
    {
        let boot = boot_entries();
        let copy = boot_entries();
        let here: Loc = (0, 0, 3, 0);
        let there: Loc = (0, 0, 4, 0);
        let disks = [
            (Some(&there), copy.as_slice()),
            (Some(&here), boot.as_slice()),
        ];
        assert_eq!(find_boot_disk(Some(&here), &ESP, disks), Ok(1));
        let disks = [
            (Some(&here), boot.as_slice()),
            (Some(&there), copy.as_slice()),
        ];
        assert_eq!(find_boot_disk(Some(&here), &ESP, disks), Ok(0));
    }

    // Defect caught: a location compared in part (the segment, which the
    // firmware and devmgr number independently, ignored), so a disk on
    // another segment stands in for the boot disk.
    #[test]
    fn a_disk_at_another_location_never_stands_in()
    {
        let copy = boot_entries();
        let reported: Loc = (0, 0, 3, 0);
        for elsewhere in [(1, 0, 3, 0), (0, 1, 3, 0), (0, 0, 2, 0), (0, 0, 3, 1)]
        {
            assert_eq!(
                find_boot_disk(Some(&reported), &ESP, [(Some(&elsewhere), copy.as_slice())]),
                Err(BootDiskError::NoDiskAtLocation)
            );
        }
        assert_eq!(
            find_boot_disk(Some(&reported), &ESP, [(None, copy.as_slice())]),
            Err(BootDiskError::NoDiskAtLocation)
        );
        assert_eq!(
            find_boot_disk::<Loc>(Some(&reported), &ESP, []),
            Err(BootDiskError::NoDiskAtLocation)
        );
    }

    #[test]
    fn a_disk_at_the_location_without_the_described_esp_is_not_the_boot_disk()
    {
        let here: Loc = (0, 0, 3, 0);
        let mut other = ESP;
        other.number = 2;
        let mut moved = ESP;
        moved.first_lba = 35;
        let mut resized = ESP;
        resized.length_lba = 65;
        let mut renamed = ESP;
        renamed.unique_guid = [0x09; 16];
        let mut retyped = ESP;
        retyped.type_guid = [0x77; 16];
        let boot = boot_entries();
        for esp in [other, moved, resized, renamed, retyped]
        {
            assert_eq!(
                find_boot_disk(Some(&here), &esp, [(Some(&here), boot.as_slice())]),
                Err(BootDiskError::NotCarried)
            );
        }
    }

    // Defect caught: two disks at one location (two namespaces or LUNs of one
    // controller) carrying the ESP resolved by their order.
    #[test]
    fn two_disks_at_the_location_carrying_the_esp_leave_none()
    {
        let here: Loc = (0, 0, 3, 0);
        let (a, b) = (boot_entries(), boot_entries());
        assert_eq!(
            find_boot_disk(
                Some(&here),
                &ESP,
                [(Some(&here), a.as_slice()), (Some(&here), b.as_slice())]
            ),
            Err(BootDiskError::Ambiguous)
        );
        let none = [part(0x22, 1, 1, 0)];
        assert_eq!(
            find_boot_disk(
                Some(&here),
                &ESP,
                [(Some(&here), none.as_slice()), (Some(&here), a.as_slice())]
            ),
            Ok(1)
        );
    }

    #[test]
    fn with_no_location_the_one_disk_carrying_the_esp_is_the_boot_disk()
    {
        let (boot, copy) = (boot_entries(), boot_entries());
        let other = [part(0x22, 1, 1, 0)];
        let anywhere: Loc = (0, 0, 9, 0);
        assert_eq!(
            find_boot_disk(
                None,
                &ESP,
                [(Some(&anywhere), other.as_slice()), (None, boot.as_slice())]
            ),
            Ok(1)
        );
        assert_eq!(
            find_boot_disk::<Loc>(
                None,
                &ESP,
                [(None, boot.as_slice()), (None, copy.as_slice())]
            ),
            Err(BootDiskError::Ambiguous)
        );
        assert_eq!(
            find_boot_disk::<Loc>(None, &ESP, [(None, other.as_slice())]),
            Err(BootDiskError::NotCarried)
        );
        assert_eq!(
            find_boot_disk::<Loc>(None, &ESP, []),
            Err(BootDiskError::NoDiskAtLocation)
        );
    }

    /// `entries` as a disk at `location`.
    fn on<'a>(
        location: &'a Loc,
        entries: &'a [PartitionRecord],
    ) -> (Option<&'a Loc>, &'a [PartitionRecord])
    {
        (Some(location), entries)
    }

    const TWO: Loc = (0, 0, 2, 0);
    const FOUR: Loc = (0, 0, 4, 0);
    const HERE: Loc = (0, 0, 3, 0);

    // Defect caught: a named partition resolved over every disk alike, so a
    // copy of the boot disk denies a role the statement binds to it, or a
    // copy elsewhere takes it when the boot disk lacks it.
    #[test]
    fn a_named_partition_bound_to_the_boot_disk_is_taken_there_alone()
    {
        let boot = [entry(3, 0xDA, 0x33, 1000, 10, 0)];
        let copy = boot;
        let disks = [on(&TWO, &copy), on(&HERE, &boot), on(&FOUR, &copy)];
        assert_eq!(
            resolve_named(&[0xDA; 16], &[0x33; 16], &BoundDisk::Boot, 1, disks),
            Ok(at(1, 1000, 10))
        );
        let bare = boot_entries();
        let disks = [on(&TWO, &copy), on(&HERE, &bare), on(&FOUR, &copy)];
        assert_eq!(
            resolve_named(&[0xDA; 16], &[0x33; 16], &BoundDisk::Boot, 1, disks),
            Err(LookupError::Elsewhere { disk: 0 })
        );
    }

    // Defect caught: a named partition taken from a disk at another location
    // than its statement binds it to (a hostile copy, or the named disk moved),
    // or a copy beside the named disk that denies the role.
    #[test]
    fn a_named_partition_bound_to_a_location_is_taken_there_alone()
    {
        let boot = boot_entries();
        let data = [entry(1, 0xDA, 0x44, 34, 500, 0)];
        let copy = [entry(1, 0xDA, 0x44, 34, 500, 0xFFFF)];
        let bound = BoundDisk::At(TWO);
        let resolve = |disks: &[(Option<&Loc>, &[PartitionRecord])]| {
            resolve_named(&[0xDA; 16], &[0x44; 16], &bound, 0, disks.iter().copied())
        };
        assert_eq!(
            resolve(&[on(&HERE, &boot), on(&FOUR, &copy), on(&TWO, &data)]),
            Ok(at(2, 34, 500))
        );
        // The named disk absent: its copy is seen, not taken.
        assert_eq!(
            resolve(&[on(&HERE, &boot), on(&FOUR, &copy)]),
            Err(LookupError::Elsewhere { disk: 1 })
        );
        // The named disk moved to another location.
        assert_eq!(
            resolve(&[on(&HERE, &boot), on(&FOUR, &data)]),
            Err(LookupError::Elsewhere { disk: 1 })
        );
        // A disk with no location is at none.
        assert_eq!(
            resolve(&[on(&HERE, &boot), (None, data.as_slice())]),
            Err(LookupError::Elsewhere { disk: 1 })
        );
        assert_eq!(resolve(&[on(&HERE, &boot)]), Err(LookupError::NotFound));
        // Bound to the boot disk's own location, the place is the boot disk.
        let own = [entry(5, 0xDA, 0x44, 4000, 8, 0)];
        assert_eq!(
            resolve_named(
                &[0xDA; 16],
                &[0x44; 16],
                &BoundDisk::At(HERE),
                0,
                [on(&HERE, &own), on(&TWO, &data)]
            ),
            Ok(at(0, 4000, 8))
        );
    }

    // Defect caught: two matches at the named location resolved by disk
    // order or by priority instead of leaving the role unresolved; or a
    // removed disk, which holds no partitions, counted against the disk
    // added at its location since.
    #[test]
    fn two_matches_at_the_named_location_are_a_tie()
    {
        let boot = boot_entries();
        let data = [entry(1, 0xDA, 0x44, 34, 500, 0)];
        let removed: [PartitionRecord; 0] = [];
        let bound = BoundDisk::At(TWO);
        assert_eq!(
            resolve_named(
                &[0xDA; 16],
                &[0x44; 16],
                &bound,
                0,
                [on(&HERE, &boot), on(&TWO, &data), on(&TWO, &data)]
            ),
            Err(LookupError::DuplicateTie)
        );
        assert_eq!(
            resolve_named(
                &[0xDA; 16],
                &[0x44; 16],
                &bound,
                0,
                [on(&HERE, &boot), on(&TWO, &removed), on(&TWO, &data)]
            ),
            Ok(at(2, 34, 500))
        );
        let twice = [
            entry(1, 0xDA, 0x44, 34, 500, 0),
            entry(2, 0xDA, 0x44, 600, 10, 0),
        ];
        assert_eq!(
            resolve_named(&[0xDA; 16], &[0x44; 16], &bound, 0, [on(&TWO, &twice)]),
            Err(LookupError::DuplicateTie)
        );
    }

    // Defect caught: a statement naming a partition of another type (the
    // root, say) as a data or swap partition, and the partition taken.
    #[test]
    fn a_named_partition_of_another_type_never_takes_the_role()
    {
        let boot = boot_entries();
        let typed = [entry(4, 0xDA, 0x02, 2000, 10, 0)];
        let resolve = |unique: u8, bound: &BoundDisk<Loc>| {
            resolve_named(
                &[0xDA; 16],
                &[unique; 16],
                bound,
                0,
                [on(&HERE, &boot), on(&TWO, &typed)],
            )
        };
        // In the place, only mistyped: refused, whatever lies elsewhere.
        assert_eq!(resolve(0x02, &BoundDisk::Boot), Err(LookupError::WrongType));
        // A mistyped one elsewhere neither wins nor ties with the typed one.
        assert_eq!(resolve(0x02, &BoundDisk::At(TWO)), Ok(at(1, 2000, 10)));
        assert_eq!(
            resolve(0x99, &BoundDisk::At(TWO)),
            Err(LookupError::NotFound)
        );
        // Nor is it reported as the named partition seen elsewhere.
        assert_eq!(
            resolve(0x02, &BoundDisk::At(FOUR)),
            Err(LookupError::Elsewhere { disk: 1 })
        );
        let mistyped_only = [entry(4, 0x77, 0x02, 2000, 10, 0)];
        assert_eq!(
            resolve_named(
                &[0xDA; 16],
                &[0x02; 16],
                &BoundDisk::At(FOUR),
                0,
                [on(&TWO, &mistyped_only)]
            ),
            Err(LookupError::NotFound)
        );
    }

    // Defect caught: a role or the boot disk resolved from a partition of another
    // disk than the one its rule names, where several carry the same GUIDs.
    #[test]
    fn a_copy_of_the_boot_disk_and_a_hostile_disk_take_no_role()
    {
        // The boot disk carries the ESP (partition 1, unique GUID 0x10) and the
        // root; a copy of it sits at another location; the data disk carries the
        // partition the statement names (unique GUID 0x10 too, as its own image's
        // first partition) and a hostile root.
        let boot = [
            entry(1, 0xE5, 0x10, 34, 66, 0),
            entry(2, 0x77, 0x11, 2048, 2048, 0),
        ];
        let data = [
            entry(1, 0xDA, 0x10, 34, 966, 0),
            entry(2, 0x77, 0x11, 2048, 2048, 0xFFFF),
        ];
        let here: Loc = (0, 0, 3, 0);
        let (two, four): (Loc, Loc) = ((0, 0, 2, 0), (0, 0, 4, 0));
        let esp = PartitionDescriptor {
            type_guid: [0xE5; 16],
            unique_guid: [0x10; 16],
            number: 1,
            first_lba: 34,
            length_lba: 66,
        };
        let located = [
            (Some(&two), data.as_slice()),
            (Some(&here), boot.as_slice()),
            (Some(&four), boot.as_slice()),
        ];
        let boot_disk = find_boot_disk(Some(&here), &esp, located).expect("boot disk");
        assert_eq!(boot_disk, 1);
        assert_eq!(
            lookup_on_disk(boot_disk, &[0x77; 16], located[boot_disk].1),
            Ok(at(1, 2048, 2048))
        );
        assert_eq!(
            resolve_named(
                &[0xDA; 16],
                &[0x10; 16],
                &BoundDisk::At(two),
                boot_disk,
                located
            ),
            Ok(at(0, 34, 966))
        );
        // Bound to the boot disk, the partition of that unique GUID there is
        // its ESP, not a data partition.
        assert_eq!(
            resolve_named(
                &[0xDA; 16],
                &[0x10; 16],
                &BoundDisk::Boot,
                boot_disk,
                located
            ),
            Err(LookupError::WrongType)
        );
    }
}

/// Bounded proofs of the resolutions (docs/testing.md § Bounded verification,
/// Parser proofs), by induction: a base proof that each starts in a state its
/// invariant describes, and a step proof that one step from any state the
/// invariant describes keeps it and does what the contract asks of that step. No
/// step loops, so these give the contract for any number of partitions and disks:
///
/// - the lookup of a role on one disk is a run of `Pick::consider` steps from
///   `Pick::default()`;
/// - the boot-disk search is a run of `BootDiskPick::consider` steps from
///   `BootDiskPick::default()`, over the candidacy `is_candidate` decides and the
///   match `PartitionDescriptor::names` decides, each proven whole;
/// - the resolution of a named partition is a run of `NamedPick::consider` steps
///   from `NamedPick::default()`, over the place `in_place` decides, proven whole.
///
/// The loops of [`lookup_on_disk`], [`find_boot_disk`] and [`resolve_named`], which
/// drive the steps, lie outside them: the fuzz target `vfsd-roles`, the replay of
/// its checked-in inputs and the unit tests check those.
#[cfg(kani)]
mod proofs
{
    use ipc::blockd_labels::PartitionRecord;

    use super::{
        BootDiskError, BootDiskPick, BootDiskSeen, BoundDisk, LookupError, Matches, NamedPick,
        NamedSeen, PartitionDescriptor, PartitionLocation, Pick, in_place, is_candidate,
    };

    /// Any location in a lookup's disks.
    fn any_location() -> PartitionLocation
    {
        PartitionLocation {
            disk: kani::any(),
            first_lba: kani::any(),
            length_lba: kani::any(),
        }
    }

    /// Step of the lookup: for any matches considered so far, summed up by
    /// their highest priority, the first location at it, and how many share
    /// it (2 standing for two or more), a pick that holds the first location
    /// of the highest priority and is tied exactly when two or more share it
    /// keeps that invariant over one more match of any location and priority.
    /// The empty summary is `Pick::default()`, the lookup's start
    /// (`a_lookup_starts_with_an_empty_pick`), so by induction the lookup
    /// answers with the first match of the highest priority over the disk's
    /// partitions, a tie when two or more share it, and `NotFound` when
    /// nothing matched. No loop.
    #[kani::proof]
    fn each_match_a_lookup_considers_keeps_its_pick()
    {
        let top: Option<(PartitionLocation, u16)> = if kani::any()
        {
            Some((any_location(), kani::any()))
        }
        else
        {
            None
        };
        let sharing: u8 = if top.is_some()
        {
            kani::any_where(|n: &u8| (1..=2).contains(n))
        }
        else
        {
            0
        };
        let pick = Pick {
            best: top,
            tied: sharing == 2,
        };
        let location = any_location();
        let priority: u16 = kani::any();
        let (top, sharing) = match top
        {
            Some((_, highest)) if priority < highest => (top, sharing),
            Some((_, highest)) if priority == highest => (top, 2),
            _ => (Some((location, priority)), 1),
        };
        let mut after = pick;
        after.consider(location, priority);
        assert_eq!(
            after,
            Pick {
                best: top,
                tied: sharing == 2,
            }
        );
        match after.result()
        {
            Ok(found) =>
            {
                assert!(sharing == 1 && top.is_some_and(|(at, _)| at == found));
            }
            Err(LookupError::DuplicateTie) => assert_eq!(sharing, 2),
            Err(LookupError::NotFound | LookupError::WrongType | LookupError::Elsewhere { .. }) =>
            {
                panic!("a lookup that considered a match found none")
            }
        }
    }

    /// Base of the lookup: before any match, the pick holds nothing, is not
    /// tied, and answers `NotFound`; the empty summary of the step proof.
    #[kani::proof]
    fn a_lookup_starts_with_an_empty_pick()
    {
        let pick = Pick::default();
        assert_eq!(
            pick,
            Pick {
                best: None,
                tied: false,
            }
        );
        assert_eq!(pick.result(), Err(LookupError::NotFound));
    }

    /// A PCI-like location, as vfsd's is: (segment, bus, device, function).
    type Loc = (u16, u8, u8, u8);

    fn any_entry() -> PartitionRecord
    {
        PartitionRecord {
            type_guid: kani::any(),
            unique_guid: kani::any(),
            first_lba: kani::any(),
            length_lba: kani::any(),
            attributes: kani::any(),
            number: kani::any(),
        }
    }

    /// A disk is a boot-disk candidate exactly when it is at the reported
    /// location, every part of it equal, or when none is reported; a disk
    /// with no location of its own is a candidate only then. No loop.
    #[kani::proof]
    fn a_candidate_is_at_the_reported_location_whole()
    {
        let location: Option<Loc> = kani::any();
        let at: Option<Loc> = kani::any();
        let expected = match (location, at)
        {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(want), Some(here)) =>
            {
                want.0 == here.0 && want.1 == here.1 && want.2 == here.2 && want.3 == here.3
            }
        };
        assert_eq!(is_candidate(location.as_ref(), at.as_ref()), expected);
    }

    /// A descriptor names an entry exactly when the entry's partition number,
    /// type GUID, unique GUID, first LBA and length are its own, whatever the
    /// attributes. No loop.
    #[kani::proof]
    fn a_descriptor_names_only_its_own_partition()
    {
        let entry = any_entry();
        let esp = PartitionDescriptor {
            type_guid: kani::any(),
            unique_guid: kani::any(),
            number: kani::any(),
            first_lba: kani::any(),
            length_lba: kani::any(),
        };
        let same = entry.number == esp.number
            && entry.type_guid == esp.type_guid
            && entry.unique_guid == esp.unique_guid
            && entry.first_lba == esp.first_lba
            && entry.length_lba == esp.length_lba;
        assert_eq!(esp.names(&entry), same);
    }

    /// Step of the boot-disk search: for any disks considered so far, summed
    /// up by whether one was a candidate, the first candidate carrying the
    /// partition, and how many carry it (2 standing for two or more), a pick
    /// that holds exactly that keeps it over one more disk of any position,
    /// candidacy and match (a match only of a candidate, as the search
    /// passes it, `BootDiskSeen`). The empty summary is `BootDiskPick::default()`
    /// (`a_boot_disk_search_starts_with_an_empty_pick`), so by induction the
    /// search answers with the one carrying candidate, `Ambiguous` for two
    /// or more, `NotCarried` for candidates and none carrying, and
    /// `NoDiskAtLocation` for no candidate. No loop.
    #[kani::proof]
    fn each_disk_a_boot_disk_search_considers_keeps_its_pick()
    {
        let carrying: u8 = kani::any_where(|n: &u8| *n <= 2);
        let candidate: bool = kani::any_where(|seen: &bool| *seen || carrying == 0);
        let first: Option<usize> = if carrying > 0
        {
            Some(kani::any())
        }
        else
        {
            None
        };
        let pick = BootDiskPick {
            candidate,
            found: first,
            ambiguous: carrying == 2,
        };
        let disk: usize = kani::any();
        let seen = match kani::any_where(|n: &u8| *n < 3)
        {
            0 => BootDiskSeen::Elsewhere,
            1 => BootDiskSeen::Candidate,
            _ => BootDiskSeen::Carrying,
        };
        let is_candidate = seen != BootDiskSeen::Elsewhere;
        let carries = seen == BootDiskSeen::Carrying;
        let (first, carrying) = match (carries, first)
        {
            (true, None) => (Some(disk), 1),
            (true, Some(_)) => (first, 2),
            (false, _) => (first, carrying),
        };
        let candidate = candidate || is_candidate;
        let mut after = pick;
        after.consider(disk, seen);
        assert_eq!(
            after,
            BootDiskPick {
                candidate,
                found: first,
                ambiguous: carrying == 2,
            }
        );
        match after.result()
        {
            Ok(found) => assert!(carrying == 1 && first == Some(found)),
            Err(BootDiskError::Ambiguous) => assert_eq!(carrying, 2),
            Err(BootDiskError::NotCarried) => assert!(candidate && carrying == 0),
            Err(BootDiskError::NoDiskAtLocation) => assert!(!candidate),
        }
    }

    /// Base of the boot-disk search: before any disk, the pick has seen no
    /// candidate and answers `NoDiskAtLocation`; the empty summary of the
    /// step proof.
    #[kani::proof]
    fn a_boot_disk_search_starts_with_an_empty_pick()
    {
        let pick = BootDiskPick::default();
        assert_eq!(
            pick,
            BootDiskPick {
                candidate: false,
                found: None,
                ambiguous: false,
            }
        );
        assert_eq!(pick.result(), Err(BootDiskError::NoDiskAtLocation));
    }

    /// A summary of one place's matches: the first, and how many (2 standing
    /// for two or more).
    fn any_matches() -> (Option<PartitionLocation>, u8)
    {
        let count: u8 = kani::any_where(|n: &u8| *n <= 2);
        let first = if count > 0
        {
            Some(any_location())
        }
        else
        {
            None
        };
        (first, count)
    }

    fn matches_of((first, count): (Option<PartitionLocation>, u8)) -> Matches
    {
        Matches {
            first,
            more: count == 2,
        }
    }

    fn add_to(
        (first, count): (Option<PartitionLocation>, u8),
        location: PartitionLocation,
    ) -> (Option<PartitionLocation>, u8)
    {
        match first
        {
            None => (Some(location), 1),
            Some(_) => (first, 2),
        }
    }

    /// A disk is in the place a statement binds a partition to exactly when
    /// the place is the boot disk and the disk is it, or the place is a
    /// location and the disk's own location is that one, every part of it
    /// equal; a disk with no location is at none. No loop.
    #[kani::proof]
    fn a_disk_is_in_the_bound_place_exactly_as_stated()
    {
        let bound = if kani::any()
        {
            BoundDisk::Boot
        }
        else
        {
            BoundDisk::At(kani::any::<Loc>())
        };
        let boot_disk: usize = kani::any();
        let disk: usize = kani::any();
        let location: Option<Loc> = kani::any();
        let expected = match (bound, location)
        {
            (BoundDisk::Boot, _) => disk == boot_disk,
            (BoundDisk::At(_), None) => false,
            (BoundDisk::At(want), Some(here)) =>
            {
                want.0 == here.0 && want.1 == here.1 && want.2 == here.2 && want.3 == here.3
            }
        };
        assert_eq!(
            in_place(&bound, boot_disk, disk, location.as_ref()),
            expected
        );
    }

    /// Step of the named resolution: for any partitions carrying the unique
    /// GUID considered so far, summed up by the typed matches in the bound
    /// place (their first and how many, 2 standing for two or more), the
    /// disk of the first typed match outside it, and whether a mistyped one
    /// was seen in the place, a pick that holds exactly that keeps it over
    /// one more partition of any location and kind. The empty summary is
    /// `NamedPick::default()` (`a_named_resolution_starts_with_an_empty_pick`),
    /// so by induction the resolution answers with the one typed match in the
    /// place, a tie for two or more there, `WrongType` when only mistyped
    /// ones are there, `Elsewhere` naming the first disk outside the place
    /// with a typed match when the place holds none, and `NotFound` when no
    /// partition bears on the role. No loop.
    #[kani::proof]
    fn each_partition_a_named_resolution_considers_keeps_its_pick()
    {
        let here = any_matches();
        let elsewhere: Option<usize> = kani::any();
        let mistyped: bool = kani::any();
        let pick = NamedPick {
            here: matches_of(here),
            elsewhere,
            mistyped,
        };
        let location = any_location();
        let seen = match kani::any_where(|n: &u8| *n < 3)
        {
            0 => NamedSeen::Mistyped,
            1 => NamedSeen::InPlace,
            _ => NamedSeen::Elsewhere,
        };
        let (here, elsewhere, mistyped) = match seen
        {
            NamedSeen::Mistyped => (here, elsewhere, true),
            NamedSeen::InPlace => (add_to(here, location), elsewhere, mistyped),
            NamedSeen::Elsewhere => (here, elsewhere.or(Some(location.disk)), mistyped),
        };
        let mut after = pick;
        after.consider(location, seen);
        assert_eq!(
            after,
            NamedPick {
                here: matches_of(here),
                elsewhere,
                mistyped,
            }
        );
        let (first, count) = here;
        match after.result()
        {
            Ok(found) => assert!(count == 1 && first == Some(found)),
            Err(LookupError::DuplicateTie) => assert_eq!(count, 2),
            Err(LookupError::WrongType) => assert!(count == 0 && mistyped),
            Err(LookupError::Elsewhere { disk }) =>
            {
                assert!(count == 0 && !mistyped && elsewhere == Some(disk));
            }
            Err(LookupError::NotFound) =>
            {
                assert!(count == 0 && !mistyped && elsewhere.is_none());
            }
        }
    }

    /// Base of the named resolution: before any partition, the pick holds no
    /// match, has seen none elsewhere and no mistyped one, and answers
    /// `NotFound`; the empty summary of the step proof.
    #[kani::proof]
    fn a_named_resolution_starts_with_an_empty_pick()
    {
        let pick = NamedPick::default();
        assert_eq!(
            pick,
            NamedPick {
                here: matches_of((None, 0)),
                elsewhere: None,
                mistyped: false,
            }
        );
        assert_eq!(pick.result(), Err(LookupError::NotFound));
    }
}
