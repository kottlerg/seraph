// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/dir_walk.rs

//! Read-only directory walks over a reader the driver supplies.
//!
//! [`walk`] visits a directory's sectors in order (the FAT16 fixed root
//! area, or a clustered directory's chain) and hands each to a per-sector
//! scan until the scan finds what it seeks, meets the end-of-directory
//! marker, or the directory ends. The driver supplies the sector and FAT
//! reads through [`DirReader`]; this module decides what each read's
//! outcome means. A walk answers `Ok(None)` only when it read the whole
//! directory up to its end-of-directory marker or the end of its chain; a
//! failed read is the reader's error, and a chain the walk cannot follow (a
//! start or link outside the data region, a bad-cluster marker, a chain
//! longer than any directory may be) is a [`ChainFault`], so a caller tells
//! a name the directory does not hold from one it could not read.

use crate::{
    ATTR_LFN, DirEntry, FatType, FreeRunScan, LfnAccum, MAX_SECTOR_SIZE, RemoveRunScan, RemoveStep,
    cluster_to_sector, dir_chain_limit, is_data_cluster, name_matches, parse_dir_entry,
};

/// Physical location of a 32-byte directory entry on disk: the sector
/// holding it and its byte offset in that sector. `sector_lba` is a `u32`
/// because FAT32 counts sectors in 32 bits (`BPB_TotSec32`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DirEntryLocation
{
    pub sector_lba: u32,
    pub offset_in_sector: usize,
}

/// Bytes of one directory entry on disk.
const DIR_ENTRY_SIZE: usize = 32;

/// Bits of a directory slot's number in its sector, of the largest size.
const SLOT_BITS: u32 = (MAX_SECTOR_SIZE / DIR_ENTRY_SIZE).trailing_zeros();

const _: () = assert!(u32::BITS + SLOT_BITS == crate::key_index::KEY_BITS);

impl DirEntryLocation
{
    /// The location as a number of [`crate::key_index::KEY_BITS`] bits, the key of the
    /// entry's node: its sector's, then its slot in the sector. Distinct
    /// entries have distinct keys.
    #[must_use]
    pub fn key(self) -> u64
    {
        // An entry's offset lies within its sector, so the slot fits its bits.
        let slot = u64::try_from(self.offset_in_sector / DIR_ENTRY_SIZE).unwrap_or(0);
        (u64::from(self.sector_lba) << SLOT_BITS) | (slot & ((1 << SLOT_BITS) - 1))
    }
}

/// The directory a walk reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dir
{
    /// The FAT16 fixed root area before the data region.
    FixedRoot,
    /// A directory stored in a cluster chain from this first cluster; the
    /// FAT32 root is one.
    Clustered(u32),
}

impl Dir
{
    /// The directory a node's cluster names: cluster 0 is the fixed root
    /// on FAT16, which a FAT16 directory entry's `..` and the driver's root
    /// node use; every other cluster, and every cluster on FAT32, starts a
    /// chain.
    #[must_use]
    pub fn of_node(fat_type: FatType, cluster: u32) -> Self
    {
        if cluster == 0 && matches!(fat_type, FatType::Fat16)
        {
            Self::FixedRoot
        }
        else
        {
            Self::Clustered(cluster)
        }
    }
}

/// The volume geometry a directory walk needs.
#[derive(Copy, Clone)]
pub struct DirLayout
{
    pub fat_type: FatType,
    pub sectors_per_cluster: u8,
    pub bytes_per_sector: u16,
    pub data_start_sector: u32,
    pub total_clusters: u32,
    /// First sector of the FAT16 fixed root area.
    pub root_dir_start: u32,
    /// Sectors of the FAT16 fixed root area (0 on FAT32).
    pub root_dir_sectors: u32,
}

impl DirLayout
{
    /// The sectors of data cluster `cluster`, in order. A sector number
    /// past `u32::MAX` saturates there, past every partition bound.
    fn cluster_sectors(&self, cluster: u32) -> impl Iterator<Item = u32> + use<>
    {
        let base = cluster_to_sector(self.data_start_sector, self.sectors_per_cluster, cluster);
        (0..u32::from(self.sectors_per_cluster)).map(move |s| base.saturating_add(s))
    }

    /// The sectors of the FAT16 fixed root area, in order.
    fn root_sectors(&self) -> impl Iterator<Item = u32> + use<>
    {
        let start = self.root_dir_start;
        (0..self.root_dir_sectors).map(move |s| start.saturating_add(s))
    }
}

/// A cluster chain a walk cannot follow. Every one is on-disk corruption.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChainFault
{
    /// The directory's first cluster lies outside the data region.
    StartOutsideData
    {
        cluster: u32
    },
    /// The FAT entry of `cluster` is the bad-cluster marker.
    BadCluster
    {
        cluster: u32
    },
    /// The FAT entry of `cluster` names `next`, outside the data region.
    LinkOutsideData
    {
        cluster: u32, next: u32
    },
    /// The chain reached `cluster` past the most clusters a directory holds
    /// ([`dir_chain_limit`]): a cycle, or a chain no directory may have.
    TooLong
    {
        cluster: u32
    },
}

/// The block reads a walk makes, supplied by the driver.
pub trait DirReader
{
    /// The reader's error.
    type Error;

    /// The reader's error for the [`ChainFault`] `fault` the walk found.
    fn chain_fault(fault: ChainFault) -> Self::Error;

    /// The bytes of sector `lba`, one sector long.
    ///
    /// # Errors
    /// The reader's error when the sector cannot be read.
    fn read_sector(&mut self, lba: u32) -> Result<&[u8], Self::Error>;

    /// The FAT entry of data cluster `cluster`, as [`crate::read_fat_entry`]
    /// decodes it.
    ///
    /// # Errors
    /// The reader's error when the entry cannot be read.
    fn fat_entry(&mut self, cluster: u32) -> Result<u32, Self::Error>;
}

/// How a scan of one directory sector ended.
pub enum SectorScan<T>
{
    /// The slot sought was found.
    Found(T),
    /// The end-of-directory marker (`0x00`) was reached: no later slot,
    /// in this sector or any after it, holds an entry.
    EndOfDir,
    /// The sector ended without either; the walk goes on.
    Continue,
}

/// The cluster after `cluster` in its chain, from its FAT entry `value`:
/// `Ok(None)` at an end-of-chain marker.
///
/// # Errors
/// [`ChainFault::BadCluster`] for the bad-cluster marker;
/// [`ChainFault::LinkOutsideData`] for an entry naming a cluster outside
/// the data region of a volume of `total_clusters` clusters (the free
/// marker 0 and reserved 1 among them).
pub fn next_link(
    fat_type: FatType,
    total_clusters: u32,
    cluster: u32,
    value: u32,
) -> Result<Option<u32>, ChainFault>
{
    let (end_of_chain, bad_cluster) = match fat_type
    {
        FatType::Fat16 => (0xFFF8, 0xFFF7),
        FatType::Fat32 => (0x0FFF_FFF8, 0x0FFF_FFF7),
    };
    if value >= end_of_chain
    {
        return Ok(None);
    }
    if value == bad_cluster
    {
        return Err(ChainFault::BadCluster { cluster });
    }
    if !is_data_cluster(value, total_clusters)
    {
        return Err(ChainFault::LinkOutsideData {
            cluster,
            next: value,
        });
    }
    Ok(Some(value))
}

/// A walk's place in a directory's cluster chain.
///
/// It holds a data cluster at every step and counts the clusters it has
/// reached, never past [`dir_chain_limit`] of them, so a cyclic chain ends
/// after a bounded number of steps.
pub struct ChainWalk
{
    pub(crate) fat_type: FatType,
    pub(crate) total_clusters: u32,
    /// The most clusters the chain may hold.
    pub(crate) limit: u32,
    /// The cluster the walk stands at.
    pub(crate) cluster: u32,
    /// The clusters reached, `cluster` included.
    pub(crate) clusters: u32,
}

impl ChainWalk
{
    /// The walk of the directory of `layout`'s volume whose chain starts at
    /// `first`, standing at `first`.
    ///
    /// # Errors
    /// [`ChainFault::StartOutsideData`] when `first` lies outside the data
    /// region: a corrupt directory entry named it, and [`cluster_to_sector`]
    /// would clamp it onto cluster 2, another directory's.
    pub fn start(layout: &DirLayout, first: u32) -> Result<Self, ChainFault>
    {
        if !is_data_cluster(first, layout.total_clusters)
        {
            return Err(ChainFault::StartOutsideData { cluster: first });
        }
        Ok(Self {
            fat_type: layout.fat_type,
            total_clusters: layout.total_clusters,
            limit: dir_chain_limit(
                layout.total_clusters,
                layout.sectors_per_cluster,
                layout.bytes_per_sector,
            ),
            cluster: first,
            clusters: 1,
        })
    }

    /// The data cluster the walk stands at.
    #[must_use]
    pub fn cluster(&self) -> u32
    {
        self.cluster
    }

    /// Whether the chain holds as many clusters as a directory may, so that
    /// one more would be [`ChainFault::TooLong`] to every later walk.
    #[must_use]
    pub fn at_limit(&self) -> bool
    {
        self.clusters >= self.limit
    }

    /// Move to the cluster the FAT entry `value` of [`Self::cluster`] names;
    /// `false`, staying, when it ends the chain.
    ///
    /// # Errors
    /// The faults of [`next_link`], and [`ChainFault::TooLong`] for a link
    /// past the most clusters a directory holds. The walk stays.
    pub fn step(&mut self, value: u32) -> Result<bool, ChainFault>
    {
        let Some(next) = next_link(self.fat_type, self.total_clusters, self.cluster, value)?
        else
        {
            return Ok(false);
        };
        if self.at_limit()
        {
            return Err(ChainFault::TooLong { cluster: next });
        }
        self.cluster = next;
        // Below the limit, so this never saturates.
        self.clusters = self.clusters.saturating_add(1);
        Ok(true)
    }
}

/// Walk directory `dir`, calling `scan` with each sector's number and
/// bytes in order, until it answers [`SectorScan::Found`] or
/// [`SectorScan::EndOfDir`] or the directory ends.
///
/// Returns `Ok(Some)` with what `scan` found, and `Ok(None)` only when
/// the walk reached the end-of-directory marker or read every sector of
/// the directory: the fixed root's last sector, or its chain's end-of-chain
/// marker. A chain holds at most [`dir_chain_limit`] clusters; the walk
/// stops at the first cluster past it, so a cyclic chain ends after a
/// bounded number of reads.
///
/// # Errors
/// The reader's error when a sector or FAT entry cannot be read;
/// [`ChainFault::StartOutsideData`] when a clustered directory's first
/// cluster lies outside the data region; the faults of [`next_link`];
/// [`ChainFault::TooLong`] past the cluster limit. Each [`ChainFault`]
/// reaches the caller as the reader's error ([`DirReader::chain_fault`]).
pub fn walk<R, T>(
    layout: &DirLayout,
    dir: Dir,
    reader: &mut R,
    mut scan: impl FnMut(u32, &[u8]) -> SectorScan<T>,
) -> Result<Option<T>, R::Error>
where
    R: DirReader + ?Sized,
{
    let mut visit = |lba: u32, reader: &mut R| -> Result<SectorScan<T>, R::Error> {
        Ok(scan(lba, reader.read_sector(lba)?))
    };
    let first = match dir
    {
        Dir::FixedRoot =>
        {
            for lba in layout.root_sectors()
            {
                match visit(lba, reader)?
                {
                    SectorScan::Found(found) => return Ok(Some(found)),
                    SectorScan::EndOfDir => return Ok(None),
                    SectorScan::Continue =>
                    {}
                }
            }
            return Ok(None);
        }
        Dir::Clustered(cluster) => cluster,
    };
    let mut chain = ChainWalk::start(layout, first).map_err(R::chain_fault)?;
    loop
    {
        for lba in layout.cluster_sectors(chain.cluster())
        {
            match visit(lba, reader)?
            {
                SectorScan::Found(found) => return Ok(Some(found)),
                SectorScan::EndOfDir => return Ok(None),
                SectorScan::Continue =>
                {}
            }
        }
        let value = reader.fat_entry(chain.cluster())?;
        if !chain.step(value).map_err(R::chain_fault)?
        {
            return Ok(None);
        }
    }
}

/// The 32-byte directory slots of `sector`, each with its byte offset.
fn sector_slots(sector: &[u8]) -> impl Iterator<Item = (usize, &[u8; 32])>
{
    (0..).step_by(32).zip(sector.as_chunks::<32>().0)
}

/// Search directory `dir` for the entry `name` names, by its long name or
/// its 8.3 name, returning the entry, with its long name when a valid run
/// precedes it, and the location of its 8.3 slot.
///
/// `Ok(None)` only when the whole directory was read and holds no such
/// entry ([`walk`]), so a caller can rely on it as an existence check.
///
/// # Errors
/// As [`walk`].
pub fn find_entry<R>(
    layout: &DirLayout,
    dir: Dir,
    name: &[u8],
    reader: &mut R,
) -> Result<Option<(DirEntry, DirEntryLocation)>, R::Error>
where
    R: DirReader + ?Sized,
{
    let mut lfn = LfnAccum::new();
    walk(
        layout,
        dir,
        reader,
        |sector_lba, sector| match scan_sector_for_name(sector, name, &mut lfn)
        {
            SectorScan::Found((entry, offset_in_sector)) => SectorScan::Found((
                entry,
                DirEntryLocation {
                    sector_lba,
                    offset_in_sector,
                },
            )),
            SectorScan::EndOfDir => SectorScan::EndOfDir,
            SectorScan::Continue => SectorScan::Continue,
        },
    )
}

/// The directory entry a listing shows at `index` in directory `dir`:
/// deleted, LFN and volume-label slots are skipped and only live 8.3
/// entries count. The entry carries its long name when a valid run
/// precedes it.
///
/// `Ok(None)` only when the whole directory was read and holds fewer
/// entries ([`walk`]).
///
/// # Errors
/// As [`walk`].
pub fn entry_at_index<R>(
    layout: &DirLayout,
    dir: Dir,
    index: u64,
    reader: &mut R,
) -> Result<Option<DirEntry>, R::Error>
where
    R: DirReader + ?Sized,
{
    let mut lfn = LfnAccum::new();
    let mut listed: u64 = 0;
    walk(layout, dir, reader, |_, sector| {
        scan_sector_for_index(sector, index, &mut listed, &mut lfn)
    })
}

/// The entry `name` names in directory `dir`, with every slot it occupies:
/// its first cluster, `scan`'s [`RemoveRunScan::run`] then listing the slots,
/// its long-name run's and its 8.3 slot. `scan` comes new.
///
/// `Ok(None)` only when the whole directory was read and holds no such
/// entry ([`walk`]).
///
/// # Errors
/// As [`walk`].
pub fn find_entry_run<R>(
    layout: &DirLayout,
    dir: Dir,
    name: &[u8],
    scan: &mut RemoveRunScan<DirEntryLocation>,
    reader: &mut R,
) -> Result<Option<u32>, R::Error>
where
    R: DirReader + ?Sized,
{
    walk(layout, dir, reader, |sector_lba, sector| {
        for (offset_in_sector, raw) in sector_slots(sector)
        {
            let loc = DirEntryLocation {
                sector_lba,
                offset_in_sector,
            };
            match scan.step(raw, loc, name)
            {
                RemoveStep::Continue =>
                {}
                RemoveStep::EndOfDir => return SectorScan::EndOfDir,
                RemoveStep::Found { cluster } => return SectorScan::Found(cluster),
            }
        }
        SectorScan::Continue
    })
}

/// Call `visit` with the 8.3 name of every live short entry of directory
/// `dir`, volume labels included, in order, up to its end-of-directory
/// marker or its end: the names a new short name may not repeat.
///
/// # Errors
/// As [`walk`]; the names before the failure were visited.
pub fn for_each_short_name<R>(
    layout: &DirLayout,
    dir: Dir,
    reader: &mut R,
    mut visit: impl FnMut(&[u8; 11]),
) -> Result<(), R::Error>
where
    R: DirReader + ?Sized,
{
    walk(layout, dir, reader, |_, sector| {
        scan_sector_short_names(sector, &mut visit)
    })
    .map(|_| ())
}

/// Call `visit` with the 8.3 name of every live short entry of `sector`:
/// each slot before the end-of-directory marker that is neither deleted nor
/// a long name's.
pub(crate) fn scan_sector_short_names(
    sector: &[u8],
    visit: &mut impl FnMut(&[u8; 11]),
) -> SectorScan<()>
{
    for (_, raw) in sector_slots(sector)
    {
        if raw[0] == 0x00
        {
            return SectorScan::EndOfDir;
        }
        if is_deleted_slot(raw) || raw[11] == ATTR_LFN
        {
            continue;
        }
        if let Some(name) = raw.first_chunk::<11>()
        {
            visit(name);
        }
    }
    SectorScan::Continue
}

/// Whether directory `dir` holds no entry but `.` and `..`: only those,
/// deleted, long-name and volume-label slots precede its end.
///
/// # Errors
/// As [`walk`].
pub fn directory_is_empty<R>(layout: &DirLayout, dir: Dir, reader: &mut R) -> Result<bool, R::Error>
where
    R: DirReader + ?Sized,
{
    walk(layout, dir, reader, |_, sector| {
        scan_sector_for_entry(sector)
    })
    .map(|entry| entry.is_none())
}

/// Scan `sector` for an entry a listing shows ([`parse_dir_entry`]) other
/// than `.` and `..`.
pub(crate) fn scan_sector_for_entry(sector: &[u8]) -> SectorScan<()>
{
    for (_, raw) in sector_slots(sector)
    {
        if raw[0] == 0x00
        {
            return SectorScan::EndOfDir;
        }
        if parse_dir_entry(raw)
            .is_some_and(|e| e.name != *b".          " && e.name != *b"..         ")
        {
            return SectorScan::Found(());
        }
    }
    SectorScan::Continue
}

/// Feed every slot of the directory sector `sector`, at `sector_lba`, to
/// `scan`, returning `true` once it needs no further slot. The sector's
/// bytes are not looked at when the scan is past the directory's end
/// ([`FreeRunScan::past_end`]), where only its length counts.
pub fn scan_sector_free_run(
    sector_lba: u32,
    sector: &[u8],
    scan: &mut FreeRunScan<DirEntryLocation>,
) -> bool
{
    sector_slots(sector).any(|(offset_in_sector, raw)| {
        scan.step(
            raw[0],
            DirEntryLocation {
                sector_lba,
                offset_in_sector,
            },
        )
    })
}

/// Whether the directory slot `raw` carries the deleted marker.
#[must_use]
pub fn is_deleted_slot(raw: &[u8; 32]) -> bool
{
    raw[0] == 0xE5
}

/// Scan a sector's 32-byte directory entries for a name match, returning
/// the entry and its byte offset in the sector. Matches the long name of a
/// valid LFN run and the 8.3 name; `lfn` carries the run across sector
/// boundaries.
fn scan_sector_for_name(
    sector: &[u8],
    name: &[u8],
    lfn: &mut LfnAccum,
) -> SectorScan<(DirEntry, usize)>
{
    for (offset, raw) in sector_slots(sector)
    {
        if raw[0] == 0x00
        {
            return SectorScan::EndOfDir;
        }
        if raw[0] == 0xE5
        {
            lfn.reset();
            continue;
        }
        if raw[11] == ATTR_LFN
        {
            lfn.add_lfn_entry(raw);
            continue;
        }
        if let Some(mut entry) = parse_dir_entry(raw)
        {
            let lfn_valid = lfn.validate(&entry.name);
            if (lfn_valid && lfn.matches(name)) || name_matches(&entry.name, name)
            {
                if lfn_valid
                {
                    populate_lfn(&mut entry, lfn);
                }
                return SectorScan::Found((entry, offset));
            }
        }
        lfn.reset();
    }
    SectorScan::Continue
}

/// Scan a sector's 32-byte directory entries for the listed entry `index`,
/// counting in `listed` the entries earlier sectors listed. The `lfn`
/// accumulator carries LFN state across sector boundaries.
fn scan_sector_for_index(
    sector: &[u8],
    index: u64,
    listed: &mut u64,
    lfn: &mut LfnAccum,
) -> SectorScan<DirEntry>
{
    for (_, raw) in sector_slots(sector)
    {
        if raw[0] == 0x00
        {
            return SectorScan::EndOfDir;
        }
        if raw[0] == 0xE5
        {
            lfn.reset();
            continue;
        }
        if raw[11] == ATTR_LFN
        {
            lfn.add_lfn_entry(raw);
            continue;
        }
        if let Some(mut entry) = parse_dir_entry(raw)
        {
            if lfn.validate(&entry.name)
            {
                populate_lfn(&mut entry, lfn);
            }
            if *listed == index
            {
                return SectorScan::Found(entry);
            }
            // A directory holds at most `DIR_ENTRIES_MAX` entries, so this
            // never saturates.
            *listed = listed.saturating_add(1);
        }
        lfn.reset();
    }
    SectorScan::Continue
}

/// Copy the assembled UTF-8 long name from `lfn` into `entry.lfn`. The
/// caller has validated the run against `entry.name`
/// ([`LfnAccum::validate`]).
fn populate_lfn(entry: &mut DirEntry, lfn: &LfnAccum)
{
    let Some(len) = lfn.assemble_utf8(&mut entry.lfn)
    else
    {
        return;
    };
    // `len <= MAX_LFN_UTF8 = 765`, so it fits a `u16`.
    entry.lfn_len = u16::try_from(len).unwrap_or(0);
}

#[cfg(test)]
mod tests
{
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    const SECTOR: usize = 512;
    /// [`SECTOR`] as the BPB field holds it.
    const SECTOR_BYTES: u16 = 512;
    /// Clusters of the test volume, one sector each.
    const CLUSTERS: u32 = 64;
    const DATA_START: u32 = 16;
    const ROOT_START: u32 = 8;
    const ROOT_SECTORS: u32 = 2;

    /// Why a test reader's read failed, or the chain fault the walk found.
    #[derive(Debug, PartialEq, Eq)]
    enum Fail
    {
        Io,
        Chain(ChainFault),
    }

    /// An in-memory volume: its sectors, its FAT, the sectors and FAT
    /// entries whose reads fail, and the sectors read so far.
    struct Volume
    {
        fat_type: FatType,
        sectors: Vec<[u8; SECTOR]>,
        fat: Vec<u32>,
        bad_sectors: BTreeSet<u32>,
        bad_fat: BTreeSet<u32>,
        reads: usize,
    }

    impl Volume
    {
        fn new(fat_type: FatType) -> Self
        {
            Self {
                fat_type,
                sectors: vec![[0; SECTOR]; (DATA_START + CLUSTERS) as usize],
                fat: vec![0; (CLUSTERS + 2) as usize],
                bad_sectors: BTreeSet::new(),
                bad_fat: BTreeSet::new(),
                reads: 0,
            }
        }

        fn layout(&self) -> DirLayout
        {
            DirLayout {
                fat_type: self.fat_type,
                sectors_per_cluster: 1,
                bytes_per_sector: SECTOR_BYTES,
                data_start_sector: DATA_START,
                total_clusters: CLUSTERS,
                root_dir_start: ROOT_START,
                root_dir_sectors: ROOT_SECTORS,
            }
        }

        fn eoc(&self) -> u32
        {
            match self.fat_type
            {
                FatType::Fat16 => 0xFFFF,
                FatType::Fat32 => 0x0FFF_FFFF,
            }
        }

        /// Chain `clusters` in order, the last one ending the chain.
        fn chain(&mut self, clusters: &[u32])
        {
            for pair in clusters.windows(2)
            {
                self.fat[pair[0] as usize] = pair[1];
            }
            let last = *clusters.last().unwrap();
            self.fat[last as usize] = self.eoc();
        }

        /// Fill `cluster`'s sector with live 8.3 entries named
        /// `<prefix><n>`, `n` from `first`, one per slot.
        fn fill(&mut self, cluster: u32, prefix: u8, first: u8)
        {
            let lba = DATA_START + cluster - 2;
            for (slot, n) in (0..SECTOR / 32).zip(first..)
            {
                let raw = short(&name(prefix, n), cluster);
                self.sectors[lba as usize][slot * 32..slot * 32 + 32].copy_from_slice(&raw);
            }
        }

        /// Put `raw` in slot `slot` of sector `lba`.
        fn put(&mut self, lba: u32, slot: usize, raw: [u8; 32])
        {
            self.sectors[lba as usize][slot * 32..slot * 32 + 32].copy_from_slice(&raw);
        }
    }

    impl DirReader for Volume
    {
        type Error = Fail;

        fn chain_fault(fault: ChainFault) -> Fail
        {
            Fail::Chain(fault)
        }

        fn read_sector(&mut self, lba: u32) -> Result<&[u8], Fail>
        {
            self.reads += 1;
            if self.bad_sectors.contains(&lba)
            {
                return Err(Fail::Io);
            }
            Ok(&self.sectors[lba as usize])
        }

        fn fat_entry(&mut self, cluster: u32) -> Result<u32, Fail>
        {
            if self.bad_fat.contains(&cluster)
            {
                return Err(Fail::Io);
            }
            Ok(self.fat[cluster as usize])
        }
    }

    fn name(prefix: u8, n: u8) -> [u8; 11]
    {
        let mut sfn = *b"           ";
        sfn[0] = prefix;
        sfn[1] = b'0' + n / 10;
        sfn[2] = b'0' + n % 10;
        sfn
    }

    fn short(sfn: &[u8; 11], cluster: u32) -> [u8; 32]
    {
        let mut raw = [0u8; 32];
        raw[..11].copy_from_slice(sfn);
        raw[11] = 0x20;
        raw[26..28].copy_from_slice(&cluster.to_le_bytes()[..2]);
        raw
    }

    /// A FAT32 directory of three full clusters, 2 -> 5 -> 9: entries A00..A15,
    /// B00..B15, C00..C15, with no end marker.
    fn three_cluster_dir() -> Volume
    {
        let mut vol = Volume::new(FatType::Fat32);
        vol.chain(&[2, 5, 9]);
        vol.fill(2, b'A', 0);
        vol.fill(5, b'B', 0);
        vol.fill(9, b'C', 0);
        vol
    }

    #[test]
    fn a_locations_key_tells_every_slot_of_every_sector_apart()
    {
        let mut last = None;
        for sector_lba in [0, 1, 2, u32::MAX - 1, u32::MAX]
        {
            for slot in 0..MAX_SECTOR_SIZE / DIR_ENTRY_SIZE
            {
                let key = DirEntryLocation {
                    sector_lba,
                    offset_in_sector: slot * DIR_ENTRY_SIZE,
                }
                .key();
                assert!(last < Some(key), "sector {sector_lba}, slot {slot}");
                last = Some(key);
            }
        }
        assert_eq!(last, Some((1 << crate::key_index::KEY_BITS) - 1));
    }

    fn find(vol: &mut Volume, dir: Dir, name: &[u8]) -> Result<Option<DirEntryLocation>, Fail>
    {
        let layout = vol.layout();
        Ok(find_entry(&layout, dir, name, vol)?.map(|(_, loc)| loc))
    }

    #[test]
    fn a_name_in_a_later_cluster_is_found_at_its_slot()
    {
        let mut vol = three_cluster_dir();
        assert_eq!(
            find(&mut vol, Dir::Clustered(2), b"C03"),
            Ok(Some(DirEntryLocation {
                sector_lba: DATA_START + 9 - 2,
                offset_in_sector: 3 * 32,
            }))
        );
    }

    #[test]
    fn a_name_the_whole_chain_lacks_is_absent()
    {
        let mut vol = three_cluster_dir();
        assert_eq!(find(&mut vol, Dir::Clustered(2), b"D00"), Ok(None));
        assert_eq!(vol.reads, 3, "every cluster read before the answer");
    }

    #[test]
    fn a_name_past_the_end_marker_is_absent_without_reading_further()
    {
        let mut vol = three_cluster_dir();
        // The end marker in cluster 5 hides cluster 9.
        vol.put(DATA_START + 5 - 2, 4, [0; 32]);
        assert_eq!(find(&mut vol, Dir::Clustered(2), b"C00"), Ok(None));
        assert_eq!(vol.reads, 2);
    }

    #[test]
    fn a_failed_sector_read_is_the_readers_error_not_an_absent_name()
    {
        let mut vol = three_cluster_dir();
        vol.bad_sectors.insert(DATA_START + 5 - 2);
        assert_eq!(find(&mut vol, Dir::Clustered(2), b"C00"), Err(Fail::Io));
    }

    #[test]
    fn a_failed_fat_read_is_the_readers_error_not_an_absent_name()
    {
        let mut vol = three_cluster_dir();
        vol.bad_fat.insert(5);
        assert_eq!(find(&mut vol, Dir::Clustered(2), b"C00"), Err(Fail::Io));
    }

    #[test]
    fn a_link_outside_the_data_region_is_a_chain_fault()
    {
        for next in [0, 1, CLUSTERS + 2, 0x0FFF_FFF0]
        {
            let mut vol = three_cluster_dir();
            vol.fat[5] = next;
            assert_eq!(
                find(&mut vol, Dir::Clustered(2), b"C00"),
                Err(Fail::Chain(ChainFault::LinkOutsideData {
                    cluster: 5,
                    next
                })),
                "next={next:#x}"
            );
        }
    }

    #[test]
    fn a_bad_cluster_marker_in_the_chain_is_a_chain_fault()
    {
        let mut vol = three_cluster_dir();
        vol.fat[5] = 0x0FFF_FFF7;
        assert_eq!(
            find(&mut vol, Dir::Clustered(2), b"C00"),
            Err(Fail::Chain(ChainFault::BadCluster { cluster: 5 }))
        );
    }

    #[test]
    fn a_cyclic_chain_ends_at_the_directory_cluster_limit()
    {
        // A two-cluster cycle with no end marker. At one 512-byte sector a
        // cluster, the limit is the volume's cluster count.
        let mut vol = Volume::new(FatType::Fat32);
        vol.fat[2] = 3;
        vol.fat[3] = 2;
        vol.fill(2, b'A', 0);
        vol.fill(3, b'B', 0);
        let limit = dir_chain_limit(CLUSTERS, 1, SECTOR_BYTES);
        assert_eq!(
            find(&mut vol, Dir::Clustered(2), b"Z00"),
            Err(Fail::Chain(ChainFault::TooLong {
                cluster: 2 + limit % 2
            }))
        );
        assert_eq!(
            vol.reads, limit as usize,
            "one read per cluster up to the limit"
        );
    }

    #[test]
    fn a_chain_of_exactly_the_cluster_limit_is_read_whole()
    {
        let mut vol = Volume::new(FatType::Fat32);
        let limit = dir_chain_limit(CLUSTERS, 1, SECTOR_BYTES);
        let clusters: Vec<u32> = (2..2 + limit).collect();
        vol.chain(&clusters);
        for &c in &clusters
        {
            vol.fill(c, b'A', 0);
        }
        assert_eq!(find(&mut vol, Dir::Clustered(2), b"Z00"), Ok(None));
    }

    #[test]
    fn a_first_cluster_outside_the_data_region_is_a_chain_fault()
    {
        for cluster in [0, 1, CLUSTERS + 2]
        {
            let mut vol = Volume::new(FatType::Fat16);
            assert_eq!(
                find(&mut vol, Dir::Clustered(cluster), b"A00"),
                Err(Fail::Chain(ChainFault::StartOutsideData { cluster })),
                "cluster={cluster}"
            );
            assert_eq!(vol.reads, 0);
        }
    }

    #[test]
    fn the_fixed_root_is_read_to_its_last_sector()
    {
        let mut vol = Volume::new(FatType::Fat16);
        for (slot, n) in (0..32).zip(0u8..)
        {
            let lba = if slot < 16
            {
                ROOT_START
            }
            else
            {
                ROOT_START + 1
            };
            vol.put(lba, slot % 16, short(&name(b'Q', n), 2));
        }
        vol.put(ROOT_START + 1, 15, short(&name(b'R', 1), 2));
        assert_eq!(
            find(&mut vol, Dir::FixedRoot, b"R01"),
            Ok(Some(DirEntryLocation {
                sector_lba: ROOT_START + 1,
                offset_in_sector: 15 * 32,
            }))
        );
        assert_eq!(find(&mut vol, Dir::FixedRoot, b"S00"), Ok(None));
        vol.bad_sectors.insert(ROOT_START + 1);
        assert_eq!(find(&mut vol, Dir::FixedRoot, b"S00"), Err(Fail::Io));
    }

    #[test]
    fn node_cluster_zero_names_the_fixed_root_on_fat16_only()
    {
        assert_eq!(Dir::of_node(FatType::Fat16, 0), Dir::FixedRoot);
        assert_eq!(Dir::of_node(FatType::Fat32, 0), Dir::Clustered(0));
        assert_eq!(Dir::of_node(FatType::Fat16, 7), Dir::Clustered(7));
    }

    #[test]
    fn a_listing_counts_entries_across_clusters_and_fails_on_a_failed_read()
    {
        let mut vol = three_cluster_dir();
        // A deleted slot does not count.
        vol.put(DATA_START, 0, {
            let mut raw = short(&name(b'X', 0), 2);
            raw[0] = 0xE5;
            raw
        });
        let layout = vol.layout();
        let at = |vol: &mut Volume, index| {
            entry_at_index(&layout, Dir::Clustered(2), index, vol).map(|e| e.map(|e| e.name))
        };
        assert_eq!(at(&mut vol, 15), Ok(Some(name(b'B', 0))));
        assert_eq!(at(&mut vol, 47), Ok(None));
        vol.bad_sectors.insert(DATA_START + 9 - 2);
        assert_eq!(at(&mut vol, 40), Err(Fail::Io));
    }

    #[test]
    fn end_of_chain_markers_end_the_chain_on_both_fat_types()
    {
        for value in [0xFFF8, 0xFFFF]
        {
            assert_eq!(next_link(FatType::Fat16, CLUSTERS, 2, value), Ok(None));
        }
        for value in [0x0FFF_FFF8, 0x0FFF_FFFF]
        {
            assert_eq!(next_link(FatType::Fat32, CLUSTERS, 2, value), Ok(None));
        }
        assert_eq!(
            next_link(FatType::Fat16, CLUSTERS, 2, 0xFFF7),
            Err(ChainFault::BadCluster { cluster: 2 })
        );
        assert_eq!(next_link(FatType::Fat16, CLUSTERS, 2, 3), Ok(Some(3)));
    }

    /// Slot `at` of a directory on the chain 2 -> 3, counting from cluster
    /// 2's first slot.
    fn chain_slot(at: usize) -> DirEntryLocation
    {
        let slots = SECTOR / 32;
        DirEntryLocation {
            sector_lba: DATA_START + u32::try_from(at / slots).unwrap(),
            offset_in_sector: (at % slots) * 32,
        }
    }

    /// A directory on the chain 2 -> 3: `live` entries A00.., `deleted`
    /// deleted slots, the end-of-directory marker, and past it, to the
    /// chain's end, live-looking entries Znn, bytes the specification
    /// declares free that a reader would parse as entries.
    fn dir_with_stale_slots(live: usize, deleted: usize) -> Volume
    {
        let mut vol = Volume::new(FatType::Fat32);
        vol.chain(&[2, 3]);
        let marker = live + deleted;
        for at in 0..2 * SECTOR / 32
        {
            let mut raw = [0u8; 32];
            let n = u8::try_from(at).unwrap();
            if at < live
            {
                raw = short(&name(b'A', n), 0);
            }
            else if at < marker
            {
                raw = short(&name(b'D', n), 0);
                raw[0] = 0xE5;
            }
            else if at > marker
            {
                raw = short(&name(b'Z', n), 0);
            }
            let loc = chain_slot(at);
            vol.put(loc.sector_lba, loc.offset_in_sector / 32, raw);
        }
        vol
    }

    /// The names a listing of `vol`'s directory on cluster 2 shows, in
    /// order.
    fn listed_names(vol: &mut Volume) -> Vec<Vec<u8>>
    {
        let layout = vol.layout();
        let mut names = Vec::new();
        while let Some(entry) =
            entry_at_index(&layout, Dir::Clustered(2), names.len() as u64, vol).unwrap()
        {
            let mut out = [0u8; 255];
            let len = entry.write_display_name(&mut out, 255);
            names.push(out[..len].to_vec());
        }
        names
    }

    /// An insert whose slot run crosses the end-of-directory marker, failed
    /// at each of its slot writes in turn: the writes before the failed one
    /// landed, and the failed one either did not or did (a device may take
    /// a write it reports failed), so every prefix of the writes is a state
    /// a reader can meet (services/fs/fat/docs/crash-safety.md § Write
    /// ordering). Each prefix short of all of them lists the directory as it
    /// was, and the whole insert lists the new entry after it, so no stale
    /// slot past the old marker is ever read as an entry. The runs start at
    /// the marker or at deleted slots before it, with one to three LFN
    /// slots, inside one sector, across a sector and cluster end, and from
    /// a marker that opens the second cluster.
    #[test]
    fn an_insert_across_the_end_marker_shows_no_stale_slot_at_any_failed_write()
    {
        let sfn = *b"INSERT~1   ";
        let chksum = crate::lfn_checksum(&sfn);
        for (live, deleted) in [(1, 0), (1, 2), (13, 2), (14, 1), (14, 2), (15, 0)]
        {
            for lfn in 1..=3usize
            {
                let long: Vec<u8> = (0..13 * lfn - 3)
                    .map(|i| b"abcdefghijklmnopqrstuvwxyz"[i % 26])
                    .collect();
                let mut units = [0u16; crate::MAX_LFN_CHARS];
                let unit_count = crate::encode_lfn(&long, &mut units).unwrap();
                let units = &units[..unit_count];

                let mut vol = dir_with_stale_slots(live, deleted);
                let before = listed_names(&mut vol);
                let mut scan = crate::FreeRunScan::new(lfn + 1);
                let mut at = 0;
                loop
                {
                    let loc = chain_slot(at);
                    let byte = vol.sectors[loc.sector_lba as usize][loc.offset_in_sector];
                    let first = if scan.past_end() { 0x00 } else { byte };
                    if scan.step(first, loc)
                    {
                        break;
                    }
                    at += 1;
                }
                let run = scan.run().to_vec();
                // A run that ends before the marker (deleted slots alone)
                // needs no new marker.
                let mut writes: Vec<_> = scan
                    .end_marker()
                    .map(|loc| (loc, [0u8; 32]))
                    .into_iter()
                    .collect();
                for at in scan.write_order()
                {
                    let raw = if at < lfn
                    {
                        let seq = u8::try_from(lfn - at).unwrap();
                        crate::pack_lfn_slot(seq, at == 0, chksum, units).unwrap()
                    }
                    else
                    {
                        short(&sfn, 7)
                    };
                    writes.push((run[at], raw));
                }

                for landed in 0..=writes.len()
                {
                    let mut vol = dir_with_stale_slots(live, deleted);
                    for (loc, raw) in &writes[..landed]
                    {
                        vol.put(loc.sector_lba, loc.offset_in_sector / 32, *raw);
                    }
                    let mut expected = before.clone();
                    if landed == writes.len()
                    {
                        expected.push(long.clone());
                    }
                    assert_eq!(
                        listed_names(&mut vol),
                        expected,
                        "{live} live, {deleted} deleted, {lfn} LFN slots: {landed} of {} writes \
                         landed",
                        writes.len()
                    );
                }
            }
        }
    }
}
