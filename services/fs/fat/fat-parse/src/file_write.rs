// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/file_write.rs

//! The engine of a file write: the walk of the file's cluster chain, and the
//! sectors written, gathered into runs of contiguous sectors.
//!
//! [`write_range`] writes a file's bytes from its old size, or from the
//! payload's offset when that is lower, to the payload's end: zeros up to the
//! offset, then the payload, each sector's share as [`sector_write`] gives
//! it. It composes each sector in a run buffer, reading first a sector that
//! holds old bytes of the file the share leaves, and hands the buffer to
//! [`SectorIo::write_run`] as one device write when the next sector does not
//! follow the run's last on the device (the end of an extent, at a cluster
//! boundary whose next cluster lies elsewhere) or the buffer is full, and at
//! the end of the write. Clusters at consecutive sectors join one run. Each
//! block request pays a fixed cost (the driver's DMA mapping through devmgr,
//! the interrupt, the IPC round trips) that a run pays once for its sectors.
//!
//! One write fills at most [`GAP_MAX`] bytes of zeros. A payload that lies
//! farther past the file's end is not written: the write extends the file by
//! that much and says so ([`Written::whole`]), and its client sends it again.
//!
//! The write follows the chain's links through the clusters the file's old
//! size needs, and allocates only past them ([`ChainWalk`]). A chain that ends
//! before them is corrupt: a cluster linked there would show its earlier
//! owner's bytes as the file's. A write that fails gives back the clusters it
//! allocated ([`SectorIo::release`]), so it leaves the chain as it was.
//!
//! The FAT and the device I/O stay with the caller, behind [`SectorIo`].

use core::num::NonZeroU64;

use crate::{file_position, sector_write};

/// Most bytes between a file's end and a payload past it that one write fills
/// with zeros. The driver serves one request at a time, so the bound is what
/// the write may cost its other clients, and it holds at any volume size. 64
/// KiB is a tuning value (docs/limits.md): at the slowest rate recorded for a
/// write of the driver, about 150 KB/s, it ends well within the 5 s bound of
/// an `FS_UNMOUNT` queued behind it.
pub const GAP_MAX: u64 = 64 * 1024;

/// The I/O, the FAT, and the allocator a file write needs from the driver.
pub trait SectorIo
{
    /// The driver's error, which [`write_range`] returns as it is.
    type Error;

    /// The cluster after `cluster` in the file's chain; `None` when `cluster`
    /// ends it.
    ///
    /// # Errors
    /// The driver's, for a link it cannot read or a corrupt one.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, Self::Error>;

    /// Allocate a cluster, linked after `last`, the file's last cluster, or
    /// after none for a file with no chain.
    ///
    /// # Errors
    /// The driver's, for a volume with no free cluster or a FAT it cannot
    /// write. The chain is then as it was.
    fn allocate(&mut self, last: Option<u32>) -> Result<u32, Self::Error>;

    /// Take back the clusters `added` names, which a write that failed
    /// allocated: end the file's chain where it ended before the write, and
    /// free them.
    fn release(&mut self, added: Added);

    /// The first sector of data cluster `cluster`.
    fn cluster_sector(&self, cluster: u32) -> u64;

    /// Read sector `lba` into `buf`, which is one sector long.
    ///
    /// # Errors
    /// The driver's, for a failed read.
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), Self::Error>;

    /// Write `sectors`, whole sectors from `lba` on, in one device write.
    ///
    /// # Errors
    /// The driver's, for a write the device refused.
    fn write_run(&mut self, lba: u64, sectors: &[u8]) -> Result<(), Self::Error>;
}

/// The volume's cluster geometry, from its BPB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry
{
    pub sectors_per_cluster: u8,
    pub bytes_per_sector: u16,
}

/// One write of a file: `data` at byte `offset`, into a file that held
/// `old_size` bytes before it, in the chain from `first_cluster` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileWrite<'a>
{
    /// The file's first cluster, a data cluster; `None` for a file with no
    /// chain.
    pub first_cluster: Option<u32>,
    pub offset: u64,
    pub old_size: u64,
    pub data: &'a [u8],
}

/// The clusters a write allocated, one chain from `first` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added
{
    /// The file's last cluster before the write, which now links to `first`;
    /// `None` when the file had no chain.
    pub after: Option<u32>,
    pub first: u32,
}

/// What a write left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written
{
    /// The file's first cluster; `None` when it still has no chain, after a
    /// write of no bytes.
    pub first_cluster: Option<u32>,
    /// The file's size.
    pub size: u64,
    /// The payload is in the file. `false` when the payload's offset lay more
    /// than [`GAP_MAX`] bytes past the file's end: the file is `GAP_MAX` bytes
    /// of zeros longer, and holds nothing of the payload.
    pub whole: bool,
    /// The clusters the write allocated, which the caller gives back
    /// ([`SectorIo::release`]) when it cannot record the file's new size.
    pub added: Option<Added>,
}

/// Why [`write_range`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError<E>
{
    /// The geometry places no byte (a zero sector or cluster size), the run
    /// buffer holds no whole sector, or the write ends past `u64::MAX`; no
    /// I/O was made.
    Geometry,
    /// The file's chain ends before the clusters its size needs, or the file
    /// has a size and no chain. Nothing past the chain's end was written.
    ShortChain,
    /// A [`SectorIo`] call failed with this error. The runs written before it
    /// stay written.
    Io(E),
}

/// The place of a write in its file's cluster chain.
struct ChainWalk
{
    /// The file's first cluster, once it has one.
    first: Option<u32>,
    /// Clusters the file's old size needs.
    held: u64,
    /// The cluster the walk stands at, and its index in the chain; `None`
    /// before the first.
    at: Option<(u64, u32)>,
    /// The clusters allocated so far.
    added: Option<Added>,
}

impl ChainWalk
{
    /// The cluster at `index` in the chain, at or past the one the walk
    /// stands at, reached by its links. Past the clusters the old size needs
    /// a chain that ends takes a new cluster.
    fn reach<I: SectorIo>(&mut self, io: &mut I, index: u64) -> Result<u32, WriteError<I::Error>>
    {
        loop
        {
            let (walked, last) = match self.at
            {
                Some((at, cluster)) if at >= index => return Ok(cluster),
                Some((at, cluster)) => (at.saturating_add(1), Some(cluster)),
                None => (0, None),
            };
            let next = match last
            {
                Some(last) => io.next_cluster(last).map_err(WriteError::Io)?,
                None => self.first,
            };
            let cluster = match next
            {
                Some(next) => next,
                None if walked < self.held => return Err(WriteError::ShortChain),
                None =>
                {
                    let new = io.allocate(last).map_err(WriteError::Io)?;
                    self.first.get_or_insert(new);
                    self.added.get_or_insert(Added {
                        after: last,
                        first: new,
                    });
                    new
                }
            };
            self.at = Some((walked, cluster));
        }
    }
}

/// Sectors composed in the run buffer and not yet written: `len` sectors from
/// `first` on.
#[derive(Clone, Copy, Default)]
struct PendingRun
{
    first: u64,
    len: usize,
}

impl PendingRun
{
    /// Whether sector `lba` can join the run, which holds at most `capacity`
    /// sectors: the run is empty, or it has room and `lba` follows its last
    /// sector on the device.
    fn takes(self, lba: u64, capacity: usize) -> bool
    {
        self.len == 0
            || (self.len < capacity
                && u64::try_from(self.len)
                    .ok()
                    .and_then(|len| self.first.checked_add(len))
                    == Some(lba))
    }
}

/// Write `write` through `io`, in runs of at most the whole sectors `run`
/// holds (module docs). A write of no bytes writes nothing. The caller has
/// checked that `first_cluster` lies in the data region.
///
/// The runs are written in file order, each through before the next sector
/// is composed past it, so the device holds the write once this returns
/// `Ok`.
///
/// # Errors
/// [`WriteError::Geometry`] before any I/O when the geometry or the run
/// buffer cannot hold a sector or the write's end overflows;
/// [`WriteError::ShortChain`] for a chain the file's size runs past;
/// [`WriteError::Io`] with the first failed [`SectorIo`] call's error, which
/// ends the write there. A write that fails has given back the clusters it
/// allocated ([`SectorIo::release`]).
pub fn write_range<I: SectorIo>(
    io: &mut I,
    geometry: Geometry,
    write: &FileWrite<'_>,
    run: &mut [u8],
) -> Result<Written, WriteError<I::Error>>
{
    if write.data.is_empty()
    {
        return Ok(Written {
            first_cluster: write.first_cluster,
            size: write.old_size,
            whole: true,
            added: None,
        });
    }
    let end = u64::try_from(write.data.len())
        .ok()
        .and_then(|len| write.offset.checked_add(len))
        .ok_or(WriteError::Geometry)?;
    let cluster_bytes = u64::from(geometry.bytes_per_sector)
        .checked_mul(u64::from(geometry.sectors_per_cluster))
        .and_then(NonZeroU64::new)
        .ok_or(WriteError::Geometry)?;
    // A payload farther past the end than one write fills is left for a later
    // write, and this one is of the zeros alone.
    let reach = write.old_size.saturating_add(GAP_MAX);
    let whole = write.offset <= reach;
    let part = if whole
    {
        *write
    }
    else
    {
        FileWrite {
            offset: reach,
            data: &[],
            ..*write
        }
    };
    let end = if whole { end } else { reach };
    let mut chain = ChainWalk {
        first: write.first_cluster,
        held: write.old_size.div_ceil(cluster_bytes.get()),
        at: None,
        added: None,
    };
    match write_sectors(io, geometry, &mut chain, &part, end, run)
    {
        Ok(()) => Ok(Written {
            first_cluster: chain.first,
            size: write.old_size.max(end),
            whole,
            added: chain.added,
        }),
        Err(e) =>
        {
            if let Some(added) = chain.added
            {
                io.release(added);
            }
            Err(e)
        }
    }
}

/// Write the file's bytes from its old size, or from `write.offset` when that
/// is lower, to `end`, the end of `write.data` at its offset, in the clusters
/// `chain` reaches.
fn write_sectors<I: SectorIo>(
    io: &mut I,
    geometry: Geometry,
    chain: &mut ChainWalk,
    write: &FileWrite<'_>,
    end: u64,
    run: &mut [u8],
) -> Result<(), WriteError<I::Error>>
{
    let bytes_per_sector = usize::from(geometry.bytes_per_sector);
    let capacity = run
        .len()
        .checked_div(bytes_per_sector)
        .filter(|&sectors| sectors > 0)
        .ok_or(WriteError::Geometry)?;
    let mut at = write.offset.min(write.old_size);
    let mut pending = PendingRun::default();
    let mut rest = write.data;
    while at < end
    {
        let pos = file_position(at, geometry.sectors_per_cluster, geometry.bytes_per_sector)
            .ok_or(WriteError::Geometry)?;
        let cluster = chain.reach(io, pos.cluster_index)?;
        let lba = io
            .cluster_sector(cluster)
            .checked_add(u64::from(pos.sector_in_cluster))
            .ok_or(WriteError::Geometry)?;
        let share = sector_write(&pos, at, write.offset, end, write.old_size)
            .ok_or(WriteError::Geometry)?;
        if !pending.takes(lba, capacity)
        {
            flush(io, &mut pending, run, bytes_per_sector)?;
        }
        if pending.len == 0
        {
            pending.first = lba;
        }
        let sector = sector_slot(run, pending.len, bytes_per_sector).ok_or(WriteError::Geometry)?;
        // Read-modify-write the sector only when it holds old bytes of the
        // file the share leaves; any other sector is written from zeros.
        if share.read_first
        {
            io.read_sector(lba, sector).map_err(WriteError::Io)?;
        }
        else
        {
            sector.fill(0);
        }
        // The share ends at or before the sector's end.
        let (gap, payload) = sector
            .get_mut(pos.offset_in_sector..)
            .and_then(|dst| dst.split_at_mut_checked(share.zeros))
            .ok_or(WriteError::Geometry)?;
        gap.fill(0);
        let (chunk, tail) = rest.split_at_checked(share.data).unwrap_or((rest, &[]));
        for (d, &b) in payload.iter_mut().zip(chunk)
        {
            *d = b;
        }
        rest = tail;
        // Below `capacity`, a `usize`: `takes` admitted the sector.
        pending.len = pending.len.saturating_add(1);
        // The share is at most the sector's bytes left and ends at or before
        // `end`, so neither step saturates, and each moves `at` forward.
        at = at
            .saturating_add(share.zeros as u64)
            .saturating_add(share.data as u64);
    }
    flush(io, &mut pending, run, bytes_per_sector)
}

/// Sector `index` of the run buffer `run`, of `bytes_per_sector` bytes;
/// `None` past the buffer.
fn sector_slot(run: &mut [u8], index: usize, bytes_per_sector: usize) -> Option<&mut [u8]>
{
    let start = index.checked_mul(bytes_per_sector)?;
    run.get_mut(start..start.checked_add(bytes_per_sector)?)
}

/// Write the pending run, if it holds a sector, and empty it.
fn flush<I: SectorIo>(
    io: &mut I,
    pending: &mut PendingRun,
    run: &[u8],
    bytes_per_sector: usize,
) -> Result<(), WriteError<I::Error>>
{
    if pending.len == 0
    {
        return Ok(());
    }
    let sectors = pending
        .len
        .checked_mul(bytes_per_sector)
        .and_then(|bytes| run.get(..bytes))
        .ok_or(WriteError::Geometry)?;
    io.write_run(pending.first, sectors)
        .map_err(WriteError::Io)?;
    pending.len = 0;
    Ok(())
}

#[cfg(test)]
mod tests
{
    use std::collections::BTreeMap;

    use super::*;

    /// First sector of cluster 2 on the model volume.
    const DATA_START: u64 = 100;

    /// A volume a write runs against: the file's chain, the clusters an
    /// allocation takes next, the sectors written, and a log of the I/O.
    struct Model
    {
        geometry: Geometry,
        chain: Vec<u32>,
        free: Vec<u32>,
        sectors: BTreeMap<u64, Vec<u8>>,
        /// `(first sector, sectors)` of each run written, in order.
        runs: Vec<(u64, usize)>,
        reads: Vec<u64>,
        released: Vec<Added>,
        /// A run write starting at this sector fails.
        refuse_write_at: Option<u64>,
        /// A read of this sector fails.
        refuse_read_at: Option<u64>,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum ModelError
    {
        Refused,
        NoSpace,
    }

    impl Model
    {
        fn new(sectors_per_cluster: u8, bytes_per_sector: u16, chain: &[u32]) -> Self
        {
            Self {
                geometry: Geometry {
                    sectors_per_cluster,
                    bytes_per_sector,
                },
                chain: chain.to_vec(),
                free: Vec::new(),
                sectors: BTreeMap::new(),
                runs: Vec::new(),
                reads: Vec::new(),
                released: Vec::new(),
                refuse_write_at: None,
                refuse_read_at: None,
            }
        }

        fn sector_size(&self) -> usize
        {
            usize::from(self.geometry.bytes_per_sector)
        }

        /// The file's byte `at`, as the device holds it.
        fn file_byte(&self, at: u64) -> u8
        {
            let bps = u64::from(self.geometry.bytes_per_sector);
            let cluster_bytes = bps * u64::from(self.geometry.sectors_per_cluster);
            let cluster = self.chain[idx(at / cluster_bytes)];
            let lba = self.cluster_sector(cluster) + (at % cluster_bytes) / bps;
            self.sectors.get(&lba).map_or(0, |s| s[idx(at % bps)])
        }

        /// Fill the file's first `len` bytes, on its chain, with `byte`.
        fn fill_file(&mut self, len: u64, byte: u8)
        {
            let bps = u64::from(self.geometry.bytes_per_sector);
            let sectors = len.div_ceil(bps);
            let per_cluster = u64::from(self.geometry.sectors_per_cluster);
            for s in 0..sectors
            {
                let lba = self.cluster_sector(self.chain[idx(s / per_cluster)]) + s % per_cluster;
                self.sectors.insert(lba, vec![byte; self.sector_size()]);
            }
        }
    }

    impl SectorIo for Model
    {
        type Error = ModelError;

        fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, ModelError>
        {
            let at = self.chain.iter().position(|&c| c == cluster).unwrap();
            Ok(self.chain.get(at + 1).copied())
        }

        fn allocate(&mut self, last: Option<u32>) -> Result<u32, ModelError>
        {
            assert_eq!(
                last,
                self.chain.last().copied(),
                "a cluster is linked after the chain's last"
            );
            if self.free.is_empty()
            {
                return Err(ModelError::NoSpace);
            }
            let next = self.free.remove(0);
            self.chain.push(next);
            Ok(next)
        }

        fn release(&mut self, added: Added)
        {
            let at = self.chain.iter().position(|&c| c == added.first).unwrap();
            assert_eq!(
                added.after,
                at.checked_sub(1).map(|last| self.chain[last]),
                "the clusters added follow the chain's old last"
            );
            self.free.extend(self.chain.drain(at..));
            self.released.push(added);
        }

        fn cluster_sector(&self, cluster: u32) -> u64
        {
            DATA_START + u64::from(cluster - 2) * u64::from(self.geometry.sectors_per_cluster)
        }

        fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ModelError>
        {
            if self.refuse_read_at == Some(lba)
            {
                return Err(ModelError::Refused);
            }
            self.reads.push(lba);
            match self.sectors.get(&lba)
            {
                Some(s) => buf.copy_from_slice(s),
                None => buf.fill(0),
            }
            Ok(())
        }

        fn write_run(&mut self, lba: u64, sectors: &[u8]) -> Result<(), ModelError>
        {
            if self.refuse_write_at == Some(lba)
            {
                return Err(ModelError::Refused);
            }
            let size = self.sector_size();
            assert_eq!(sectors.len() % size, 0, "a run holds whole sectors");
            for (i, sector) in sectors.chunks(size).enumerate()
            {
                self.sectors.insert(lba + i as u64, sector.to_vec());
            }
            self.runs.push((lba, sectors.len() / size));
            Ok(())
        }
    }

    fn idx(at: u64) -> usize
    {
        usize::try_from(at).unwrap()
    }

    fn pattern(len: usize) -> Vec<u8>
    {
        (0..len)
            .map(|i| u8::try_from(i % 251 + 1).unwrap())
            .collect()
    }

    fn run(
        model: &mut Model,
        offset: u64,
        old_size: u64,
        data: &[u8],
        buffer: usize,
    ) -> Result<Written, WriteError<ModelError>>
    {
        let mut run = vec![0u8; buffer];
        let geometry = model.geometry;
        write_range(
            model,
            geometry,
            &FileWrite {
                first_cluster: model.chain.first().copied(),
                offset,
                old_size,
                data,
            },
            &mut run,
        )
    }

    #[test]
    fn a_page_over_consecutive_clusters_is_one_run()
    {
        let mut model = Model::new(1, 512, &[2, 3, 4, 5, 6, 7, 8, 9]);
        model.fill_file(4096, 0xAA);
        let data = pattern(4096);
        run(&mut model, 0, 4096, &data, 4096).unwrap();
        assert_eq!(model.runs, vec![(DATA_START, 8)]);
        assert!(model.reads.is_empty(), "whole sectors are not read first");
        assert!((0..4096).all(|i| model.file_byte(i) == data[idx(i)]));
    }

    #[test]
    fn a_run_ends_where_the_chain_leaves_consecutive_sectors()
    {
        // Two sectors per cluster; clusters 2 and 3 are adjacent, 5 is not.
        let mut model = Model::new(2, 512, &[2, 3, 5]);
        let data = pattern(3 * 1024);
        run(&mut model, 0, 3 * 1024, &data, 4096).unwrap();
        let fifth = model.cluster_sector(5);
        assert_eq!(model.runs, vec![(DATA_START, 4), (fifth, 2)]);
        assert!((0..3 * 1024).all(|i| model.file_byte(i) == data[idx(i)]));
    }

    #[test]
    fn partial_first_and_last_sectors_keep_the_bytes_the_write_leaves()
    {
        let mut model = Model::new(4, 512, &[2]);
        model.fill_file(2048, 0xAA);
        let data = pattern(1000);
        run(&mut model, 100, 2048, &data, 4096).unwrap();
        // Sectors 0 to 2 of the file, the first and last read first.
        assert_eq!(model.runs, vec![(DATA_START, 3)]);
        assert_eq!(model.reads, vec![DATA_START, DATA_START + 2]);
        for i in 0..2048u64
        {
            let want = if (100..1100).contains(&i)
            {
                data[idx(i - 100)]
            }
            else
            {
                0xAA
            };
            assert_eq!(model.file_byte(i), want, "file byte {i}");
        }
    }

    #[test]
    fn a_write_longer_than_the_run_buffer_splits_into_buffer_runs()
    {
        // A write past the end: zeros from the old size 0 to offset 3000,
        // then 4096 bytes, 14 sectors over consecutive clusters.
        let mut model = Model::new(1, 512, &[2]);
        model.free = (3..20).collect();
        let data = pattern(4096);
        run(&mut model, 3000, 0, &data, 4096).unwrap();
        assert_eq!(model.runs, vec![(DATA_START, 8), (DATA_START + 8, 6)]);
        assert!(model.reads.is_empty(), "no sector holds old bytes");
        for i in 0..7096u64
        {
            let want = if i < 3000 { 0 } else { data[idx(i - 3000)] };
            assert_eq!(model.file_byte(i), want, "file byte {i}");
        }
    }

    #[test]
    fn a_cluster_allocated_at_the_chain_end_joins_the_run_when_adjacent()
    {
        let mut model = Model::new(1, 512, &[2]);
        model.free = vec![3, 9];
        model.fill_file(512, 0xAA);
        let data = pattern(1536);
        run(&mut model, 0, 512, &data, 4096).unwrap();
        assert_eq!(model.chain, vec![2, 3, 9]);
        assert_eq!(
            model.runs,
            vec![(DATA_START, 2), (model.cluster_sector(9), 1)]
        );
    }

    #[test]
    fn a_one_sector_buffer_writes_each_sector_alone()
    {
        // 4096-byte sectors: one fills the page-sized run buffer.
        let mut model = Model::new(1, 4096, &[2, 3]);
        let data = pattern(8192);
        run(&mut model, 0, 8192, &data, 4096).unwrap();
        assert_eq!(model.runs, vec![(DATA_START, 1), (DATA_START + 1, 1)]);
    }

    #[test]
    fn a_refused_run_write_ends_the_write_there()
    {
        let mut model = Model::new(1, 512, &[2, 3, 7]);
        model.refuse_write_at = Some(DATA_START);
        let data = pattern(1536);
        assert_eq!(
            run(&mut model, 0, 1536, &data, 4096),
            Err(WriteError::Io(ModelError::Refused))
        );
        assert!(model.runs.is_empty(), "no run after the refused one");
        assert!(model.sectors.is_empty());
    }

    #[test]
    fn a_failed_read_or_allocation_ends_the_write_with_its_error()
    {
        let mut model = Model::new(1, 512, &[2]);
        model.fill_file(512, 0xAA);
        model.refuse_read_at = Some(DATA_START);
        assert_eq!(
            run(&mut model, 10, 512, &pattern(10), 4096),
            Err(WriteError::Io(ModelError::Refused))
        );
        assert_eq!(model.runs, Vec::new());

        // The chain ends after the first cluster and no cluster is free: the
        // allocation at the boundary fails before the first cluster's run,
        // still pending, is written.
        let mut model = Model::new(1, 512, &[2]);
        assert_eq!(
            run(&mut model, 0, 0, &pattern(1024), 4096),
            Err(WriteError::Io(ModelError::NoSpace))
        );
        assert!(
            model.runs.is_empty(),
            "the pending run is not written past a failed step"
        );
    }

    #[test]
    fn a_geometry_that_places_no_sector_makes_no_io()
    {
        let mut zero = Model::new(0, 512, &[2]);
        assert_eq!(
            run(&mut zero, 0, 0, &pattern(10), 4096),
            Err(WriteError::Geometry)
        );
        let mut short = Model::new(1, 512, &[2]);
        assert_eq!(
            run(&mut short, 0, 0, &pattern(10), 256),
            Err(WriteError::Geometry)
        );
        assert!(zero.runs.is_empty() && short.runs.is_empty() && short.reads.is_empty());
    }

    #[test]
    fn an_empty_write_writes_nothing()
    {
        let mut model = Model::new(1, 512, &[2]);
        let written = run(&mut model, 4096, 0, &[], 4096).unwrap();
        assert_eq!(model.runs, Vec::new());
        assert_eq!((written.size, written.added), (0, None));
        assert_eq!(model.chain, vec![2]);
    }

    #[test]
    fn a_file_with_a_size_and_no_chain_takes_no_cluster()
    {
        let mut model = Model::new(1, 512, &[]);
        model.free = (2..20).collect();
        for offset in [0, 100, 1000, 5000]
        {
            assert_eq!(
                run(&mut model, offset, 1000, &pattern(10), 4096),
                Err(WriteError::ShortChain),
                "offset {offset}"
            );
        }
        assert!(model.chain.is_empty() && model.runs.is_empty() && model.released.is_empty());
    }

    #[test]
    fn a_chain_shorter_than_the_size_takes_no_cluster()
    {
        // A size of 1025 bytes needs three clusters of 512; the chain has two.
        let mut model = Model::new(1, 512, &[2, 3]);
        model.free = (4..20).collect();
        for offset in [1024, 1025, 3000]
        {
            assert_eq!(
                run(&mut model, offset, 1025, &pattern(10), 4096),
                Err(WriteError::ShortChain),
                "offset {offset}"
            );
        }
        assert_eq!(model.chain, vec![2, 3]);
        assert_eq!(model.runs, []);
        // At 1024 bytes the two clusters hold the whole file, and an append
        // takes the third.
        let written = run(&mut model, 1024, 1024, &pattern(10), 4096).unwrap();
        assert_eq!(model.chain, vec![2, 3, 4]);
        assert_eq!(
            written.added,
            Some(Added {
                after: Some(3),
                first: 4
            })
        );
    }

    #[test]
    fn a_chain_longer_than_the_size_is_written_before_a_cluster_is_taken()
    {
        let mut model = Model::new(1, 512, &[2, 7]);
        model.free = vec![3];
        run(&mut model, 512, 512, &pattern(512), 4096).unwrap();
        assert_eq!(model.chain, vec![2, 7]);
        assert_eq!(model.free, vec![3]);
    }

    #[test]
    fn a_failed_write_gives_back_the_clusters_it_took()
    {
        // No chain before: every cluster taken goes back, at whichever step
        // the write fails.
        let mut model = Model::new(1, 512, &[]);
        model.free = vec![2, 3];
        assert_eq!(
            run(&mut model, 0, 0, &pattern(1536), 4096),
            Err(WriteError::Io(ModelError::NoSpace))
        );
        assert_eq!(model.chain, []);
        assert_eq!(model.free, vec![2, 3]);

        model.refuse_write_at = Some(DATA_START);
        assert_eq!(
            run(&mut model, 0, 0, &pattern(512), 4096),
            Err(WriteError::Io(ModelError::Refused))
        );
        assert_eq!(model.chain, []);
        assert_eq!(model.free.len(), 2);

        // A chain before: it ends where it ended.
        let mut model = Model::new(1, 512, &[2]);
        model.free = vec![5, 9];
        assert_eq!(
            run(&mut model, 512, 512, &pattern(1536), 4096),
            Err(WriteError::Io(ModelError::NoSpace))
        );
        assert_eq!(model.chain, vec![2]);
        assert_eq!(model.free, vec![5, 9]);
        assert_eq!(
            model.released,
            vec![Added {
                after: Some(2),
                first: 5
            }]
        );
    }

    #[test]
    fn a_failed_write_that_took_no_cluster_gives_none_back()
    {
        let mut model = Model::new(1, 512, &[2]);
        model.refuse_write_at = Some(DATA_START);
        assert_eq!(
            run(&mut model, 0, 512, &pattern(512), 4096),
            Err(WriteError::Io(ModelError::Refused))
        );
        assert_eq!(model.released, []);
        assert_eq!(model.chain, vec![2]);
    }

    #[test]
    fn a_payload_far_past_the_end_is_reached_a_bounded_gap_at_a_time()
    {
        let mut model = Model::new(8, 512, &[]);
        model.free = (2..100).collect();
        let data = pattern(100);
        let offset = 2 * GAP_MAX + 5000;
        let mut size = 23;
        run(&mut model, 0, 0, &data[..23], 4096).unwrap();
        for step in 1..=2
        {
            model.runs.clear();
            let written = run(&mut model, offset, size, &data, 4096).unwrap();
            assert!(!written.whole);
            assert_eq!(written.size, 23 + step * GAP_MAX);
            let sectors: usize = model.runs.iter().map(|&(_, len)| len).sum();
            assert!(sectors as u64 <= GAP_MAX / 512 + 1, "{sectors} sectors");
            size = written.size;
        }
        // The rest of the gap is within one write's reach.
        let written = run(&mut model, offset, size, &data, 4096).unwrap();
        assert!(written.whole);
        assert_eq!(written.size, offset + 100);
        for i in 0..written.size
        {
            let want = match i
            {
                0..23 => data[idx(i)],
                _ if i < offset => 0,
                _ => data[idx(i - offset)],
            };
            assert_eq!(model.file_byte(i), want, "file byte {i}");
        }
    }

    #[test]
    fn a_gap_of_the_bound_is_filled_with_its_payload_and_one_byte_more_is_not()
    {
        for (offset, whole, size) in [(GAP_MAX, true, GAP_MAX + 1), (GAP_MAX + 1, false, GAP_MAX)]
        {
            let mut model = Model::new(8, 512, &[]);
            model.free = (2..100).collect();
            let written = run(&mut model, offset, 0, &[7], 4096).unwrap();
            assert_eq!((written.whole, written.size), (whole, size));
        }
    }
}
