// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/dir.rs

//! FAT directory entry parsing, LFN assembly, and path resolution.
//!
//! Handles 8.3 short file names, long file name (LFN) directory
//! entries, path component splitting, and cluster-chain directory
//! traversal for both FAT16 fixed root and FAT32 clustered directories.
//!
//! Long file names are assembled UCS-2 → UTF-8 with proper checksum
//! validation against the trailing 8.3 entry per the
//! Microsoft FAT specification (`LDIR_Chksum` vs `lfn_checksum`); a
//! corrupted or out-of-order LFN run is discarded and the caller falls
//! back to the 8.3 form. The 8.3 form honours the NT case-flag bits
//! (`DIR_NTRes` byte 12, bits 0x08 / 0x10) so files like `boot.conf`
//! that have no LFN entry still surface lower-case rather than as
//! `BOOT    CON`.

use crate::alloc::{
    FatError, claim_cluster, find_free_cluster, free_cluster_chain, read_fat_entry,
};
use crate::bpb::{FatState, FatType, MAX_SECTOR_SIZE, sector_buffer};
use crate::cache::PageCache;
use crate::fat::chain_next;
use fat_parse::dir_walk::{
    ChainFault, Dir, DirLayout, DirReader, SectorScan, entry_at_index, find_entry, sector_slots,
    walk,
};

// The pure 8.3/LFN decoders, checksum, case folding, entry parse, and removal
// slot-run scan live in the host-testable `fat_parse` crate; the directory
// search and mutation engine below consumes them over block I/O.
pub use fat_parse::dir_walk::DirEntryLocation;
use fat_parse::{
    ATTR_LFN, FreeRunScan, RemoveRunScan, RemoveStep, TailSet, compose_tailed_name, encode_lfn,
    is_strict_83_char, pack_lfn_slot, short_name_case, strict_83,
};
pub use fat_parse::{
    DirEntry, MAX_LFN_CHARS, MAX_LFN_UTF8, lfn_checksum, parse_dir_entry, to_upper,
};

// ── Chain walking ─────────────────────────────────────────────────────────

/// Step a directory walk from `cluster` to the next cluster of its chain.
///
/// `steps` counts the clusters the walk has left. A directory holds at most
/// [`fat_parse::DIR_ENTRIES_MAX`] entries, so its chain holds at most
/// [`fat_parse::dir_chain_limit`] clusters, never more than the volume has;
/// a longer chain is corrupt, a cycle among them, and the walk stops there
/// after a bounded number of sector scans instead of holding the single
/// service thread for as many as the volume's cluster count allows.
///
/// # Errors
/// [`FatError::Corrupt`] past the directory's cluster limit; otherwise the
/// errors of [`chain_next`].
fn next_dir_cluster(
    state: &mut FatState,
    cluster: u32,
    steps: &mut u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<Option<u32>, FatError>
{
    *steps = steps.saturating_add(1);
    let limit = fat_parse::dir_chain_limit(
        state.total_clusters,
        state.sectors_per_cluster,
        state.bytes_per_sector,
    );
    if *steps > limit
    {
        return Err(chain_fault(ChainFault::TooLong { cluster }));
    }
    chain_next(state, cluster, cache, ipc_buf)
}

/// The first cluster of a clustered directory walk over `dir_cluster`.
///
/// Cluster 0 names the FAT16 fixed root, which callers walk separately
/// before reaching here; the FAT32 root is reached by its own cluster
/// number. A directory cluster outside the data region (0 or 1 on a
/// clustered walk, or past the volume) comes from a corrupt directory
/// entry, and `cluster_to_sector` would clamp it onto cluster 2, so the
/// walk would read another directory in its place.
///
/// # Errors
/// [`FatError::Corrupt`] when `dir_cluster` lies outside the data region.
fn dir_start_cluster(state: &FatState, dir_cluster: u32) -> Result<u32, FatError>
{
    if state.is_data_cluster(dir_cluster)
    {
        Ok(dir_cluster)
    }
    else
    {
        Err(chain_fault(ChainFault::StartOutsideData {
            cluster: dir_cluster,
        }))
    }
}

// ── Directory search ──────────────────────────────────────────────────────

/// The block reads of a directory walk ([`walk`]), through the page cache
/// and the driver's FAT-sector cache.
struct CacheReader<'a>
{
    state: &'a mut FatState,
    cache: &'a PageCache,
    ipc_buf: *mut u64,
    buf: Box<[u8; MAX_SECTOR_SIZE]>,
}

impl DirReader for CacheReader<'_>
{
    type Error = FatError;

    fn chain_fault(fault: ChainFault) -> FatError
    {
        chain_fault(fault)
    }

    fn read_sector(&mut self, lba: u32) -> Result<&[u8], FatError>
    {
        if !self
            .cache
            .read_sector(u64::from(lba), &mut *self.buf, self.ipc_buf)
        {
            return Err(FatError::Io);
        }
        Ok(self.state.sector(&self.buf))
    }

    fn fat_entry(&mut self, cluster: u32) -> Result<u32, FatError>
    {
        read_fat_entry(self.state, cluster, self.cache, self.ipc_buf)
    }
}

/// The driver's error for the chain fault `fault`: on-disk corruption,
/// logged, and answered as [`FatError::Corrupt`].
pub fn chain_fault(fault: ChainFault) -> FatError
{
    {
        match fault
        {
            ChainFault::StartOutsideData { cluster } =>
            {
                std::os::seraph::log!(
                    warn: "directory walk from cluster {cluster} outside data region"
                );
            }
            ChainFault::BadCluster { cluster } =>
            {
                std::os::seraph::log!(warn: "FAT chain at cluster {cluster} reaches a bad cluster");
            }
            ChainFault::LinkOutsideData { cluster, next } =>
            {
                std::os::seraph::log!(
                    warn: "FAT chain at cluster {cluster} points outside the data region, next={next}"
                );
            }
            ChainFault::TooLong { cluster } =>
            {
                std::os::seraph::log!(warn: "directory chain through cluster {cluster} has a cycle");
            }
        }
        FatError::Corrupt
    }
}

/// The geometry of the mounted volume's directories and a reader of them
/// through the page cache, with a sector buffer of its own.
///
/// # Errors
/// [`FatError::NoMemory`] when the heap cannot hold the sector buffer.
fn cache_reader<'a>(
    state: &'a mut FatState,
    cache: &'a PageCache,
    ipc_buf: *mut u64,
) -> Result<(DirLayout, CacheReader<'a>), FatError>
{
    let layout = state.dir_layout();
    let buf = sector_buffer()?;
    Ok((
        layout,
        CacheReader {
            state,
            cache,
            ipc_buf,
            buf,
        },
    ))
}

/// Walk directory `dir` through the page cache with `scan`
/// ([`fat_parse::dir_walk::walk`]).
///
/// # Errors
/// [`FatError::NoMemory`] when the heap cannot hold a sector buffer;
/// [`FatError::Io`] when a directory or FAT sector cannot be read;
/// [`FatError::Corrupt`] when the directory's first cluster or a link
/// lies outside the data region, a link is a bad-cluster marker, or the
/// chain is longer than a directory may be (a cycle).
fn walk_dir<T>(
    state: &mut FatState,
    dir: Dir,
    cache: &PageCache,
    ipc_buf: *mut u64,
    scan: impl FnMut(u32, &[u8]) -> SectorScan<T>,
) -> Result<Option<T>, FatError>
{
    let (layout, mut reader) = cache_reader(state, cache, ipc_buf)?;
    walk(&layout, dir, &mut reader, scan)
}

/// Search the directory of node cluster `dir_cluster` (0 the FAT16 fixed
/// root) for the entry `name` names, by its long or its 8.3 name, and the
/// location of its 8.3 slot, which a caller patches when a write changes
/// the entry's `first_cluster` or `size` ([`update_entry_metadata`]).
///
/// `Ok(None)` only when the whole directory was read and holds no such
/// entry, so a caller can rely on it as an existence check
/// ([`insert_entry`]) and answer it as an absent name.
///
/// # Errors
/// As [`walk_dir`].
pub fn find_in_directory(
    dir_cluster: u32,
    name: &[u8],
    state: &mut FatState,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<Option<(DirEntry, DirEntryLocation)>, FatError>
{
    let dir = Dir::of_node(state.fat_type, dir_cluster);
    let (layout, mut reader) = cache_reader(state, cache, ipc_buf)?;
    find_entry(&layout, dir, name, &mut reader)
}

/// The directory entry a listing shows at `index` in the directory of
/// node cluster `dir_cluster` (0 the FAT16 fixed root): deleted, LFN and
/// volume-label slots are skipped. The entry carries its assembled long
/// name when a valid run precedes it; otherwise callers fall back to the
/// 8.3 form via [`DirEntry::write_display_name`].
///
/// `Ok(None)` only when the whole directory was read and holds fewer
/// entries.
///
/// # Errors
/// As [`walk_dir`].
pub fn read_dir_entry_at_index(
    dir_cluster: u32,
    index: u64,
    state: &mut FatState,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<Option<DirEntry>, FatError>
{
    let dir = Dir::of_node(state.fat_type, dir_cluster);
    let (layout, mut reader) = cache_reader(state, cache, ipc_buf)?;
    entry_at_index(&layout, dir, index, &mut reader)
}

// ── Directory mutation ────────────────────────────────────────────────────

/// Whether a new entry is a file or a directory. Drives the on-disk
/// `attr` byte (`0x20` archive vs `0x10` directory) and the post-insert
/// "." / ".." entry population for [`insert_entry`].
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NewEntryKind
{
    File,
    Dir,
}

/// 8.3 attribute byte for a regular file.
const ATTR_ARCHIVE: u8 = 0x20;
/// 8.3 attribute byte for a directory.
const ATTR_DIRECTORY: u8 = 0x10;

/// Description of a directory entry that [`remove_entry`] just unlinked.
///
/// `start_cluster` is `0` for empty files (cluster chain was never
/// allocated) — the caller must skip `free_cluster_chain` in that case.
/// Its `u32` is the FAT32 directory entry's 32-bit first-cluster field.
#[derive(Copy, Clone, Debug)]
pub struct RemovedEntry
{
    pub start_cluster: u32,
}

/// Insert a new 8.3 directory entry, prefixed by an LFN run whenever
/// [`short_name_case`] gives no case bits for the name: a name that is not
/// strict 8.3, or a strict one that mixes the cases within its base or its
/// extension, or ends in its dot.
///
/// `start_cluster` is the first cluster of the new file or directory's
/// data chain (0 for an empty file with no allocated chain). `size` is
/// the byte length (always 0 for directories per FAT spec). Caller is
/// responsible for allocating the data chain *before* inserting the
/// directory entry — ordering documented in `docs/crash-safety.md`.
///
/// Returns the on-disk location of the placed 8.3 entry so dispatch
/// can patch its `first_cluster` / `size` fields with
/// [`update_entry_metadata`] once writes extend the file.
///
/// # Errors
/// [`FatError::Exists`] when the directory already holds an entry of that
/// name; [`FatError::Corrupt`] for an empty name, one that is not UTF-8,
/// or one needing more than [`MAX_LFN_CHARS`] UTF-16 code units, or when
/// the directory's first cluster or a link lies outside the data region, a
/// link is a bad-cluster marker, or the chain has a cycle;
/// [`FatError::NoSpace`] when no free slot run is left (see
/// `find_free_slot_run`); [`FatError::Io`] when a
/// directory or FAT sector read or write fails, possibly after some of the
/// entry's slots were written; [`FatError::NoMemory`] when the heap cannot
/// hold a sector buffer or the short-name tail set. Each error comes as an
/// [`InsertFailure`]: the directory shows no entry, and the device holds
/// none either unless the entry's last write failed and its slot could not
/// be read back ([`InsertFailure::entry_may_exist`]). A last write that
/// failed but reached the device is no failure: the entry is whole there,
/// and the insert returns its location
/// (services/fs/fat/docs/crash-safety.md § Write ordering).
#[expect(
    clippy::too_many_arguments,
    reason = "the parent directory, the new entry's name, kind, first cluster, and size, and the \
              driver state the insert writes through (FAT state, cache, block device, IPC buffer); \
              fatfs passes its driver state unbundled throughout, and bundling it is a crate-wide \
              refactor"
)]
pub fn insert_entry(
    state: &mut FatState,
    parent_dir_cluster: u32,
    name: &[u8],
    kind: NewEntryKind,
    start_cluster: u32,
    size: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<DirEntryLocation, InsertFailure>
{
    // The long name is stored as UTF-16 code units, so its length bound is
    // in units, not bytes: a character outside the Basic Multilingual Plane
    // takes two.
    let mut chars = [0u16; MAX_LFN_CHARS];
    let Some(unit_count) = encode_lfn(name, &mut chars).filter(|&n| n > 0)
    else
    {
        return Err(FatError::Corrupt.into());
    };
    // A read failure is an error, never "absent": inserting past an entry
    // that could not be read would create a duplicate name.
    if find_in_directory(parent_dir_cluster, name, state, cache, ipc_buf)?.is_some()
    {
        return Err(FatError::Exists.into());
    }

    let sfn = generate_sfn(state, parent_dir_cluster, name, cache, ipc_buf)?;
    let chksum = lfn_checksum(&sfn);

    // A strict 8.3 name whose base and extension are each of one case, and
    // that does not end in its dot, is stored as its short name alone, its
    // case in `DIR_NTRes`, so a listing reads it back as given; any other
    // name takes a long-name run.
    let nt_case = short_name_case(name, &sfn);
    let needs_lfn = nt_case.is_none();
    // At most ceil(255 / 13) = 20 slots: `encode_lfn` bounds the units.
    let lfn_slot_count = if needs_lfn
    {
        u8::try_from(unit_count.div_ceil(13)).map_err(|_| FatError::Corrupt)?
    }
    else
    {
        0
    };
    let total_slots = usize::from(lfn_slot_count).saturating_add(1);

    let scan = find_free_slot_run(state, parent_dir_cluster, total_slots, cache, ipc_buf)?;
    // The run holds `total_slots` slots, so it is never empty: the LFN
    // slots, then the 8.3 slot.
    let run = scan.run();
    let Some(&entry_slot) = run.last()
    else
    {
        return Err(FatError::NoSpace.into());
    };

    // A run that crossed the end-of-directory marker moves the end of the
    // directory past it: the slot after it, which may hold any bytes, takes
    // the new marker before the entry is written, so a reader never parses
    // it as an entry. Written first, the marker lies past the old one and
    // changes nothing a reader sees until the entry's slots land.
    if let Some(after) = scan.end_marker()
    {
        write_dir_slot(after, &[0u8; 32], cache, ipc_buf)?;
    }

    let attr = match kind
    {
        NewEntryKind::File => ATTR_ARCHIVE,
        NewEntryKind::Dir => ATTR_DIRECTORY,
    };
    let raw_83 = pack_83_entry(&sfn, nt_case.unwrap_or(0), attr, start_cluster, size);
    let units = chars.get(..unit_count).unwrap_or_default();
    // The run's slots go in disk order, but the slot that held the old
    // end-of-directory marker last (`FreeRunScan::write_order`): until it
    // lands, the marker stands, so no reader reaches the slots past it,
    // whatever bytes they hold, and the LFN slots written before it have no
    // 8.3 slot, so readers discard them. A failure partway leaves no entry
    // and exposes no stale slot.
    let mut order = scan.write_order().peekable();
    while let Some(at) = order.next()
    {
        let slot = *run.get(at).ok_or(FatError::Corrupt)?;
        // The LFN slots lie in reverse-seq order: the highest seq, flagged
        // as the run's last slot, first on disk, then seq counting down to
        // 1, then the 8.3 slot, at seq 0.
        let seq = u8::try_from(at)
            .ok()
            .and_then(|at| lfn_slot_count.checked_sub(at))
            .unwrap_or(0);
        let raw = if seq > 0
        {
            pack_lfn_slot(seq, seq == lfn_slot_count, chksum, units).ok_or(FatError::Corrupt)?
        }
        else
        {
            raw_83
        };
        match write_dir_slot(slot, &raw, cache, ipc_buf)
        {
            Ok(()) =>
            {}
            // Only the last write makes the entry visible, and only a failed
            // device write (`Io`) may have reached the device: a refusal for
            // want of the heap comes before anything is written.
            Err(error @ FatError::Io) if order.peek().is_none() =>
            {
                return settle_last_write(slot, &raw, entry_slot, error, cache, ipc_buf);
            }
            Err(error) => return Err(error.into()),
        }
    }

    Ok(entry_slot)
}

/// A failed [`insert_entry`]: its error, and whether the device may hold
/// the whole entry although the cache shows none.
pub struct InsertFailure
{
    /// The error of the step that failed.
    pub error: FatError,
    /// The entry's last write failed and its slot could not be read back
    /// from the device, which may therefore hold the whole entry. `false`
    /// for every other failure, after which the device holds no entry.
    pub entry_may_exist: bool,
}

impl From<FatError> for InsertFailure
{
    fn from(error: FatError) -> Self
    {
        Self {
            error,
            entry_may_exist: false,
        }
    }
}

/// Settle an insert whose last write, of `raw` into `slot`, failed with
/// `error`: the cache holds the slot as it was before, and the device holds
/// either that or `raw`, which [`device_slot`] reads. `raw` starts with
/// neither the end-of-directory marker nor the deleted marker, which the
/// slot held before, so a slot that reads back as `raw` took the write: the
/// entry is whole on the device, and the read put it in the cache too.
fn settle_last_write(
    slot: DirEntryLocation,
    raw: &[u8; 32],
    entry_slot: DirEntryLocation,
    error: FatError,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<DirEntryLocation, InsertFailure>
{
    match device_slot(slot, cache, ipc_buf)
    {
        Ok(held) if held == *raw => Ok(entry_slot),
        Ok(_) => Err(error.into()),
        Err(_) => Err(InsertFailure {
            error,
            entry_may_exist: true,
        }),
    }
}

/// A directory slot and its first byte before a removal marked it.
#[derive(Copy, Clone, Debug)]
pub struct SlotFirstByte
{
    pub loc: DirEntryLocation,
    pub first_byte: u8,
}

/// Why [`remove_entry`] failed, and which of the entry's slots it may have
/// changed on the way.
#[derive(Debug)]
pub struct RemoveFailure
{
    pub error: FatError,
    /// The slots the removal wrote or tried to write, in disk order, each
    /// with its first byte before the removal: LFN slots first, then the
    /// 8.3 slot when its write was tried. Every write but possibly the last
    /// one's succeeded. When the failure was a write, it is the last slot's:
    /// the device may hold either byte there, and the cache holds the
    /// original (see [`PageCache::write_sector`]). When it was the read of
    /// the next slot's sector, every listed write succeeded. Empty when the
    /// failure came before any write.
    pub touched: Vec<SlotFirstByte>,
}

/// Mark an existing directory entry (and any preceding LFN run) as
/// deleted (`0xE5`), LFN slots first and the 8.3 slot last.
///
/// Returns the entry's `start_cluster` (0 for an empty file), which the
/// caller passes to [`free_entry_data`]. Directory removal additionally
/// requires the directory be empty (no entries other than `.` and `..`);
/// this is the caller's responsibility to validate before invoking this
/// function.
///
/// # Errors
/// A [`RemoveFailure`] whose `error` is [`FatError::Corrupt`] when no
/// entry of that name is found before the end of the directory or of its
/// cluster chain, or when the directory's first cluster or a link lies
/// outside the data region, a link is a bad-cluster marker, or the chain
/// has a cycle; [`FatError::Io`] when a directory or FAT sector read or a
/// deletion write fails; or [`FatError::NoMemory`] when the heap cannot
/// hold a sector buffer. Its `touched` list names the slots the
/// removal wrote or tried to write, with the bytes
/// [`restore_slot_first_bytes`] puts back.
pub fn remove_entry(
    state: &mut FatState,
    parent_dir_cluster: u32,
    name: &[u8],
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<RemovedEntry, RemoveFailure>
{
    let (entry, scan) = locate_entry_with_lfn_run(state, parent_dir_cluster, name, cache, ipc_buf)
        .map_err(|error| RemoveFailure {
            error,
            touched: Vec::new(),
        })?;
    let mut touched = Vec::new();
    if touched.try_reserve_exact(scan.run().len()).is_err()
    {
        return Err(RemoveFailure {
            error: FatError::NoMemory,
            touched,
        });
    }
    for slot in scan.run()
    {
        let mut buf = match sector_buffer()
        {
            Ok(buf) => buf,
            Err(error) => return Err(RemoveFailure { error, touched }),
        };
        if !cache.read_sector(u64::from(slot.sector_lba), &mut *buf, ipc_buf)
        {
            return Err(RemoveFailure {
                error: FatError::Io,
                touched,
            });
        }
        let raw = match slot_mut(&mut buf, slot.offset_in_sector)
        {
            Ok(raw) => raw,
            Err(error) => return Err(RemoveFailure { error, touched }),
        };
        touched.push(SlotFirstByte {
            loc: *slot,
            first_byte: raw[0],
        });
        raw[0] = 0xE5;
        if let Err(error) = cache.write_sector(u64::from(slot.sector_lba), &*buf, ipc_buf)
        {
            return Err(RemoveFailure { error, touched });
        }
    }
    Ok(entry)
}

/// Write each slot's recorded first byte back, undoing the marks a failed
/// [`remove_entry`] left. Every slot is tried; a slot whose write fails
/// stays marked.
///
/// # Errors
/// [`FatError::Io`] when any slot's sector read or write failed;
/// [`FatError::NoMemory`] when the heap could not hold a sector buffer.
pub fn restore_slot_first_bytes(
    slots: &[SlotFirstByte],
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(), FatError>
{
    let mut result = Ok(());
    for slot in slots
    {
        let mut buf = match sector_buffer()
        {
            Ok(buf) => buf,
            Err(error) =>
            {
                result = Err(error);
                continue;
            }
        };
        if !cache.read_sector(u64::from(slot.loc.sector_lba), &mut *buf, ipc_buf)
        {
            result = Err(FatError::Io);
            continue;
        }
        let Ok(raw) = slot_mut(&mut buf, slot.loc.offset_in_sector)
        else
        {
            result = Err(FatError::Io);
            continue;
        };
        raw[0] = slot.first_byte;
        if let Err(error) = cache.write_sector(u64::from(slot.loc.sector_lba), &*buf, ipc_buf)
        {
            result = Err(error);
        }
    }
    result
}

/// What the block device holds in the 8.3 slot at `loc`, read past the
/// cache with [`PageCache::reload_sector`], which also refreshes the
/// cached copy. Decides the outcome of a removal whose 8.3 slot write
/// failed: the cache cannot, since it shows the slot as it was before that
/// write. A removal that failed before that write left the slot live and
/// needs no read.
pub enum DeviceSlotState
{
    /// The slot does not carry the `0xE5` deleted marker.
    Live,
    /// The slot carries the deleted marker.
    Deleted,
    /// The sector could not be read: [`FatError::NoMemory`] when the heap
    /// cannot hold the sector's buffer, [`FatError::Io`] when the read
    /// fails.
    Unreadable(FatError),
}

/// Read the 8.3 slot at `loc` from the block device; see
/// [`DeviceSlotState`].
pub fn device_slot_state(
    loc: DirEntryLocation,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> DeviceSlotState
{
    match device_slot(loc, cache, ipc_buf)
    {
        Ok(raw) if raw[0] == 0xE5 => DeviceSlotState::Deleted,
        Ok(_) => DeviceSlotState::Live,
        Err(error) => DeviceSlotState::Unreadable(error),
    }
}

/// The slot at `loc` as the block device holds it, read past the cache
/// with [`PageCache::reload_sector`], which also refreshes the cached copy.
///
/// # Errors
/// [`FatError::NoMemory`] when the heap cannot hold the sector's buffer,
/// [`FatError::Io`] when the read fails.
fn device_slot(
    loc: DirEntryLocation,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<[u8; 32], FatError>
{
    let mut buf = sector_buffer()?;
    if !cache.reload_sector(u64::from(loc.sector_lba), &mut *buf, ipc_buf)
    {
        return Err(FatError::Io);
    }
    slot_mut(&mut buf, loc.offset_in_sector)
        .map(|raw| *raw)
        .map_err(|_| FatError::Io)
}

/// A failed [`update_entry_metadata`]: its error, and whether the device may
/// hold the entry with its new fields although the cache shows the old ones.
pub struct UpdateFailure
{
    /// The error of the step that failed.
    pub error: FatError,
    /// The write failed and the device did not read back the entry as it was
    /// before, so the entry may name the new first cluster there. `false` for
    /// every other failure, after which the device holds the old entry.
    pub entry_may_be_new: bool,
}

impl From<FatError> for UpdateFailure
{
    fn from(error: FatError) -> Self
    {
        Self {
            error,
            entry_may_be_new: false,
        }
    }
}

/// Patch the 8.3 entry at `loc` with new `first_cluster` and `size`
/// fields. Used after a write extends a file's cluster chain.
///
/// # Errors
/// [`FatError::Io`] when the entry's sector cannot be read or written, and
/// [`FatError::NoMemory`] when the heap cannot hold its buffer, as an
/// [`UpdateFailure`]. A write that failed but reached the device is no
/// failure: the entry is new there, and in the cache once it is read back
/// (services/fs/fat/docs/crash-safety.md § Write ordering).
pub fn update_entry_metadata(
    loc: DirEntryLocation,
    new_first_cluster: u32,
    new_size: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(), UpdateFailure>
{
    let mut buf = sector_buffer()?;
    if !cache.read_sector(u64::from(loc.sector_lba), &mut *buf, ipc_buf)
    {
        return Err(FatError::Io.into());
    }
    let raw = slot_mut(&mut buf, loc.offset_in_sector)?;
    let old = *raw;
    // DIR_FstClusHI holds the high half of the little-endian cluster number,
    // DIR_FstClusLO the low half.
    let cluster = new_first_cluster.to_le_bytes();
    raw[20..22].copy_from_slice(&cluster[2..4]);
    raw[26..28].copy_from_slice(&cluster[0..2]);
    raw[28..32].copy_from_slice(&new_size.to_le_bytes());
    let new = *raw;
    let Err(error) = cache.write_sector(u64::from(loc.sector_lba), &*buf, ipc_buf)
    else
    {
        return Ok(());
    };
    // Only a failed device write (`Io`) may have reached the device: a refusal
    // for want of the heap comes before anything is written.
    if !matches!(error, FatError::Io)
    {
        return Err(error.into());
    }
    match device_slot(loc, cache, ipc_buf)
    {
        Ok(held) if held == new => Ok(()),
        held => Err(UpdateFailure {
            error,
            entry_may_be_new: !held.is_ok_and(|held| held == old),
        }),
    }
}

/// Check whether the directory whose chain starts at `dir_cluster` holds
/// any entries other than `.` and `..`. Used by `FS_REMOVE` to enforce the
/// non-empty-directory rejection. `dir_cluster` comes from a directory
/// entry, so it starts a chain even when it is 0, which no subdirectory's
/// entry may name: the walk refuses it rather than read the FAT16 fixed
/// root.
///
/// Returns `Ok(true)` when only `.`, `..`, deleted, LFN, or volume-label
/// slots precede the end of the directory or of its chain.
///
/// # Errors
/// As [`walk_dir`].
pub fn directory_is_empty(
    state: &mut FatState,
    dir_cluster: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<bool, FatError>
{
    let entry = walk_dir(
        state,
        Dir::Clustered(dir_cluster),
        cache,
        ipc_buf,
        |_, sector| {
            for (_, raw) in sector_slots(sector)
            {
                if raw[0] == 0x00
                {
                    return SectorScan::EndOfDir;
                }
                // An entry is what readdir lists (parse_dir_entry skips
                // deleted, LFN, and volume-label slots), less "." and "..".
                if let Some(entry) = parse_dir_entry(raw)
                    && entry.name != *b".          "
                    && entry.name != *b"..         "
                {
                    return SectorScan::Found(());
                }
            }
            SectorScan::Continue
        },
    )?;
    Ok(entry.is_none())
}

/// Populate a new directory cluster with the `.` and `..` entries, and
/// zero the rest of it. Called by `FS_MKDIR` on the cluster
/// [`find_free_cluster`] found, which still holds an earlier owner's bytes
/// and stays free in the FAT until [`claim_cluster`] marks it after this.
pub fn write_dot_entries(
    state: &mut FatState,
    new_dir_cluster: u32,
    parent_cluster: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(), FatError>
{
    let mut sectors = state.cluster_sectors(new_dir_cluster);
    let mut buf = sector_buffer()?;
    // First sector: "." and ".." entries packed at offsets 0 and 32;
    // remaining slots zeroed (== "end of directory" sentinel for every
    // following slot). The cluster's other sectors are zeroed below.
    let dot = pack_83_entry(b".          ", 0, ATTR_DIRECTORY, new_dir_cluster, 0);
    let dotdot_cluster = if parent_cluster == state.root_cluster
    {
        0
    }
    else
    {
        parent_cluster
    };
    let dotdot = pack_83_entry(b"..         ", 0, ATTR_DIRECTORY, dotdot_cluster, 0);
    *slot_mut(&mut buf, 0)? = dot;
    *slot_mut(&mut buf, 32)? = dotdot;
    // A cluster holds at least one sector.
    let first = sectors.next().ok_or(FatError::Corrupt)?;
    cache.write_sector(u64::from(first), &*buf, ipc_buf)?;
    // Zero out the rest of the cluster so a stale neighbour sector
    // (the allocator reuses freed clusters) does not surface as ghost
    // entries.
    let zeros = sector_buffer()?;
    for lba in sectors
    {
        cache.write_sector(u64::from(lba), &*zeros, ipc_buf)?;
    }
    Ok(())
}

// ── Mutation internals ────────────────────────────────────────────────────

/// Find a run of `count` consecutive free slots in a directory for a new
/// entry. [`FreeRunScan`] defines free: deleted slots, the end-of-directory
/// slot, and every slot after it, so the run continues past the marker
/// through the rest of the directory before the directory grows. A run that
/// crossed the marker also takes the slot after it, when the directory has
/// one without growing ([`FreeRunScan::end_marker`]), for [`insert_entry`]
/// to mark as the new end of the directory. A clustered directory (any but the FAT16 fixed root, which
/// cannot grow) whose chain ends with the run still short is extended by
/// a free cluster, zeroed while the FAT still holds it free and only then
/// marked end-of-chain and linked after the last one, so the chain never
/// reaches a cluster holding an earlier owner's bytes; the run continues
/// into it. A failed zeroing changes no FAT entry; a failure after it
/// leaves a zeroed cluster, orphaned or linked
/// (services/fs/fat/docs/crash-safety.md § Write ordering).
///
/// # Errors
/// [`FatError::Io`] when a directory or FAT sector cannot be read, or a
/// new cluster cannot be zeroed or claimed; [`FatError::NoSpace`] when the
/// FAT16 root area holds no such run, no free cluster remains to extend
/// a clustered directory, or the directory already holds the most clusters
/// a directory may ([`fat_parse::dir_chain_limit`]); [`FatError::Corrupt`] when the directory's first
/// cluster or a link lies outside the data region, a link is a bad-cluster
/// marker, or the chain has a cycle; [`FatError::NoMemory`] when the heap
/// cannot hold a sector buffer; any other error of [`find_free_cluster`] or
/// [`claim_cluster`].
fn find_free_slot_run(
    state: &mut FatState,
    parent_dir_cluster: u32,
    count: usize,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<FreeRunScan<DirEntryLocation>, FatError>
{
    let mut scan = FreeRunScan::new(count);
    let mut buf = sector_buffer()?;

    // FAT16 fixed root.
    if parent_dir_cluster == 0 && matches!(state.fat_type, FatType::Fat16)
    {
        for lba in state.root_sectors()
        {
            if scan_sector_free_run(lba, cache, ipc_buf, state.sector_mut(&mut buf), &mut scan)?
            {
                return Ok(scan);
            }
        }
        // A run that fills the root area's last slots ends the directory
        // there, with no slot after it to mark.
        if scan.run_complete()
        {
            return Ok(scan);
        }
        return Err(FatError::NoSpace);
    }

    // Clustered directory walk.
    let mut cluster = dir_start_cluster(state, parent_dir_cluster)?;
    let mut steps = 0;
    loop
    {
        for lba in state.cluster_sectors(cluster)
        {
            if scan_sector_free_run(lba, cache, ipc_buf, state.sector_mut(&mut buf), &mut scan)?
            {
                return Ok(scan);
            }
        }
        // Extend only at the end-of-chain marker; a failed FAT read or a
        // corrupt link is an error, not a place to cut the chain.
        cluster = if let Some(n) = next_dir_cluster(state, cluster, &mut steps, cache, ipc_buf)?
        {
            n
        }
        else
        {
            // A run that fills the chain's last slots ends the directory
            // there, with no slot after it to mark.
            if scan.run_complete()
            {
                return Ok(scan);
            }
            // `steps` now counts the chain's clusters; a directory already
            // at its cluster limit takes no more entries, since a walk past
            // the limit reads as a cycle.
            if steps
                >= fat_parse::dir_chain_limit(
                    state.total_clusters,
                    state.sectors_per_cluster,
                    state.bytes_per_sector,
                )
            {
                return Err(FatError::NoSpace);
            }
            let new_cluster = find_free_cluster(state, cache, ipc_buf)?;
            zero_cluster(state, new_cluster, cache, ipc_buf)?;
            claim_cluster(state, new_cluster, Some(cluster), cache, ipc_buf)?;
            new_cluster
        };
    }
}

/// Feed every slot of the directory sector at `sector_lba` to `scan`,
/// returning `true` once its run is complete. A sector past the
/// end-of-directory marker is free throughout and is not read. `buf` is
/// one sector long.
fn scan_sector_free_run(
    sector_lba: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
    buf: &mut [u8],
    scan: &mut FreeRunScan<DirEntryLocation>,
) -> Result<bool, FatError>
{
    let read = !scan.past_end();
    if read && !cache.read_sector(u64::from(sector_lba), buf, ipc_buf)
    {
        return Err(FatError::Io);
    }
    for (off, raw) in sector_slots(buf)
    {
        let first = if read { raw[0] } else { 0x00 };
        let loc = DirEntryLocation {
            sector_lba,
            offset_in_sector: off,
        };
        if scan.step(first, loc)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn zero_cluster(
    state: &mut FatState,
    cluster: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(), FatError>
{
    let zeros = sector_buffer()?;
    for lba in state.cluster_sectors(cluster)
    {
        cache.write_sector(u64::from(lba), &*zeros, ipc_buf)?;
    }
    Ok(())
}

fn write_dir_slot(
    loc: DirEntryLocation,
    raw: &[u8; 32],
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(), FatError>
{
    let mut buf = sector_buffer()?;
    if !cache.read_sector(u64::from(loc.sector_lba), &mut *buf, ipc_buf)
    {
        return Err(FatError::Io);
    }
    *slot_mut(&mut buf, loc.offset_in_sector)? = *raw;
    cache.write_sector(u64::from(loc.sector_lba), &*buf, ipc_buf)
}

/// The 32-byte directory slot at byte `offset` of the sector in `buf`.
///
/// # Errors
/// [`FatError::Corrupt`] when the slot does not lie inside the buffer. The
/// offsets passed come from a scan of the sector, so this is never taken.
fn slot_mut(buf: &mut [u8; MAX_SECTOR_SIZE], offset: usize) -> Result<&mut [u8; 32], FatError>
{
    buf.get_mut(offset..)
        .and_then(<[u8]>::first_chunk_mut::<32>)
        .ok_or(FatError::Corrupt)
}

/// The 32-byte short entry of `name` with the `DIR_NTRes` case bits
/// `nt_case` ([`short_name_case`]).
fn pack_83_entry(name: &[u8; 11], nt_case: u8, attr: u8, cluster: u32, size: u32) -> [u8; 32]
{
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[12] = nt_case;
    // bytes 13 through 19 (creation timestamps): all zero
    // for v0.1.0; timestamp support filed as a follow-up.
    // DIR_FstClusHI holds the high half of the little-endian cluster number,
    // DIR_FstClusLO the low half.
    let cluster_bytes = cluster.to_le_bytes();
    e[20..22].copy_from_slice(&cluster_bytes[2..4]);
    // bytes 22-25: last-write timestamps (zero).
    e[26..28].copy_from_slice(&cluster_bytes[0..2]);
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// Generate a short (8.3) filename for `name`, unique in the parent
/// directory.
///
/// A strict 8.3 name is stored as its upper-case form ([`strict_83`]),
/// with its case restored by `DIR_NTRes` or a long-name run
/// ([`insert_entry`]). Any other name gets a
/// basis of up to eight valid uppercased base characters and the first three
/// valid characters after the last `.`, then the Microsoft FAT
/// specification's numeric tail: `~N` with the basis shortened to fit, for
/// the lowest `N` no short name in the directory already carries for that
/// basis. One pass over the directory records the tails in use. A directory
/// holds at most [`fat_parse::DIR_ENTRIES_MAX`] entries, so a free tail
/// always exists below the scheme's `~999999`.
///
/// # Errors
/// As [`find_in_directory`], [`FatError::NoMemory`] also when the heap cannot
/// hold the tail set; [`FatError::NoSpace`] should every tail the scan covers be
/// taken, which a well-formed directory cannot reach.
fn generate_sfn(
    state: &mut FatState,
    parent_dir_cluster: u32,
    name: &[u8],
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<[u8; 11], FatError>
{
    if let Some(strict) = strict_83(name)
    {
        return Ok(strict);
    }
    let basis = basis_name(name);
    let mut tails = TailSet::try_new().ok_or(FatError::NoMemory)?;
    for_each_short_name(state, parent_dir_cluster, cache, ipc_buf, |sfn| {
        tails.note(sfn, &basis);
    })?;
    tails
        .lowest_free()
        .and_then(|tail| compose_tailed_name(&basis, tail))
        .ok_or(FatError::NoSpace)
}

/// The numeric-tail basis of a non-strict name: up to eight valid
/// uppercased characters before the last `.`, then up to three after it,
/// space padded in the 8.3 layout [`compose_tailed_name`] takes.
fn basis_name(name: &[u8]) -> [u8; 11]
{
    let mut basis = [b' '; 11];
    // Split at the last dot.
    let mut parts = name.rsplitn(2, |&b| b == b'.');
    let last = parts.next().unwrap_or_default();
    let (base_src, ext_src) = match parts.next()
    {
        Some(base) => (base, last),
        None => (name, &[][..]),
    };
    // Fill `out` with the valid characters of `src`, uppercased; whether
    // there was any.
    let valid = |src: &[u8], out: &mut [u8]| {
        let mut any = false;
        for (o, &b) in out
            .iter_mut()
            .zip(src.iter().filter(|&&b| is_strict_83_char(b)))
        {
            *o = to_upper(b);
            any = true;
        }
        any
    };
    let (base_out, ext_out) = basis.split_at_mut(8);
    let base_valid = valid(base_src, base_out);
    valid(ext_src, ext_out);
    // FAT spec: every SFN basis must have at least one valid base
    // character; fall back to a single underscore if upstream gave us
    // a name with no usable chars in the base portion.
    if !base_valid
    {
        basis[0] = b'_';
    }
    basis
}

/// Call `visit` with the 8.3 name of every live short entry of the
/// directory at `parent_dir_cluster` (deleted and LFN slots skipped), up to
/// its end-of-directory marker or the end of its chain.
///
/// # Errors
/// As [`walk_dir`].
fn for_each_short_name(
    state: &mut FatState,
    parent_dir_cluster: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
    mut visit: impl FnMut(&[u8; 11]),
) -> Result<(), FatError>
{
    let dir = Dir::of_node(state.fat_type, parent_dir_cluster);
    walk_dir(state, dir, cache, ipc_buf, |_, sector| {
        for (_, raw) in sector_slots(sector)
        {
            if raw[0] == 0x00
            {
                return SectorScan::<()>::EndOfDir;
            }
            if raw[0] == 0xE5 || raw[11] == ATTR_LFN
            {
                continue;
            }
            if let Some((sfn, _)) = raw.split_first_chunk::<11>()
            {
                visit(sfn);
            }
        }
        SectorScan::Continue
    })
    .map(|_| ())
}

/// Locate an entry by name *and* the disk positions of its LFN run.
/// Used by [`remove_entry`] so we can mark every LFN slot as deleted
/// alongside the trailing 8.3 entry. The returned scan's
/// [`RemoveRunScan::run`] holds exactly the entry's slots.
///
/// # Errors
/// [`FatError::Corrupt`] when no entry of that name lies before the end
/// of the directory: the caller's lookup found it, so the directory changed
/// under it or its bytes are inconsistent; otherwise as [`walk_dir`].
fn locate_entry_with_lfn_run(
    state: &mut FatState,
    parent_dir_cluster: u32,
    name: &[u8],
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(RemovedEntry, RemoveRunScan<DirEntryLocation>), FatError>
{
    let mut scan = RemoveRunScan::new();
    let dir = Dir::of_node(state.fat_type, parent_dir_cluster);
    let found = walk_dir(state, dir, cache, ipc_buf, |sector_lba, sector| {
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
                RemoveStep::Found { cluster } =>
                {
                    return SectorScan::Found(RemovedEntry {
                        start_cluster: cluster,
                    });
                }
            }
        }
        SectorScan::Continue
    })?;
    let entry = found.ok_or(FatError::Corrupt)?;
    Ok((entry, scan))
}

/// Free the cluster chain of an entry [`remove_entry`] removed; an entry
/// with `start_cluster == 0` has none, and nothing is freed. Only the FAT
/// is written: the caller detaches the chain from its directory entry
/// first ([`remove_entry`] marks the entry deleted), so a failure partway
/// leaves an orphan chain, never an entry on freed clusters.
///
/// # Errors
/// As [`free_cluster_chain`].
pub fn free_entry_data(
    state: &mut FatState,
    entry: &RemovedEntry,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(), FatError>
{
    if entry.start_cluster == 0
    {
        return Ok(());
    }
    free_cluster_chain(state, entry.start_cluster, cache, ipc_buf).map(|_| ())
}
