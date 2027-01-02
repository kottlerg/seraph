// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/cache.rs

//! Page-granular sector cache for FAT block I/O.
//!
//! Up to [`slot_ceiling`] single-page slots (at least [`SLOT_COUNT`], more on
//! a machine with more RAM, fixed at init), each backed by a Memory cap mapped
//! into the fs process's address space at a fixed VA. Each slot holds one
//! *page* of contiguous on-disk sectors: [`PageCache::sectors_per_page`],
//! `PAGE_SIZE` over the sector size (8 for 512-byte sectors, 1 for 4 KiB
//! ones). A sector is one logical block of the device, whose size mount sets
//! with [`PageCache::set_geometry`] before the first read, with the
//! partition's length. Slots are keyed on the page-aligned LBA-base; a single
//! cache miss fills the whole page with one block read, amortising the
//! round-trip cost over the page, or a run of pages (§ Run fills). A
//! partition's length need not be a multiple of the sectors per page, so the
//! page holding its last sectors is read up to the partition's end, which the
//! block driver refuses a read to cross, and the rest of the slot's page is
//! zeroed (`fat_parse::fill_sectors`): no volume sector lies there, since a
//! volume ends within its partition. LRU eviction by monotonic sequence
//! counter; only slots with `refcount == 0` are eviction candidates.
//!
//! Fill path: every block transfer goes through one of two device buffers,
//! the run buffer ([`RUN_BUFFER`]) and the scratch page ([`SCRATCH_MEMORY`]),
//! which mount registers with the block driver as regions
//! ([`PageCache::register_regions`], `BLK_REGISTER_REGION`). A fill reads its
//! page with one `BLK_READ_REGION` into the run buffer, or into the scratch
//! page when the cache has no run buffer, and copies it into the slot: no
//! slot page is ever lent to the device. The device may write a registered
//! region at any time during the registration, so the cache copies a read's
//! bytes out of the region once and parses only its copy (docs/storage.md
//! § fs ↔ block IPC Contract).
//!
//! ## Lookup
//!
//! A page is found through the page index ([`fat_parse::page_index`]), each
//! cached page's LBA-base sorted with its slot, whose lookup is a binary search
//! of a fixed number of steps, set by the slot ceiling. A slot's index is the
//! order its page was filled in, which follows the order of the requests the
//! filesystem served before, and so the machine's timing; a lookup that
//! scanned the slots for the page would cost each request more or less in
//! different boots, by where its pages sit, and a lookup through the index
//! costs the same in every one. The count of slots holding a page
//! ([`PageCache::fund_run_time_headroom`]'s input) is kept as slots take and
//! give back pages for the same reason, rather than counted over the slots.
//!
//! ## Run fills
//!
//! A miss whose caller names a run of pages ([`PageCache::acquire_page_run`],
//! a memory-cap read on a sequential scan of a file) reads up to
//! `fat_parse::RUN_PAGES` consecutive pages in one `BLK_READ_REGION`, into
//! the run buffer (`RUN_BUFFER`), and copies each page to a slot of its own.
//! A block request carries a fixed cost (the driver's descriptor chain and
//! notification, the interrupt, the IPC round trips) that the run pays once.
//! A slot's page is not a registered region (the slots scale with RAM), and
//! the cache gives a slot's page back by its own region id, so the run cannot
//! be one multi-page grant split among slots: a fill copies out of the run
//! buffer, as every fill does out of a region (Fill path). A run stops before
//! the first page already cached, so a fill never overwrites a cached page,
//! and at the page holding the partition's end
//! (`fat_parse::pages_in_partition`). The pages past the first take a slot
//! only as a miss would (a slot with no sector run, a new slot, or the least
//! recently used one). A run read the device refuses falls back to the fill
//! of its first page alone, a run of one.
//!
//! The cache grows on demand: a slot takes its page from memmgr
//! `REQUEST_MEMORY_CAPS` (`REQUIRE_CONTIGUOUS`, one IPC per slot), charged
//! to the sub-node fatfs makes outside the system reserve (`crate::charge`),
//! when a miss finds no slot that holds a page and no sector run, up to the slot
//! ceiling, so an idle mount pays for no page it never fills. A miss evicts
//! the least recently used unreferenced slot only once every slot holds a
//! page or memmgr refuses one. The cache keeps each page's region id, the
//! name `RELEASE_MEMORY_CAPS` takes, so it can give the page back. The VA
//! window for every slot is reserved at init and held for the fs process's
//! lifetime; the reservation is intentionally leaked (`ReservedRange` has no
//! `Drop`).
//!
//! ## Release under memory pressure
//!
//! When memmgr's memory-pressure level reads `Low` or `Critical`
//! (`services/memmgr/docs/memory-pool.md` § Memory pressure), the dispatch
//! loop calls [`PageCache::release_idle_pages`], which gives memmgr back
//! the pages the cache holds idle, the slot pages no reference holds, all but
//! the `RELEASE_KEEP` (4) most recently used ones (`fat_parse::keep_most_recent`). The kept pages
//! are what a miss evicts when memmgr refuses the fs a page, as it does at
//! `Critical`, at or below its growth floor, to a grant charged to a node
//! outside the system reserve, as every cache page is (`crate::charge`), so
//! the fs keeps serving: a request holds at most two slot references at a time (a run
//! write over two cache pages), and four are kept. The cache is
//! write-through, so an idle page holds nothing the device lacks and goes back
//! without a write. A page goes back unmapped and with its cap deleted, so
//! memmgr returns it to the free pool and uncharges the fs. The slot keeps its VA and holds no
//! page until a miss provisions it again; a slot below the provisioned mark
//! with no page is provisioned before the mark moves. Each change of level to
//! `Low` or `Critical` releases again, and growth after a release stays
//! demand-driven.
//!
//! ## Pages no client reaches
//!
//! A cache page holds sectors as the disk lays them out: beside a file's bytes
//! it can hold another file's, a directory's, or what a freed file left, and
//! its sectors get a new owner when their cluster does. No capability to one
//! leaves the driver. A read copies the file's bytes out of the page, into its
//! reply (`FS_READ`) or into the page it lends (`FS_READ_MEMORY`,
//! [`PageCache::copy_out`], `fs_session::lent`), so what a client keeps
//! mapped never holds a slot and a slot is refilled whenever no request is
//! inside it.

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use ipc::reply::Fault;
use ipc::{
    IpcMessage, blk_errors, blk_labels, blk_region, fs_errors, memmgr_errors, memmgr_labels,
};
use std::os::seraph::{mem_map_funded, reserve_pages};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use syscall_abi::{MAP_WRITABLE, PAGE_SIZE, SyscallError};

use fat_parse::page_index::PageIndex;
use fat_parse::{FatError, RELEASE_KEEP, RUN_PAGES, VictimView};
pub use fat_parse::{SLOT_COUNT, slot_ceiling};
use fs_session::charged::{RELEASE_BATCH, release_regions};
use shmem::PeerMemory;

/// Process-static scratch page, a registered region (module docs, Fill path):
/// the device side of writeback in [`PageCache::write_run`], a run of at most
/// a page of sectors packed from offset 0, of single-sector device reads in
/// [`PageCache::reload_sector`], and of page fills when the cache has no run
/// buffer ([`RUN_BUFFER`]).
///
/// A slot's page is no region, and a write gives the device the run's
/// sectors alone: a cache page holds sectors the run does not write, and a
/// run that starts mid-page spans two cache pages. The page holds one run per
/// write and one page per device read, and is reused across calls;
/// [`PageCache::init`] allocates it, mount registers it
/// ([`PageCache::register_regions`]), and it is held for the process lifetime.
static SCRATCH_MEMORY: OnceLock<DeviceBuffer> = OnceLock::new();

/// Process-static buffer a fill reads into ([`PageCache::acquire_page_run`],
/// module docs § Run fills), a registered region: one physically contiguous
/// grant of `fat_parse::RUN_PAGES` pages, so one request reads a run, which
/// the cache copies into the slots' separate pages. [`PageCache::init`]
/// allocates it, mount registers it ([`PageCache::register_regions`]), and it
/// is held for the process lifetime; when memmgr refuses that many contiguous
/// pages at init, the cache has none, makes no run fills, and fills each page
/// through the scratch page ([`PageCache::run_capacity`]).
static RUN_BUFFER: OnceLock<DeviceBuffer> = OnceLock::new();

/// A device buffer: its Memory cap, the VA it is mapped at, its length, and
/// the region cap its registration returned.
///
/// Each buffer is used by one thread at a time, under the driver lock: the
/// dispatching thread mounts
/// ([`PageCache::register_regions`]) and calls [`PageCache::write_run`],
/// [`PageCache::reload_sector`] and [`PageCache::acquire_page_run`], the
/// users of the buffers.
struct DeviceBuffer
{
    /// The buffer's Memory cap, kept with its mapping for the process
    /// lifetime and never revoked: a revoke ends the region at its next
    /// transfer (shared/blk-server/README.md § Label 6).
    cap: u64,
    va: u64,
    /// Pages the buffer maps from `va`.
    pages: u64,
    /// The region cap the buffer's transfers are sent on; 0 until mount
    /// registers the buffer.
    region: AtomicU64,
}

/// General capability slots the fs keeps free for the caps it takes at run
/// time beyond the cache's own: block-device replies, the liveness cap
/// `FS_SESSION` records for each session, the cap of each page a session takes
/// for its records, the caps of a page `FS_READ_MEMORY` lends, those of a
/// per-session endpoint and of a table's page, until
/// [`PageCache::fund_run_time_headroom`] next tops the `CSpace` up.
const RUN_TIME_CSPACE_HEADROOM: usize = 64;

/// General capability slots [`PageCache::init`] funds in the fs process's
/// own `CSpace` before filling a cache of `slots` slots: one per slot page,
/// the device buffers' caps ([`DEVICE_BUFFER_CAPS`]), and
/// [`RUN_TIME_CSPACE_HEADROOM`].
fn cache_cspace_funding(slots: usize) -> u64
{
    // A count of capability slots: past `usize` no CSpace holds them, and the
    // saturated request fails to fund as such.
    let total = slots.saturating_add(DEVICE_BUFFER_CAPS + RUN_TIME_CSPACE_HEADROOM);
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// Capability slots the two device buffers hold for the process lifetime:
/// each one's Memory cap, and the region cap and liveness cap its
/// registration returns ([`PageCache::register_regions`]).
const DEVICE_BUFFER_CAPS: usize = 6;

/// [`PAGE_SIZE`] as a `usize`, the length of one page copy.
#[expect(clippy::cast_possible_truncation, reason = "PAGE_SIZE is 4096")]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

/// The most sectors one [`PageCache::write_run`] writes: a page of the
/// smallest sector size a FAT volume has (512 bytes).
const MAX_RUN_SECTORS: usize = PAGE_BYTES / 512;

/// The cache pages a [`PageCache::write_run`] holds a reference on while it
/// writes: `(page-base LBA, slot index)` of each of the first `len` entries.
struct RunPages
{
    pages: [(u64, usize); 2],
    len: usize,
}

impl RunPages
{
    fn held(&self) -> &[(u64, usize)]
    {
        self.pages.get(..self.len).unwrap_or_default()
    }

    /// Drop the reference on every page held.
    fn release(&self, cache: &PageCache)
    {
        for &(_, idx) in self.held()
        {
            cache.release(idx);
        }
    }
}

/// [`RUN_PAGES`] as a `usize`, the length of a run fill's slot list.
#[expect(clippy::cast_possible_truncation, reason = "RUN_PAGES is 16")]
const RUN_SLOTS: usize = RUN_PAGES as usize;

/// Sector size before mount sets the device's ([`PageCache::set_geometry`]).
const DEFAULT_SECTOR_SIZE: u32 = 512;

/// [`DEFAULT_SECTOR_SIZE`], as the divisor the page arithmetic takes.
const DEFAULT_SECTOR_BYTES: NonZeroU64 = NonZeroU64::new(DEFAULT_SECTOR_SIZE as u64).unwrap();

/// Sentinel for an unfilled slot: the page index's mark of an unused entry,
/// above every LBA a disk addresses, so no valid page base collides with it.
const PAGE_BASE_EMPTY: u64 = PageIndex::EMPTY;

/// One cache slot. Holds one page of consecutive sectors starting at
/// `page_lba_base`, packed contiguously from offset 0 of the slot's memory
/// cap.
struct CacheSlot
{
    /// Page-aligned starting LBA (a multiple of the sectors per page) of the
    /// sector run cached here. `PAGE_BASE_EMPTY` if unfilled.
    page_lba_base: AtomicU64,
    /// `CSpace` slot index of the Memory cap backing this cache page; 0 when
    /// the slot has no page.
    ///
    /// Written by the dispatching thread when the slot takes or gives back
    /// its page. Synchronisation is via the slot `refcount` `AcqRel`
    /// pair: readers load `memory_cap` only after a successful refcount
    /// bump.
    memory_cap: AtomicU64,
    /// memmgr's region id of the slot's page, the name `RELEASE_MEMORY_CAPS`
    /// takes to give it back; 0 when the slot has no page (memmgr's ids start
    /// at 1).
    region_id: AtomicU64,
    va: u64,
    refcount: AtomicU32,
    lru_seq: AtomicU64,
}

/// One page the cache took from memmgr: its Memory cap and its region id.
struct Page
{
    cap: u64,
    region_id: u64,
}

/// Process-wide page cache.
pub struct PageCache
{
    /// Every slot the cache may hold, as many as its slot ceiling. Only
    /// `slots[..provisioned]` can hold a page; the rest are VA windows waiting
    /// for one. A slot below the mark whose `region_id` is 0 holds none: it
    /// gave its page back ([`Self::release_idle_pages`]).
    slots: Box<[CacheSlot]>,
    /// The provisioned mark: slots below it have taken a page at least once,
    /// in index order. Written only by the dispatching thread, the one that fills
    /// slots.
    provisioned: AtomicUsize,
    /// The slots that hold a page (`region_id` not 0), counted as a slot
    /// takes or gives back its page. Written only by the dispatching thread.
    pages: AtomicUsize,
    /// Each cached page's LBA-base and its slot: the slots whose
    /// `page_lba_base` names a page, kept with it by [`Self::set_page_base`],
    /// through which a lookup finds a page in the same instructions wherever
    /// its slot is (module docs § Lookup). Only the dispatching thread, which
    /// fills and empties slots, touches it; the lock makes the sharing
    /// explicit.
    index: Mutex<PageIndex>,
    /// Bytes per sector: the device's logical block size, set at mount.
    sector_size: AtomicU32,
    /// The partition's length in sectors, set at mount: no fill reads past
    /// it. `u64::MAX`, no bound, until mount sets it.
    partition_sectors: AtomicU64,
    /// Whether the device took bytes it may still hold in its cache, so a loss
    /// of power may lose them: set by a write that was not made durable, cleared
    /// by [`Self::flush`]. Only the dispatching thread writes the device.
    unflushed: AtomicBool,
    /// Whether the device refused a flush because it offers none
    /// ([`Self::note_flushless`]).
    flushless: AtomicBool,
    next_seq: AtomicU64,
    /// memmgr endpoint the slot pages are given back to.
    memmgr_ep: u64,
    /// A node handle to the node every slot page is charged to, outside the
    /// system reserve (`crate::charge`).
    charge_node: u64,
    /// The fs process's own address space, which maps every slot.
    self_aspace: u64,
    /// [`Self::release_idle_pages`]'s mark of each slot whose page it keeps,
    /// one per slot, allocated at init so a release, which runs when memory is
    /// short, allocates nothing. Only the dispatching thread releases; the
    /// lock makes the sharing explicit.
    kept: Mutex<Box<[bool]>>,
}

/// Cache-init failure cause.
#[derive(Debug)]
pub enum InitError
{
    /// `memmgr_endpoint == 0` — caller has no path to memmgr.
    NoMemmgr,
    /// memmgr refused or returned an unusable reply.
    Memmgr,
    /// VA arena is exhausted.
    Reserve,
    /// The fs process's `CSpace` could not be funded for the cache's caps.
    CSpace,
    /// The scratch page or the run buffer could not be mapped.
    Map,
    /// The heap could not hold the slot table.
    Heap,
}

impl PageCache
{
    /// Size the cache to the machine ([`slot_ceiling`] of the RAM memmgr
    /// reports, [`SLOT_COUNT`] if it reports none), fund the fs process's own
    /// `cspace` for the cache's caps, reserve a contiguous VA window for the
    /// slots, allocate and map the scratch page and the run buffer, and return
    /// the process-static cache. Slot pages come later, one per slot when a miss
    /// needs it.
    pub fn init(
        memmgr_ep: u64,
        charge_node: u64,
        self_aspace: u64,
        cspace: u64,
        ipc_buf: *mut u64,
    ) -> Result<&'static Self, InitError>
    {
        if memmgr_ep == 0
        {
            return Err(InitError::NoMemmgr);
        }
        let slot_count =
            query_system_ram_pages(memmgr_ep, ipc_buf).map_or(SLOT_COUNT, slot_ceiling);
        // Each slot page is one Memory cap; fund the slots up front so growing
        // the cache never meets an exhausted CSpace.
        if !std::os::seraph::fund_cspace_slot_budget(cspace, cache_cspace_funding(slot_count))
        {
            return Err(InitError::CSpace);
        }
        let base_va = {
            // Reservation is held for the fs process's lifetime. ReservedRange
            // has no Drop, so letting it fall out of scope here leaks the VA
            // window — the intended outcome. The handle's only purpose is
            // the va_start() lookup.
            let range = reserve_pages(slot_count as u64).map_err(|_| InitError::Reserve)?;
            range.va_start()
        };

        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slot_count)
            .map_err(|_| InitError::Heap)?;
        // The window holds `slot_count` pages from `base_va`, so no slot's VA
        // overflows; a failed step is a window the arena could not have
        // given.
        let mut va = base_va;
        for _ in 0..slot_count
        {
            slots.push(CacheSlot {
                page_lba_base: AtomicU64::new(PAGE_BASE_EMPTY),
                memory_cap: AtomicU64::new(0),
                region_id: AtomicU64::new(0),
                va,
                refcount: AtomicU32::new(0),
                lru_seq: AtomicU64::new(0),
            });
            va = va.checked_add(PAGE_SIZE).ok_or(InitError::Reserve)?;
        }
        let mut kept = Vec::new();
        kept.try_reserve_exact(slot_count)
            .map_err(|_| InitError::Heap)?;
        kept.resize(slot_count, false);
        let index = PageIndex::with_capacity(slot_count).ok_or(InitError::Heap)?;

        let cache: &'static mut Self = Box::leak(Box::new(Self {
            slots: slots.into_boxed_slice(),
            provisioned: AtomicUsize::new(0),
            pages: AtomicUsize::new(0),
            index: Mutex::new(index),
            sector_size: AtomicU32::new(DEFAULT_SECTOR_SIZE),
            partition_sectors: AtomicU64::new(u64::MAX),
            unflushed: AtomicBool::new(false),
            flushless: AtomicBool::new(false),
            next_seq: AtomicU64::new(1),
            memmgr_ep,
            charge_node,
            self_aspace,
            kept: Mutex::new(kept.into_boxed_slice()),
        }));

        // Allocate and map the scratch page used for writeback in
        // `write_run` and single-sector reads in `reload_sector`,
        // then the run buffer, which a refusal of
        // `RUN_PAGES` contiguous pages leaves out (no run fills). Lazy
        // fallback would need to re-do the request/reserve/map dance under an
        // Ordering discipline; doing it once at startup keeps every user
        // synchronous and free of init-time error paths.
        let scratch = request_pages(memmgr_ep, 1, ipc_buf).ok_or(InitError::Memmgr)?;
        SCRATCH_MEMORY
            .set(map_device_buffer(&scratch, 1, self_aspace)?)
            .ok();
        if let Some(run) = request_pages(memmgr_ep, RUN_PAGES, ipc_buf)
        {
            RUN_BUFFER
                .set(map_device_buffer(&run, RUN_PAGES, self_aspace)?)
                .ok();
        }

        Ok(&*cache)
    }

    /// Register the scratch page and the run buffer, when the cache has one,
    /// with the block device `block_dev` as regions the device reads and
    /// writes (`BLK_REGISTER_REGION`; module docs, Fill path), and record
    /// `block_dev` for [`block_call`]'s loss check. Mount calls it before its
    /// first read; a buffer already registered is left as it is, so a mount
    /// retried after a failure registers nothing twice.
    ///
    /// Returns the `fs_errors` code the mount fails with when a registration
    /// fails or the cache has no scratch page (cache init never ran), since
    /// every transfer through an unregistered buffer fails: `LIMIT` when the
    /// device refused a registration at its region bound (`REGION_LIMIT`),
    /// `IO_ERROR` otherwise.
    pub fn register_regions(block_dev: u64, ipc_buf: *mut u64) -> Result<(), u64>
    {
        BLOCK_DEV.store(block_dev, Ordering::Release);
        let scratch = SCRATCH_MEMORY.get().ok_or(fs_errors::IO_ERROR)?;
        register_buffer(scratch, block_dev, ipc_buf)?;
        RUN_BUFFER
            .get()
            .map_or(Ok(()), |run| register_buffer(run, block_dev, ipc_buf))
    }

    /// Set the sector size, the device's logical block size, and the
    /// partition's length in those sectors, both from `BLK_GET_GEOMETRY`.
    /// Mount calls it once, before the first read; every cached page is keyed
    /// and laid out in this unit, and no fill reads past the partition's end
    /// (module docs).
    pub fn set_geometry(&self, bytes: u32, partition_sectors: u64)
    {
        self.sector_size.store(bytes, Ordering::Release);
        self.partition_sectors
            .store(partition_sectors, Ordering::Release);
    }

    /// The partition's length in sectors ([`Self::set_geometry`]).
    fn partition_sectors(&self) -> u64
    {
        self.partition_sectors.load(Ordering::Acquire)
    }

    /// Bytes per sector ([`Self::set_geometry`]).
    fn sector_bytes(&self) -> usize
    {
        self.sector_size.load(Ordering::Acquire) as usize
    }

    /// Bytes per sector, as a divisor. Mount sets a FAT sector size, 512 to
    /// 4096 bytes; a zero size, which it never sets, reads as the default.
    fn sector_divisor(&self) -> NonZeroU64
    {
        NonZeroU64::new(u64::from(self.sector_size.load(Ordering::Acquire)))
            .unwrap_or(DEFAULT_SECTOR_BYTES)
    }

    /// Sectors one cache page holds: `PAGE_SIZE` over the sector size. A
    /// sector size past `PAGE_SIZE`, which mount never sets, reads as one
    /// sector per page.
    pub fn sectors_per_page(&self) -> NonZeroU64
    {
        NonZeroU64::new(PAGE_SIZE / self.sector_divisor()).unwrap_or(NonZeroU64::MIN)
    }

    /// The cache page holding sector `lba`: its page-aligned LBA-base, the
    /// first LBA of the page-sized sector run that contains `lba`, and the
    /// sector's byte offset within that page.
    pub fn page_of(&self, lba: u64) -> (u64, u64)
    {
        let index = lba % self.sectors_per_page();
        // `index` is at most `lba`, and below the sectors per page, so the
        // offset is below `PAGE_SIZE`: neither saturates.
        (
            lba.saturating_sub(index),
            index.saturating_mul(self.sector_divisor().get()),
        )
    }

    /// The VA of byte `offset` of slot `idx`'s page; `None` for an index past
    /// the slots or an offset past the address space, which no caller
    /// passes.
    fn slot_va(&self, idx: usize, offset: u64) -> Option<u64>
    {
        self.slots.get(idx)?.va.checked_add(offset)
    }

    /// Top the fs process's `CSpace` (`cspace`) up so every general slot the
    /// cache can still take stays free: a page cap for each slot without a
    /// page, and [`RUN_TIME_CSPACE_HEADROOM`] (the init funding, less the slot
    /// pages and the device buffers' caps already held).
    /// Called before `FS_SESSION` records a session's liveness cap, before
    /// `FS_OPEN` can record the cap of another page of its session's records,
    /// before `FS_READ_MEMORY` records a lent page's cap, before a per-session
    /// endpoint's caps are kept, and when a table takes a page
    /// ([`crate::charge::ChargedPages`]), which hold slots for the session's, the
    /// record page's, the lent page's, the endpoint's or the table page's
    /// lifetime, so the `CSpace` grows with them instead of starving reads. The top-up's pages
    /// are charged to the store node outside the system reserve
    /// (`crate::charge::fund_cspace`), so the root mount's driver, a reserve
    /// node, grows no `CSpace` from the reserve for its clients. A no-op beyond
    /// reading the `CSpace`'s headroom while it suffices. `true` when the
    /// target is funded, or, when memmgr refuses the top-up, as it does at
    /// `CRITICAL`, while `spare` slots are still free: those one request takes
    /// ([`crate::charge::REQUEST_SLOTS`]), or more where the request is a
    /// session's ([`crate::charge::SESSION_REQUEST_SLOTS`]); `false` otherwise, which a request
    /// is answered `TOO_MANY_OPEN`: the slots are a bound of the driver that
    /// other clients' sessions and opens hold, however their growth would be
    /// funded.
    pub fn fund_run_time_headroom(&self, cspace: u64, spare: u64) -> bool
    {
        // At most the ceiling holds a page. The sum is a count of capability
        // slots, which past `usize` no CSpace holds: the saturated request
        // fails to fund as such.
        let without_page = self.slots.len().saturating_sub(self.pages_held());
        let slots = without_page.saturating_add(RUN_TIME_CSPACE_HEADROOM);
        let slots = u64::try_from(slots).unwrap_or(u64::MAX);
        crate::charge::fund_cspace(cspace, slots, self.charge_node)
            || crate::charge::general_headroom(cspace) >= spare
    }

    /// The slots that can hold a page: the provisioned prefix of `slots`.
    fn live_slots(&self) -> &[CacheSlot]
    {
        // `provisioned` never passes the slot count.
        self.slots
            .get(..self.provisioned.load(Ordering::Acquire))
            .unwrap_or_default()
    }

    /// Slots that hold a page: the count kept as slots take and give back
    /// pages, so reading it costs the same however many slots there are.
    fn pages_held(&self) -> usize
    {
        self.pages.load(Ordering::Acquire)
    }

    /// Set slot `idx`'s page base to `base` (`PAGE_BASE_EMPTY` for none),
    /// and the page index with it: the entry of the page the slot held goes,
    /// and `base`, when a page, names the slot. Called only by the dispatch
    /// thread. The index holds as many entries as there are slots, and a page
    /// is in one slot at a time, so an insert never meets a full index; were
    /// it to, the slot is left with no page base, a miss for its page.
    fn set_page_base(&self, idx: usize, base: u64)
    {
        let Some(slot) = self.slots.get(idx)
        else
        {
            return;
        };
        let mut index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
        let old = slot.page_lba_base.swap(base, Ordering::AcqRel);
        if old != PAGE_BASE_EMPTY && index.lookup(old) == Some(idx)
        {
            let _ = index.remove(old);
        }
        if base != PAGE_BASE_EMPTY && !index.insert(base, idx)
        {
            slot.page_lba_base.store(PAGE_BASE_EMPTY, Ordering::Release);
        }
    }

    /// Give a slot with no page its page, returning its index, or `None`
    /// when every slot has one or memmgr refuses a page. A slot below the
    /// provisioned mark that holds no page is taken first, so the mark moves
    /// only when none is left. Called only by the dispatching thread on a miss,
    /// and only that thread gives a slot a page or takes it away, so there
    /// is no race on `provisioned` or on the slot.
    fn provision(&self, ipc_buf: *mut u64) -> Option<usize>
    {
        let mark = self.provisioned.load(Ordering::Acquire);
        let idx = self
            .live_slots()
            .iter()
            .position(|s| s.region_id.load(Ordering::Acquire) == 0)
            .unwrap_or(mark);
        let slot = self.slots.get(idx)?;
        let page = request_one_page(self.charge_node, ipc_buf)?;
        // SAFETY: slot.va is a page of the slot-ceiling-page window reserved
        // at init from the per-process arena and owned by the cache, and no
        // page is mapped there: the slot never held one, or its page was
        // unmapped when it went back to memmgr. It is VA no Rust object or IPC
        // page occupies.
        if unsafe { mem_map_funded(page.cap, self.self_aspace, slot.va, 0, 1, MAP_WRITABLE) }
            .is_err()
        {
            let _ = syscall::cap_delete(page.cap);
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            if !unsafe { release_regions(self.memmgr_ep, &[page.region_id], ipc_buf) }
            {
                std::os::seraph::log!(warn: "cache: an unmappable page was not given back");
            }
            return None;
        }
        self.set_page_base(idx, PAGE_BASE_EMPTY);
        slot.memory_cap.store(page.cap, Ordering::Release);
        slot.region_id.store(page.region_id, Ordering::Release);
        // The slot held no page (above); at most the slot count hold one.
        self.pages.fetch_add(1, Ordering::AcqRel);
        if idx == mark
        {
            // `idx` indexes `slots`, so this never saturates.
            self.provisioned
                .store(idx.saturating_add(1), Ordering::Release);
        }
        Some(idx)
    }

    /// Give memmgr back the pages the cache holds idle (module docs § Release
    /// under memory pressure): the page of each slot that no reference holds,
    /// but the `RELEASE_KEEP` most recently used. Returns how many pages memmgr
    /// took back. Called only by the dispatching thread, the only one that
    /// takes a slot reference or gives a slot a page.
    pub fn release_idle_pages(&self, ipc_buf: *mut u64) -> usize
    {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        fat_parse::keep_most_recent(
            &self.live_slots().iter().map(|slot| VictimView {
                referenced: slot.refcount.load(Ordering::Acquire) != 0,
                has_cap: slot.memory_cap.load(Ordering::Acquire) != 0,
                lru_seq: slot.lru_seq.load(Ordering::Acquire),
            }),
            RELEASE_KEEP,
            &mut kept,
        );
        let mut batch = ReleaseBatch::new(self.memmgr_ep);
        for (i, slot) in self.live_slots().iter().enumerate()
        {
            if kept.get(i).copied().unwrap_or(true)
            {
                continue;
            }
            if let Some(region_id) = self.take_idle_page(i, slot)
            {
                batch.push(region_id, ipc_buf);
            }
        }
        drop(kept);
        batch.finish(ipc_buf)
    }

    /// Take `slot`'s page out of the cache to give it back, returning its
    /// region id: unmap it from the slot's VA and delete its cap, when it has
    /// one. `None`, the slot unchanged, when the slot has no page or a
    /// reference holds it. A failed unmap leaves the slot its page with no
    /// sector run, which the next miss fills.
    fn take_idle_page(&self, idx: usize, slot: &CacheSlot) -> Option<u64>
    {
        let cap = slot.memory_cap.load(Ordering::Acquire);
        let region_id = slot.region_id.load(Ordering::Acquire);
        if region_id == 0 || slot.refcount.load(Ordering::Acquire) != 0
        {
            return None;
        }
        // No lookup hits the page from here.
        self.set_page_base(idx, PAGE_BASE_EMPTY);
        // SAFETY: slot.va is this slot's page of the cache's reserved window,
        // which only the cache maps; the slot is unreferenced, so no read or
        // write of the page is in progress and no Rust reference into it lives.
        if unsafe { syscall::mem_unmap(self.self_aspace, slot.va, 1) }.is_err()
        {
            return None;
        }
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
            slot.memory_cap.store(0, Ordering::Release);
        }
        slot.region_id.store(0, Ordering::Release);
        // The slot held a page (above), counted when it took it.
        self.pages.fetch_sub(1, Ordering::AcqRel);
        Some(region_id)
    }

    /// Write one sector of the volume's structure (a FAT, a directory, the
    /// `FSInfo` sector), the first sector-size bytes of `data`, through the
    /// cache and in its order: everything written before it is durable before it
    /// is sent, and it is durable when this returns. The order of the structure's
    /// writes, which a loss of power must not change
    /// (services/fs/fat/docs/crash-safety.md § Write ordering), is so the order
    /// of the calls.
    ///
    /// # Errors
    /// [`FatError::Io`] when `data` is shorter than a sector or what was
    /// written before could not be made durable, and nothing is then written;
    /// otherwise as [`Self::write_run`] errs, a write the device took and could
    /// not make durable included.
    pub fn write_sector(&self, lba: u64, data: &[u8], ipc_buf: *mut u64) -> Result<(), FatError>
    {
        let sector = data.get(..self.sector_bytes()).ok_or(FatError::Io)?;
        self.flush(ipc_buf)?;
        self.write_through(lba, sector, blk_labels::WRITE_FUA, ipc_buf)
    }

    /// Write a run of contiguous sectors of file data from `lba` on, as
    /// [`Self::write_through`] does. The device may hold them in its cache
    /// until [`Self::flush`] or the next [`Self::write_sector`], and may make
    /// them durable in any order until then.
    ///
    /// # Errors
    /// As [`Self::write_through`].
    pub fn write_run(&self, lba: u64, data: &[u8], ipc_buf: *mut u64) -> Result<(), FatError>
    {
        self.write_through(lba, data, 0, ipc_buf)
    }

    /// Make durable what the device took and may still hold in its cache
    /// (`BLK_FLUSH`); no request when there is nothing. A request that wrote is
    /// answered only after this
    /// (services/fs/docs/fs-driver-protocol.md § Durability).
    ///
    /// # Errors
    /// [`FatError::Io`] when the device could not, or did not answer; what it
    /// holds is then still to be flushed.
    pub fn flush(&self, ipc_buf: *mut u64) -> Result<(), FatError>
    {
        if !self.unflushed.load(Ordering::Acquire)
        {
            return Ok(());
        }
        if !self.flushless.load(Ordering::Acquire)
        {
            let msg = IpcMessage::new(blk_labels::BLK_FLUSH);
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            let reply = unsafe { block_call(BLOCK_DEV.load(Ordering::Acquire), &msg, ipc_buf) }
                .ok_or(FatError::Io)?;
            match ipc::reply::take::<0, 0>(&reply, &FLUSH_REFUSALS)
            {
                Ok(_) =>
                {}
                Err(Fault::Refused(blk_errors::NO_FLUSH)) => self.note_flushless(),
                Err(_) => return Err(FatError::Io),
            }
        }
        self.unflushed.store(false, Ordering::Release);
        Ok(())
    }

    /// Record that the block device cannot say when a write is durable
    /// (`blk_errors::NO_FLUSH`), and log it, once per mount: no flush is asked of
    /// it again, and its writes are as durable, and in the order, the device
    /// makes them.
    fn note_flushless(&self)
    {
        if !self.flushless.swap(true, Ordering::AcqRel)
        {
            std::os::seraph::log!(
                warn: "block device offers no flush, a loss of power may lose answered writes"
            );
        }
    }

    /// Write a run of contiguous sectors from `lba` on, `data` holding their
    /// bytes (whole sectors, at most a page), through the cache
    /// (write-through), in one block request with the `flags`: `WRITE_FUA` to
    /// have them durable before its reply, on a device that flushes, or 0.
    ///
    /// Acquires the one or two cache pages the run covers (a run that starts
    /// mid-page ends in the next one), saves the cached bytes of its sectors,
    /// updates them in place within the cached pages, then copies the run packed
    /// into the scratch page and issues one `BLK_WRITE_REGION` of its sectors
    /// through the scratch page's region. When the write fails, every cached
    /// sector of the run is put back to its bytes before the call once the reply
    /// arrives, so a later read of the cache sees no write the device refused;
    /// the device may still have taken some or all of the run, which only
    /// [`Self::reload_sector`] can tell.
    ///
    /// A device that offers no flush refuses a durable write before it writes
    /// anything; the run is then written as any other.
    ///
    /// The device is given the run's sectors only, from the scratch page,
    /// never a cache page as a unit: a cached page's other sectors have no
    /// known-good source if the write fails mid-flight.
    ///
    /// # Errors
    /// [`FatError::NoMemory`] when the heap cannot hold the run's prior
    /// bytes or its sector list, before anything is changed, so the cache
    /// and the device are as they were; [`FatError::Io`] when `data` is
    /// empty, not whole sectors, or longer than a page, on cache acquire
    /// failure, missing scratch page (cache init never ran), or block-driver
    /// error.
    fn write_through(
        &self,
        lba: u64,
        data: &[u8],
        flags: u64,
        ipc_buf: *mut u64,
    ) -> Result<(), FatError>
    {
        let len = self.sector_bytes();
        let Some(scratch) = SCRATCH_MEMORY.get()
        else
        {
            return Err(FatError::Io);
        };
        let Some(count) = data
            .len()
            .checked_div(len)
            .filter(|&n| n > 0 && n <= MAX_RUN_SECTORS && data.len() <= PAGE_BYTES)
            .filter(|&n| n.checked_mul(len) == Some(data.len()))
        else
        {
            return Err(FatError::Io);
        };
        // The run's bytes before the write, put back if the device refuses
        // it, and the VA of each of its sectors.
        let mut previous = crate::bpb::zeroed(data.len())?;
        let mut vas = Vec::new();
        if vas.try_reserve_exact(count).is_err()
        {
            return Err(FatError::NoMemory);
        }
        let Some(held) = self.acquire_run_pages(lba, count, ipc_buf)
        else
        {
            return Err(FatError::Io);
        };
        if self.run_sector_vas(&held, lba, count, &mut vas).is_none()
        {
            held.release(self);
            return Err(FatError::Io);
        }
        let sectors = vas
            .iter()
            .zip(data.chunks_exact(len).zip(previous.chunks_exact_mut(len)));

        // Each copy below is a sector copy of `len` bytes (at most one page,
        // and the sector lies inside its cache page) between a page this
        // process owns and a heap or caller buffer chunk of `len` bytes.
        for (&sector_va, (new, old)) in sectors
        {
            // SAFETY: a reference holds the slot for the duration of the
            // borrow, so the cache page stays mapped; `old` is a heap chunk
            // of `len` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(sector_va as *const u8, old.as_mut_ptr(), len);
            }
            // SAFETY: as above, and the cache page is single-process owned and
            // mapped writable; `new` is a chunk of `len` bytes of `data`.
            unsafe {
                core::ptr::copy_nonoverlapping(new.as_ptr(), sector_va as *mut u8, len);
            }
        }
        // SAFETY: the scratch page's VA is process-static and mapped writable
        // for one page; `data` is at most a page long (checked above).
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), scratch.va as *mut u8, data.len());
        }

        let request =
            |flags| region_transfer(scratch, Move::Write { flags }, lba, count as u64, ipc_buf);
        let flags = if self.flushless.load(Ordering::Acquire)
        {
            0
        }
        else
        {
            flags
        };
        let mut durable = flags == blk_labels::WRITE_FUA;
        let mut outcome = request(flags);
        if durable && outcome == Err(Fault::Refused(blk_errors::NO_FLUSH))
        {
            self.note_flushless();
            durable = false;
            outcome = request(0);
        }
        let ok = outcome.is_ok();
        // A failed write may have reached the device all the same, a durable one
        // included, whose flush may be what failed.
        if !(ok && durable)
        {
            self.unflushed.store(true, Ordering::Release);
        }
        if !ok
        {
            for (&sector_va, old) in vas.iter().zip(previous.chunks_exact(len))
            {
                // SAFETY: as above; the slots are still referenced.
                unsafe {
                    core::ptr::copy_nonoverlapping(old.as_ptr(), sector_va as *mut u8, len);
                }
            }
        }
        held.release(self);
        ok.then_some(()).ok_or(FatError::Io)
    }

    /// Acquire the cache pages holding the `count` sectors from `lba` on, at
    /// most a page of them, so at most two pages; `None`, with no reference
    /// taken, when a page cannot be acquired or the run's end overflows.
    fn acquire_run_pages(&self, lba: u64, count: usize, ipc_buf: *mut u64) -> Option<RunPages>
    {
        let last = u64::try_from(count)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| lba.checked_add(n))?;
        let (first_base, _) = self.page_of(lba);
        let (last_base, _) = self.page_of(last);
        let first = self.acquire_page(first_base, ipc_buf)?;
        if last_base == first_base
        {
            return Some(RunPages {
                pages: [(first_base, first); 2],
                len: 1,
            });
        }
        let Some(second) = self.acquire_page(last_base, ipc_buf)
        else
        {
            self.release(first);
            return None;
        };
        Some(RunPages {
            pages: [(first_base, first), (last_base, second)],
            len: 2,
        })
    }

    /// Push onto `vas`, which has room for them, the VA of each of the
    /// `count` sectors from `lba` on in the pages `held` holds; `None`
    /// when a sector lies in none of them, which [`Self::acquire_run_pages`]
    /// rules out.
    fn run_sector_vas(
        &self,
        held: &RunPages,
        lba: u64,
        count: usize,
        vas: &mut Vec<u64>,
    ) -> Option<()>
    {
        for i in 0..count
        {
            let (base, offset) = self.page_of(lba.checked_add(u64::try_from(i).ok()?)?);
            let &(_, idx) = held.held().iter().find(|&&(b, _)| b == base)?;
            vas.push(self.slot_va(idx, offset)?);
        }
        Some(())
    }

    /// Read one sector from the block device into `buf`, bypassing
    /// the cache, and refresh the cached copy of that sector when its page
    /// is cached.
    ///
    /// The device copy is the one a failed write leaves in doubt: after
    /// [`Self::write_run`] fails with [`FatError::Io`], the cache holds the bytes
    /// before the write, and the device holds either those or the new ones.
    /// One `BLK_READ_REGION` of one sector lands in the scratch page and is
    /// copied out from there.
    ///
    /// What the device holds is made durable first ([`Self::flush`]), so a
    /// request settled by what this read finds rests on bytes a loss of power
    /// leaves.
    ///
    /// Returns `false` when `buf` is shorter than a sector, the scratch
    /// page is missing, or the flush or the read fails; `buf` and the cache are
    /// then unchanged.
    pub fn reload_sector(&self, lba: u64, buf: &mut [u8], ipc_buf: *mut u64) -> bool
    {
        let len = self.sector_bytes();
        let Some(scratch) = SCRATCH_MEMORY.get()
        else
        {
            return false;
        };
        if buf.len() < len
            || self.flush(ipc_buf).is_err()
            || region_transfer(scratch, Move::Read, lba, 1, ipc_buf).is_err()
        {
            return false;
        }
        let Some(sector) = buf.get_mut(..len)
        else
        {
            return false;
        };
        // SAFETY: the scratch VA is process-static and mapped for one page,
        // which holds a sector; the device and its driver may write it
        // meanwhile, and fatfs stores to it only in `write_run`, on this
        // thread.
        let transfer = unsafe { PeerMemory::new(scratch.va as *const u8, len) };
        if transfer.read(0, sector).is_err()
        {
            return false;
        }
        let (page_base, sector_offset) = self.page_of(lba);
        if let Some(idx) = self.lookup_cached(page_base)
        {
            if let Some(sector_va) = self.slot_va(idx, sector_offset)
            {
                // SAFETY: `lookup_cached` took a reference on the slot, whose
                // page is mapped writable for this process's lifetime, and the
                // sector lies inside it.
                unsafe {
                    core::ptr::copy_nonoverlapping(buf.as_ptr(), sector_va as *mut u8, len);
                }
            }
            self.release(idx);
        }
        true
    }

    /// Read one sector through the cache into the first sector-size bytes of
    /// `buf`: handles page-fill-on-miss, hit refcounting, and release.
    /// Returns `false` when `buf` is shorter than a sector or the fill fails.
    pub fn read_sector(&self, lba: u64, buf: &mut [u8], ipc_buf: *mut u64) -> bool
    {
        let len = self.sector_bytes();
        if buf.len() < len
        {
            return false;
        }
        let (page_base, sector_offset) = self.page_of(lba);
        let Some(idx) = self.acquire_page(page_base, ipc_buf)
        else
        {
            return false;
        };
        let Some(sector_va) = self.slot_va(idx, sector_offset)
        else
        {
            self.release(idx);
            return false;
        };
        // SAFETY: refcount > 0 for the duration of this borrow, so the slot
        // keeps the page it was filled into (a release takes only an
        // unreferenced slot's page); slot.va maps that page writable and is
        // owned by this process. The page holds the sectors per page
        // contiguously, `len` bytes each, so the sector lies inside it, and
        // `buf` holds at least `len` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(sector_va as *const u8, buf.as_mut_ptr(), len);
        }
        self.release(idx);
        true
    }

    /// Acquire a cache slot containing the page starting at
    /// `page_lba_base`, filling on miss. `page_lba_base` MUST be a multiple
    /// of the sectors per page; callers that have an arbitrary LBA should
    /// pass the base [`Self::page_of`] gives.
    ///
    /// Bumps the slot's refcount; the caller must drop it via
    /// [`release_slot`] when done. On any failure path the refcount is
    /// left at its prior value.
    pub fn acquire_page(&self, page_lba_base: u64, ipc_buf: *mut u64) -> Option<usize>
    {
        self.acquire_page_run(page_lba_base, 1, ipc_buf)
    }

    /// [`Self::acquire_page`], filling a miss with up to `pages` consecutive
    /// pages from `page_lba_base` in one block request (module docs § Run
    /// fills): the slot returned holds the first, and the others are cached
    /// unreferenced, as recently used. The run is cut to the run buffer's
    /// length ([`Self::run_capacity`]) and stops before the first
    /// page already cached; a run read that fails falls back to a run of its
    /// first page alone. The caller names a run only of sectors it
    /// expects to read next: the pages past the first evict as a miss does.
    pub fn acquire_page_run(
        &self,
        page_lba_base: u64,
        pages: u64,
        ipc_buf: *mut u64,
    ) -> Option<usize>
    {
        debug_assert!(page_lba_base.is_multiple_of(self.sectors_per_page().get()));
        self.get_or_fill(page_lba_base, pages, ipc_buf)
    }

    /// The most pages one fill reads ([`Self::acquire_page_run`]): the run
    /// buffer's length, else 1, the cache having no run buffer.
    pub fn run_capacity() -> u64
    {
        RUN_BUFFER.get().map_or(1, |run| run.pages)
    }

    /// Whether the page at `page_lba_base` is cached. Takes no reference:
    /// only the dispatching thread fills or empties a slot, so the answer holds
    /// until that thread next acquires a page.
    pub fn contains_page(&self, page_lba_base: u64) -> bool
    {
        self.index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lookup(page_lba_base)
            .is_some()
    }

    /// Copy the bytes of slot `idx`'s page from its byte `at` on into `out`.
    /// The caller holds a reference on the slot. `false`, nothing copied, when
    /// the slot holds no page or the bytes run past the page's end.
    pub fn copy_out(&self, idx: usize, at: usize, out: &mut [u8]) -> bool
    {
        let Some(slot) = self
            .slots
            .get(idx)
            .filter(|slot| slot.region_id.load(Ordering::Acquire) != 0)
        else
        {
            return false;
        };
        // SAFETY: the slot holds a page, which the caller's reference keeps
        // mapped at slot.va, a page of this process alone; every write of it
        // is made by the dispatching thread, the one in this call, so none
        // runs while the slice lives.
        let page = unsafe { core::slice::from_raw_parts(slot.va as *const u8, PAGE_BYTES) };
        let bytes = at.checked_add(out.len()).and_then(|end| page.get(at..end));
        if let Some(bytes) = bytes
        {
            out.copy_from_slice(bytes);
        }
        bytes.is_some()
    }

    /// Drop a refcount on slot `idx`. Pair with [`acquire_page`].
    pub fn release_slot(&self, idx: usize)
    {
        self.release(idx);
    }

    fn get_or_fill(&self, page_lba_base: u64, pages: u64, ipc_buf: *mut u64) -> Option<usize>
    {
        if let Some(i) = self.lookup_cached(page_lba_base)
        {
            return Some(i);
        }
        let victim = self
            .free_or_new_slot(ipc_buf)
            .or_else(|| self.lru_unreferenced())?;
        let slot = self.slots.get(victim)?;
        // Refcount the victim before the fill, so no pick within it takes the
        // slot.
        slot.refcount.fetch_add(1, Ordering::AcqRel);
        // Invalidate the page base up front: a fill failure leaves the
        // slot without correct contents, so it must not satisfy a hit
        // lookup even by stale page-base match.
        self.set_page_base(victim, PAGE_BASE_EMPTY);
        let run = self.uncached_run(page_lba_base, pages);
        let filled = (run > 1 && self.fill_run(victim, page_lba_base, run, ipc_buf))
            || self.fill_run(victim, page_lba_base, 1, ipc_buf);
        if !filled
        {
            slot.refcount.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        self.set_page_base(victim, page_lba_base);
        slot.lru_seq.store(self.bump_seq(), Ordering::Release);
        Some(victim)
    }

    /// Pages of a run fill from `page_lba_base`, whose page is not cached: at
    /// most `pages` and [`Self::run_capacity`], ending before the first page
    /// already cached and at the partition's end; at least 1.
    fn uncached_run(&self, page_lba_base: u64, pages: u64) -> u64
    {
        let spp = self.sectors_per_page();
        let max = pages
            .min(Self::run_capacity())
            .min(fat_parse::pages_in_partition(
                page_lba_base,
                pages,
                spp,
                self.partition_sectors(),
            ));
        let spp = spp.get();
        let mut run = 1;
        while run < max
        {
            let Some(base) = run
                .checked_mul(spp)
                .and_then(|off| page_lba_base.checked_add(off))
            else
            {
                break;
            };
            if self.contains_page(base)
            {
                break;
            }
            // Below `max`, a `u64`.
            run = run.saturating_add(1);
        }
        run
    }

    /// Read `run` pages from `page_lba_base` in one `BLK_READ_REGION` into
    /// the run buffer, or into the scratch page when the cache has no run
    /// buffer, copy the first into slot `first`, which the caller holds and
    /// fills, and cache each later page in a slot of its own for as long as
    /// one is free or evictable (module docs § Run fills). The read stops at
    /// the partition's end, and each slot's page past it is zeroed (module
    /// docs). `false`, with no slot changed, when the read fails, the buffer
    /// is shorter than the run, or the run starts past the partition's end.
    /// `run` is at most [`Self::run_capacity`], no page of the run is cached,
    /// and none starts past the partition's end ([`Self::uncached_run`]).
    fn fill_run(&self, first: usize, page_lba_base: u64, run: u64, ipc_buf: *mut u64) -> bool
    {
        let spp = self.sectors_per_page();
        let Some(transfer) = RUN_BUFFER
            .get()
            .or_else(|| SCRATCH_MEMORY.get())
            .filter(|t| run <= t.pages)
        else
        {
            return false;
        };
        let Some(sectors) =
            fat_parse::fill_sectors(page_lba_base, run, spp, self.partition_sectors())
        else
        {
            return false;
        };
        let spp = spp.get();
        // At most `run` pages of sectors, so at most `run` pages of bytes.
        let filled = sectors.saturating_mul(self.sector_divisor().get());
        if region_transfer(transfer, Move::Read, page_lba_base, sectors, ipc_buf).is_err()
        {
            return false;
        }
        self.copy_from_transfer(transfer, 0, first, filled);
        // The later pages' slots, held until the run is cached so no pick
        // within it takes one back.
        let mut held = [0usize; RUN_SLOTS];
        let mut held_count = 0;
        for page in 1..run
        {
            let Some(base) = page
                .checked_mul(spp)
                .and_then(|off| page_lba_base.checked_add(off))
            else
            {
                break;
            };
            let Some(idx) = self
                .free_or_new_slot(ipc_buf)
                .or_else(|| self.lru_unreferenced())
            else
            {
                break;
            };
            let (Some(slot), Some(entry)) = (self.slots.get(idx), held.get_mut(held_count))
            else
            {
                break;
            };
            slot.refcount.fetch_add(1, Ordering::AcqRel);
            *entry = idx;
            // At most `RUN_SLOTS`: `held` had room for this one.
            held_count = held_count.saturating_add(1);
            self.set_page_base(idx, PAGE_BASE_EMPTY);
            self.copy_from_transfer(transfer, page, idx, filled);
            self.set_page_base(idx, base);
            slot.lru_seq.store(self.bump_seq(), Ordering::Release);
        }
        for &idx in held.get(..held_count).unwrap_or_default()
        {
            self.release(idx);
        }
        true
    }

    /// Copy page `page` of device buffer `transfer` into slot `idx`'s page:
    /// the one copy out of the region (module docs, Fill path). The read
    /// filled the buffer's first `filled` bytes; the slot's bytes past them,
    /// which lie past the partition's end, are zeroed. The caller holds a
    /// reference on the slot and has read into at least `page + 1` pages of
    /// the buffer.
    fn copy_from_transfer(&self, transfer: &DeviceBuffer, page: u64, idx: usize, filled: u64)
    {
        let Some(offset) = page.checked_mul(PAGE_SIZE)
        else
        {
            return;
        };
        let (Some(slot), Some(src)) = (self.slots.get(idx), transfer.va.checked_add(offset))
        else
        {
            return;
        };
        // At most a page, so the conversion holds.
        let copied = usize::try_from(filled.saturating_sub(offset).min(PAGE_SIZE)).unwrap_or(0);
        // SAFETY: `page` is below the pages the buffer maps (a run is at most
        // its length), so `src` is one mapped page of a process-static device
        // buffer, which the device and its driver may write meanwhile and
        // fatfs stores to only in `write_run`, on this thread.
        let filled = unsafe { PeerMemory::new(src as *const u8, copied) };
        // SAFETY: slot.va maps the slot's page, a page other than the buffer's,
        // writable for this process; the caller's reference holds the slot,
        // whose page base is empty, so no other user is inside it while the
        // slice lives.
        let slot_page = unsafe { core::slice::from_raw_parts_mut(slot.va as *mut u8, PAGE_BYTES) };
        let Some((bytes, rest)) = slot_page.split_at_mut_checked(copied)
        else
        {
            return;
        };
        // `bytes` is as long as the span, so the read is never refused.
        let _ = filled.read(0, bytes);
        rest.fill(0);
    }

    /// A slot with a page that holds no sector run and is unreferenced, else
    /// one newly given a page ([`Self::provision`]): the cache grows before
    /// it evicts. `None` when every slot holds a page and a sector run, or
    /// memmgr refuses a page.
    fn free_or_new_slot(&self, ipc_buf: *mut u64) -> Option<usize>
    {
        self.live_slots()
            .iter()
            .position(|s| {
                s.page_lba_base.load(Ordering::Acquire) == PAGE_BASE_EMPTY
                    && s.refcount.load(Ordering::Acquire) == 0
                    && s.memory_cap.load(Ordering::Acquire) != 0
            })
            .or_else(|| self.provision(ipc_buf))
    }

    /// The slot holding the page at `page_lba_base`, with a reference taken
    /// on it, or `None` when the page is not cached. Finds the slot through
    /// the page index, in the same instructions wherever the slot is (module
    /// docs § Lookup).
    fn lookup_cached(&self, page_lba_base: u64) -> Option<usize>
    {
        let i = self
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lookup(page_lba_base)?;
        let slot = self.slots.get(i)?;
        slot.refcount.fetch_add(1, Ordering::AcqRel);
        // Re-check after the bump: a concurrent miss could have just
        // refilled the slot with another page. The driver lock serves one
        // request at a time, so this does not happen today, but the pattern is
        // forward-compatible.
        if slot.page_lba_base.load(Ordering::Acquire) != page_lba_base
        {
            slot.refcount.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        slot.lru_seq.store(self.bump_seq(), Ordering::Release);
        Some(i)
    }

    /// The least recently used slot with no reference and a page cap
    /// ([`fat_parse::lru_victim`]), which a miss refills when the cache cannot
    /// grow. `None` when every slot with a page is referenced.
    fn lru_unreferenced(&self) -> Option<usize>
    {
        fat_parse::lru_victim(self.live_slots().iter().map(|slot| VictimView {
            referenced: slot.refcount.load(Ordering::Acquire) != 0,
            has_cap: slot.memory_cap.load(Ordering::Acquire) != 0,
            lru_seq: slot.lru_seq.load(Ordering::Acquire),
        }))
    }

    fn bump_seq(&self) -> u64
    {
        self.next_seq.fetch_add(1, Ordering::AcqRel)
    }

    /// Drop one reference on slot `idx`. A release of an unreferenced slot
    /// is an accounting bug elsewhere; it is refused (and logged) rather
    /// than wrapping the count to `u32::MAX`, which would pin the slot
    /// for good.
    fn release(&self, idx: usize)
    {
        let dropped = self.slots.get(idx).map_or(Err(0), |slot| {
            slot.refcount
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
        });
        debug_assert!(dropped.is_ok(), "cache slot {idx} released with refcount 0");
        if dropped.is_err()
        {
            std::os::seraph::log!(warn: "cache slot {idx} released with refcount 0");
        }
    }
}

/// The direction of a [`region_transfer`].
#[derive(Clone, Copy)]
enum Move
{
    /// `BLK_READ_REGION`.
    Read,
    /// `BLK_WRITE_REGION`, with its flags.
    Write
    {
        flags: u64
    },
}

/// `direction`'s transfer of `sectors` sectors from `lba`, through device buffer `transfer`'s
/// region (the scratch page or the run buffer) from its offset 0; `sectors` fit in the buffer. No
/// cap moves: the request names the region by the cap it is sent on.
///
/// # Errors
/// [`Fault::Refused`] with the code the driver refuses the transfer with;
/// [`Fault::Malformed`] when the buffer is not registered, the call fails, or
/// the reply is none the protocol allows, whose capabilities are deleted
/// ([`ipc::reply::take`]).
fn region_transfer(
    transfer: &DeviceBuffer,
    direction: Move,
    lba: u64,
    sectors: u64,
    ipc_buf: *mut u64,
) -> Result<(), Fault>
{
    let region = transfer.region.load(Ordering::Acquire);
    if region == 0
    {
        return Err(Fault::Malformed);
    }
    let label = match direction
    {
        Move::Read => blk_labels::BLK_READ_REGION,
        Move::Write { .. } => blk_labels::BLK_WRITE_REGION,
    };
    let request = IpcMessage::builder(label)
        .word(0, lba)
        .word(1, sectors)
        .word(2, 0);
    let request = match direction
    {
        Move::Read => request,
        Move::Write { flags } => request.word(3, flags),
    };
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { block_call(region, &request.build(), ipc_buf) }.ok_or(Fault::Malformed)?;
    ipc::reply::take::<0, 0>(&reply, &TRANSFER_REFUSALS).map(|_| ())
}

/// The codes the block driver refuses a flush with
/// (shared/blk-server/README.md § Label 12: `BLK_FLUSH`).
const FLUSH_REFUSALS: [u64; 7] = [
    blk_errors::DEVICE_STATUS_IOERR,
    blk_errors::DEVICE_STATUS_UNSUPP,
    blk_errors::OUT_OF_BOUNDS,
    blk_errors::DEVICE_FAULT,
    blk_errors::REGION_PENDING,
    blk_errors::READ_ONLY,
    blk_errors::NO_FLUSH,
];

/// The codes the block driver refuses a transfer with
/// (shared/blk-server/README.md § Label 7 and § Label 8).
const TRANSFER_REFUSALS: [u64; 9] = [
    blk_errors::DEVICE_STATUS_IOERR,
    blk_errors::DEVICE_STATUS_UNSUPP,
    blk_errors::OUT_OF_BOUNDS,
    blk_errors::INVALID_MEMORY_CAP,
    blk_errors::DEVICE_FAULT,
    blk_errors::REGION_PENDING,
    blk_errors::READ_ONLY,
    blk_errors::NO_FLUSH,
    blk_errors::UNKNOWN_FLAG,
];

/// Register device buffer `buffer` with the block device `block_dev`
/// (`BLK_REGISTER_REGION`, the device reading and writing it), lending the
/// driver a derivation of its cap, wait until devmgr has mapped it for the device
/// ([`region_ready`]), and record the region cap. A buffer
/// already registered is left as it is. The region's liveness cap is kept and
/// never deleted, so the registration lasts until the fs exits or vfsd
/// retires the partition. The `fs_errors` code of a failed derivation, call
/// or registration: `LIMIT` for a refusal at the device's or devmgr's bound
/// (`REGION_LIMIT`, the label the log gives), and `IO_ERROR` otherwise.
fn register_buffer(buffer: &DeviceBuffer, block_dev: u64, ipc_buf: *mut u64) -> Result<(), u64>
{
    if buffer.region.load(Ordering::Acquire) != 0
    {
        return Ok(());
    }
    let Ok(lent) = syscall::cap_derive(buffer.cap, syscall::RIGHTS_MEM_MAP_RW)
    else
    {
        return Err(fs_errors::IO_ERROR);
    };
    let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(lent)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { block_call(block_dev, &msg, ipc_buf) };
    // The derivation is gone whatever the outcome: one the call moved has a
    // stale handle, whose delete fails, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format). The
    // driver keeps or deletes what it received.
    let _ = syscall::cap_delete(lent);
    let Some(reply) = reply
    else
    {
        return Err(fs_errors::IO_ERROR);
    };
    match (reply.label, reply.caps())
    {
        (blk_errors::SUCCESS, &[region, liveness]) =>
        {
            if let Err(code) = region_ready(region, liveness, ipc_buf)
            {
                // Giving up both caps ends the region at the driver.
                let _ = syscall::cap_delete(region);
                let _ = syscall::cap_delete(liveness);
                return Err(code);
            }
            buffer.region.store(region, Ordering::Release);
            Ok(())
        }
        (label, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            std::os::seraph::log!(error: "BLK_REGISTER_REGION refused, label={label:#x}");
            if label == blk_errors::REGION_LIMIT
            {
                return Err(fs_errors::LIMIT);
            }
            Err(fs_errors::IO_ERROR)
        }
    }
}

/// Wait until the region just registered, whose region cap is `region` and
/// liveness cap `liveness`, is mapped for the device
/// ([`ipc::blk_region::mapped`]). The wait has no bound of its own while the
/// block driver answers that it waits for devmgr; the driver's death and the
/// retirement of the partition end it. The `fs_errors` code, logged, of a region
/// that was not mapped.
fn region_ready(region: u64, liveness: u64, ipc_buf: *mut u64) -> Result<(), u64>
{
    let ask = || {
        let msg = IpcMessage::new(blk_labels::BLK_REGION_STATE);
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        let reply = unsafe { block_call(region, &msg, ipc_buf) }?;
        blk_region::state(&reply)
    };
    match blk_region::mapped(|ms| blk_region::look(liveness, ms), ask)
    {
        blk_region::Mapped::Ready => Ok(()),
        blk_region::Mapped::Refused(code) =>
        {
            std::os::seraph::log!(error: "region not mapped for the device, code={code}");
            Err(
                if code == blk_errors::REGION_LIMIT
                {
                    fs_errors::LIMIT
                }
                else
                {
                    fs_errors::IO_ERROR
                },
            )
        }
        state @ (blk_region::Mapped::Ended
        | blk_region::Mapped::Gone
        | blk_region::Mapped::Waiting) =>
        {
            std::os::seraph::log!(error: "region not mapped for the device, {state:?}");
            Err(fs_errors::IO_ERROR)
        }
    }
}

/// The block device capability of the mount, set by
/// [`PageCache::register_regions`]: the one besides the region caps that
/// [`block_call`] asks about when a call fails.
static BLOCK_DEV: AtomicU64 = AtomicU64::new(0);

/// Set once a block call finds the block device gone, a region cap or the
/// block device capability revoked ([`block_call`]); never cleared, since a
/// revoked capability does not come back.
static DEVICE_GONE: AtomicBool = AtomicBool::new(false);

/// Whether the block device was found gone ([`DEVICE_GONE`]): the driver has
/// lost its device for good and exits once it has replied to the request
/// in flight (services/fs/docs/fs-driver-protocol.md § Loss of the block
/// device).
pub fn device_gone() -> bool
{
    DEVICE_GONE.load(Ordering::Acquire)
}

/// Nanoseconds the block calls have taken since the driver started
/// ([`block_call`]), and how many there were: the dispatching thread reads them
/// around a request, so a slow request's line says how much of its time the
/// block device took (`held` module).
static BLOCK_CALL_NANOS: AtomicU64 = AtomicU64::new(0);
static BLOCK_CALLS: AtomicU64 = AtomicU64::new(0);

/// The time the block calls have taken since the driver started, and their
/// count. Only the dispatching thread makes block calls, so the difference of
/// two reads around a request is that request's own.
pub fn block_call_totals() -> (Duration, u64)
{
    (
        Duration::from_nanos(BLOCK_CALL_NANOS.load(Ordering::Relaxed)),
        BLOCK_CALLS.load(Ordering::Relaxed),
    )
}

/// Every request fatfs sends its block device: `msg` on `cap`, the block
/// device capability or a region cap of it, or `None` when the call fails or
/// the device is gone ([`device_gone`]). The call's time goes into
/// [`block_call_totals`].
///
/// A failed call is told apart by the capability it was sent on and the
/// block capability ([`BLOCK_DEV`]). Once either names nothing
/// (`InvalidCapability` from `SYS_CAP_INFO`), the device was taken away:
/// vfsd retired the partition, which revokes every cap on it before a call
/// still queued fails, or the block driver died
/// (services/fs/docs/fs-driver-protocol.md § Loss of the block device). The
/// device is gone for good, so the failure is logged once,
/// [`device_gone`] turns true, and every later block call fails without a
/// syscall. A failed call through capabilities that still name their
/// endpoint, and an error reply, are transient: the caller answers its
/// request `IO_ERROR`, as for any failed block access.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub unsafe fn block_call(cap: u64, msg: &IpcMessage, ipc_buf: *mut u64) -> Option<IpcMessage>
{
    if device_gone()
    {
        return None;
    }
    let start = Instant::now();
    // SAFETY: the caller guarantees `ipc_buf` is this thread's registered IPC
    // buffer page.
    let result = unsafe { ipc::ipc_call(cap, msg, ipc_buf) };
    let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    BLOCK_CALL_NANOS.fetch_add(nanos, Ordering::Relaxed);
    BLOCK_CALLS.fetch_add(1, Ordering::Relaxed);
    let err = match result
    {
        Ok(reply) => return Some(reply),
        Err(err) => err,
    };
    let revoked = |cap: u64| {
        cap != 0
            && syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
                == Err(SyscallError::InvalidCapability as i64)
    };
    if revoked(cap) || revoked(BLOCK_DEV.load(Ordering::Acquire))
    {
        std::os::seraph::log!(error: "block device gone, err={err}");
        DEVICE_GONE.store(true, Ordering::Release);
    }
    None
}

/// The pages of system RAM memmgr reports (`QUERY_POOL_STATUS` `data[0]`), or
/// `None` when the query fails.
pub(crate) fn query_system_ram_pages(memmgr_ep: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let req = IpcMessage::builder(memmgr_labels::QUERY_POOL_STATUS).build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &req, ipc_buf) }.ok()?;
    (reply.label == memmgr_errors::SUCCESS).then(|| reply.word(0) / PAGE_SIZE)
}

/// Map `page`, a grant of `pages` pages, writable at a fresh reservation in
/// the fs process's own address space `self_aspace`, as a device buffer.
fn map_device_buffer(page: &Page, pages: u64, self_aspace: u64) -> Result<DeviceBuffer, InitError>
{
    let va = reserve_pages(pages)
        .map_err(|_| InitError::Reserve)?
        .va_start();
    // SAFETY: va is a fresh reservation of `pages` pages from the per-process
    // arena, owned by the cache: VA no Rust object or IPC page occupies, and
    // the grant covers `pages` pages.
    unsafe { mem_map_funded(page.cap, self_aspace, va, 0, pages, MAP_WRITABLE) }
        .map_err(|_| InitError::Map)?;
    Ok(DeviceBuffer {
        cap: page.cap,
        va,
        pages,
        region: AtomicU64::new(0),
    })
}

/// Acquire one single-page Memory cap from memmgr, charged to the node of
/// `charge_node`, with the region id that gives it back.
fn request_one_page(charge_node: u64, ipc_buf: *mut u64) -> Option<Page>
{
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let grant = unsafe { fs_session::charged::request_page(charge_node, ipc_buf) }.ok()?;
    Some(Page {
        cap: grant.cap,
        region_id: grant.region_id,
    })
}

/// Acquire one Memory cap of `pages` physically contiguous pages from
/// memmgr, with the region id that gives it back.
fn request_pages(memmgr_ep: u64, pages: u64, ipc_buf: *mut u64) -> Option<Page>
{
    let arg = pages | (u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32);
    let req = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, arg)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &req, ipc_buf) }.ok()?;
    let cap = reply.caps().first().copied();
    let region_id = match ipc::memmgr_grant_layout(&reply)
    {
        Some((&[count], &[id])) if count == pages && id != 0 => id,
        _ => 0,
    };
    match (cap, region_id)
    {
        (Some(cap), 1..) => Some(Page { cap, region_id }),
        (Some(cap), 0) =>
        {
            // A grant that is not one cap of `pages` pages with an id cannot
            // be given back by name; drop the cap and treat the request as
            // refused.
            let _ = syscall::cap_delete(cap);
            None
        }
        (None, _) => None,
    }
}

/// Region ids queued for [`release_regions`], sent a full batch at a time
/// from a stack array, so a release under memory pressure allocates nothing.
struct ReleaseBatch
{
    memmgr_ep: u64,
    ids: [u64; RELEASE_BATCH],
    len: usize,
    /// Pages memmgr took back.
    released: usize,
}

impl ReleaseBatch
{
    fn new(memmgr_ep: u64) -> Self
    {
        Self {
            memmgr_ep,
            ids: [0; RELEASE_BATCH],
            len: 0,
            released: 0,
        }
    }

    fn push(&mut self, region_id: u64, ipc_buf: *mut u64)
    {
        if let Some(entry) = self.ids.get_mut(self.len)
        {
            *entry = region_id;
            self.len = self.len.saturating_add(1);
        }
        if self.len == RELEASE_BATCH
        {
            self.flush(ipc_buf);
        }
    }

    fn flush(&mut self, ipc_buf: *mut u64)
    {
        let ids = self.ids.get(..self.len).unwrap_or_default();
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        if !ids.is_empty() && unsafe { release_regions(self.memmgr_ep, ids, ipc_buf) }
        {
            self.released = self.released.saturating_add(ids.len());
        }
        self.len = 0;
    }

    /// Send what is queued; returns how many pages memmgr took back.
    fn finish(mut self, ipc_buf: *mut u64) -> usize
    {
        self.flush(ipc_buf);
        self.released
    }
}
