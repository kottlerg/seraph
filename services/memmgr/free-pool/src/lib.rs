// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/lib.rs

//! Pure bookkeeping logic for memmgr: the metadata arena, the free pool, the
//! deferred list of reclaimed frames not yet pooled, the process index, the
//! per-record grant trees, the budget nodes processes are charged to, the chunk table of each
//! demand region, the commitment bounds of a committed region, the
//! memory-pressure levels, the demand-region interval arithmetic and protection
//! check, the window of pages a demand fault backs, the chunks a `FILL_REGION`
//! request names, the pages of a range in each residency state a
//! `QUERY_RESIDENCY` request counts, and the leaf-table windows memmgr makes a
//! map in.
//!
//! The crate performs no IPC and issues no syscalls. Storage arrives through
//! the [`SlotStore`] and [`WordStore`] traits (mapped pool pages in memmgr, a
//! vector in host tests), and the two kernel operations the pool needs —
//! merging two adjacent Memory caps (`memory_merge`) and splitting one
//! (`memory_split`) — are injected as closures, so memmgr keeps the syscall
//! surface and this logic stays host-testable. The quiescence check that
//! decides whether a reclaimed or donated run may join the pool reads the
//! kernel through the [`RunProbe`] trait. See
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(not(test), no_std)]

pub mod aa;
pub mod arena;
pub mod budget;
pub mod chunk;
pub mod commit;
pub mod compress;
pub mod deferred;
pub mod disk;
pub mod fill;
pub mod index;
pub mod ledger;
pub mod lock;
#[cfg(test)]
mod lock_model;
pub mod pool;
pub mod pressure;
pub mod quiescence;
#[cfg(test)]
mod reserve_model;
pub mod residency;
pub mod short_draw;
pub mod store;
pub mod window;

pub use arena::{
    Arena, ArenaLayout, Attachment, BadgeLink, Commitment, DeferredRun, DiskNode, DiskState,
    FrameDesc, GrantLink, HolderLink, MemObject, NO_REGION_ID, NODE_NULL, Node, NodeHandle,
    NodeIdx, OBJECT_MAX_ATTACHMENTS, OWN_CAP, ProcessCaps, ProcessRecord, RegionIds, RegionNode,
    Revoke, SLOT_CACHE_LEVELS, SLOT_CACHE_MARK, SLOT_CACHE_SLOTS, SLOTS_PER_PAGE, Share, SlotCache,
    SlotStore, ZERO_FRAME_SPAN, ZeroFrame,
};
pub use budget::{
    BudgetCells, BudgetNode, ChargeError, Count, NO_MAX, NodeError, NodeSpec,
    SYSTEM_RESERVE_DIVISOR, growth_floor, reserve_pages, restore_headroom,
};
pub use chunk::{COLD_SWEEPS, ChunkEntry, ChunkError, ChunkState, RECLAIM_IDLE_SWEEPS};
pub use commit::{CommitNeed, PT_DONATION_PAGES, attach_promise};
pub use deferred::{DeferredList, RecheckBudget};
pub use disk::{
    CaptureSource, FaultPath, Posted, Registered, ResidentPath, SlotError, SwapSlots, WANT_WORDS,
    WantList, capture_source, fault_path, pending_from, resident_path,
};
pub use fill::{FILL_CHUNKS, FillPath, fill_path};
pub use index::{BUCKETS_PER_PAGE, ProcessIndex, WordStore, key_of};
pub use ledger::{
    BackError, ClockHand, Commit, Escalate, Finds, GRANT_RUN_SLOTS, GrantCharge, HANDLE_SLOTS,
    Ledger, Membership, NO_LEND_VISITS, NoLendStep, PROCESS_SLOTS, Promotable, RegionError,
    ResizeError, SUB_NODE_SLOTS, SWEEP_SPAN_CHUNKS, SealError, SectionState, Superpages, SwapError,
    Teardown, TeardownBudget, Victim, WindowCuts, region_slots,
};
pub use pool::{
    CACHE_CHUNKS_MAX, CACHE_POOL_SHARE, CacheFill, Fit, FreePool, Grant, GrantEntry,
    MAX_GRANT_RUNS, MAX_NODES, NODE_NONE, NodeOrder, Refill, RefillRuns, SelectError, cache_bound,
    node_class,
};
pub use pressure::{
    PRESSURE_BAND_DIVISOR, PRESSURE_LOW_DIVISOR, PRESSURE_SLICE, PassStep, PressureBits,
    PressureLevel, PressurePass, PressureSignal, PressureState, band, normal_room, pressure_level,
};
pub use quiescence::{RunProbe, quiescent, run_windows};
pub use residency::{RESIDENCY_NODE_READS, RESIDENCY_VISITS, Residency};
pub use short_draw::{SHORT_DRAW_PROTECTED, ShortDraw};

use syscall_abi::{FAULT_ACCESS_EXEC, FAULT_ACCESS_WRITE, MAP_EXECUTABLE, MAP_WRITABLE, PAGE_SIZE};

/// Pages of one demand chunk, the unit of a region's chunk table, aligned to
/// the region's base and clamped to its end. A demand fault backs a window of
/// pages ([`window::fault_span`]): the faulting chunk's hole, or part of it,
/// and whole chunks past it, each with a run of its own. A fault-around tuning
/// value that bounds no capacity: a page outside the window faults again. It
/// is also the unit `SHRINK_REGION` and `DISCARD_RANGE` take, which clients
/// read as `memmgr_labels::DEMAND_CHUNK_BYTES` and memmgr asserts equal.
pub const DEMAND_CHUNK_PAGES: u32 = 16;

/// Bytes of one demand chunk.
pub const CHUNK_BYTES: u64 = DEMAND_CHUNK_PAGES as u64 * PAGE_SIZE;

/// Pages of one superpage window: the 2 MiB span, aligned in its virtual
/// address, that the kernel maps with one large leaf once every page of it
/// is mapped from one physically contiguous run at an address congruent with
/// it (core/kernel/docs/memory-internals.md). The window's chunks are
/// reserved from one such run on its first fault
/// (services/memmgr/docs/memory-pool.md § Superpage windows).
pub const SUPERPAGE_PAGES: u32 = 512;

/// Chunks of one superpage window.
pub const SUPERPAGE_CHUNKS: u32 = SUPERPAGE_PAGES / DEMAND_CHUNK_PAGES;

/// [`SUPERPAGE_CHUNKS`] as the byte a window's record keeps the chunks its
/// run covers in ([`arena::ReserveNode::span`]).
pub const SUPERPAGE_SPAN: u8 = 32;
const _: () = assert!(SUPERPAGE_SPAN as u32 == SUPERPAGE_CHUNKS);

/// Bytes of one superpage window.
pub const SUPERPAGE_BYTES: u64 = SUPERPAGE_PAGES as u64 * PAGE_SIZE;

// Hard size budget: a window record's mask holds one bit per chunk of a
// superpage window.
const _: () = assert!(SUPERPAGE_CHUNKS <= u32::BITS);

/// Superpage windows that hold a reserved chunk at once, at most: the length
/// of the free pool's chain of window records
/// (services/memmgr/docs/memory-pool.md § Superpage windows, Bound). A fault
/// that would open one more first releases the oldest
/// ([`Ledger::window_room`]), and opens none when no window can be released,
/// so a short selection's pass over the chain ([`Ledger::select_releasing`]),
/// a release's ([`Ledger::release_windows`]) and a prune's
/// ([`FreePool::prune_filled`]) each look at this many windows at most under
/// one hold of the ledger lock. A tuning value derived from a hold budget
/// (docs/limits.md § memmgr): a release costs at most
/// `SUPERPAGE_CHUNKS - 1` splits, `SUPERPAGE_CHUNKS` chunk lookups and
/// `SUPERPAGE_CHUNKS / 2` pool inserts, so a pass that releases every window
/// stays within about 20 ms. Past it the oldest window's reservations go back
/// to the pool, its chunks held staying as they are.
pub const RESERVING_WINDOWS_MAX: u64 = 256;

/// Chunks one `UNREGISTER_REGION`, `SHRINK_REGION` or `DISCARD_RANGE` call
/// unmaps and cuts at most (services/memmgr/docs/ipc-interface.md § Labels 9,
/// 13 and 20): one unmap of at most `REGION_SPAN_CHUNKS` x
/// `DEMAND_CHUNK_PAGES` pages, and one quiescence check and one pool insert
/// per run of the chunks cut, at most `DEMAND_CHUNK_PAGES` a chunk, so a
/// call's hold of the ledger lock is bounded whatever the region's size
/// (docs/limits.md § memmgr). A tuning value that bounds no capacity: the
/// caller sends the call again for the rest.
pub const REGION_SPAN_CHUNKS: u64 = 64;

/// Bytes of [`REGION_SPAN_CHUNKS`] chunks.
pub const REGION_SPAN_BYTES: u64 = REGION_SPAN_CHUNKS * CHUNK_BYTES;

/// The length a region of `len` bytes keeps after one span's cut from its
/// top toward `floor`: `floor`, or the lowest chunk multiple that leaves at
/// most [`REGION_SPAN_BYTES`] cut, whichever is greater. Below `len` when
/// `floor` is, and a chunk multiple when `floor` is.
#[must_use]
pub const fn span_top(len: u64, floor: u64) -> u64
{
    let top = len
        .saturating_sub(REGION_SPAN_BYTES)
        .div_ceil(CHUNK_BYTES)
        .saturating_mul(CHUNK_BYTES);
    if top > floor { top } else { floor }
}

/// One free run: a Memory cap memmgr owns, covering `page_count` pages
/// starting at physical address `phys_base`. The page count is `u64`, so a
/// run of any size the kernel can mint is held whole.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FreeRun
{
    pub cap_slot: u64,
    pub page_count: u64,
    pub phys_base: u64,
}

/// One demand-paged anonymous region a process registered via
/// `REGISTER_REGION`. A page fault inside `[va_base, va_base + len)` is backed
/// on demand with `prot`; a fault outside every region is declined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DemandRegion
{
    pub va_base: u64,
    pub len: u64,
    pub prot: u64,
    /// Whether memmgr may evict the region's chunks.
    pub evict: Evict,
}

/// Whether memmgr may evict a demand region's chunks into the compressed store
/// (`services/memmgr/docs/memory-pool.md` § Eviction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evict
{
    /// Its cold chunks are evicted under memory pressure, unless its process
    /// is a reserve node's or the region is a memory-object attachment; a
    /// committed region's chunks only while a swap service has registered swap
    /// slots ([`crate::Ledger::evictable`], [`crate::Ledger::overcommits`];
    /// `services/memmgr/docs/memory-pool.md` § Eviction, Committed pages).
    Allowed,
    /// Registered no-evict: its chunks stay resident.
    Never,
}

/// Whether `region`'s protection grants a fault's `access`, the
/// `FAULT_ACCESS_*` flags of a `FAULT_KIND_VM` message
/// (docs/fault-handling.md § Fault Message): a write needs `MAP_WRITABLE`
/// and an instruction fetch `MAP_EXECUTABLE`, while a read needs nothing, the
/// kernel granting read at every map. A fault the region does not grant is
/// never satisfiable by backing the page, since memmgr maps every chunk with
/// the region's protection.
#[must_use]
pub fn region_grants(region: &DemandRegion, access: u64) -> bool
{
    let write_refused = access & FAULT_ACCESS_WRITE != 0 && region.prot & MAP_WRITABLE == 0;
    let fetch_refused = access & FAULT_ACCESS_EXEC != 0 && region.prot & MAP_EXECUTABLE == 0;
    !write_refused && !fetch_refused
}

/// Whether `[base, base + len)` contains `va` (half-open, saturating at the
/// top of the address space).
#[must_use]
pub fn region_contains(base: u64, len: u64, va: u64) -> bool
{
    va >= base && va < base.saturating_add(len)
}

/// Whether `[a_base, a_base + a_len)` and `[b_base, b_base + b_len)` overlap.
/// Adjacent (touching) ranges are disjoint. Ends saturate at the top of the
/// address space.
#[must_use]
pub fn regions_overlap(a_base: u64, a_len: u64, b_base: u64, b_len: u64) -> bool
{
    a_base < b_base.saturating_add(b_len) && b_base < a_base.saturating_add(a_len)
}

/// Chunks of `region`: its length in [`DEMAND_CHUNK_PAGES`] chunks, the last
/// one counted when the region ends inside it.
#[must_use]
pub const fn chunk_count(region: &DemandRegion) -> u64
{
    region.len.div_ceil(CHUNK_BYTES)
}

/// The index in `region` of the chunk holding `page_base`, which lies in the
/// region: `(page_base - va_base) / chunk bytes`, the index of the chunk's
/// entry in the region's chunk table.
#[must_use]
pub const fn chunk_index(region: &DemandRegion, page_base: u64) -> u64
{
    // page_base >= region.va_base: the caller found the page in the region,
    // and va_base is page-aligned, so the page cannot precede it.
    page_base.saturating_sub(region.va_base) / CHUNK_BYTES
}

/// Whether the chunks of `region` tile its superpage windows: its base lies on
/// a chunk boundary, so each [`SUPERPAGE_BYTES`]-aligned window in it starts a
/// chunk and holds [`SUPERPAGE_CHUNKS`] whole chunks of its own. Only such a
/// region's windows are reserved, cut a fault's span, or count as filled
/// (`services/memmgr/docs/memory-pool.md` § Superpage windows); a region at
/// any other page-aligned base has chunks that straddle its windows.
#[must_use]
pub const fn chunks_tile_windows(region: &DemandRegion) -> bool
{
    region.va_base.is_multiple_of(CHUNK_BYTES)
}

/// The contiguous chunk of `region` that backs a fault at `page_base`: the
/// `DEMAND_CHUNK_PAGES`-aligned window within the region containing the page,
/// clamped to the region end (the last chunk may be shorter). Chunks are
/// fixed and non-overlapping, so each region page belongs to exactly one.
/// Returns `(chunk_base, chunk_pages)` with `chunk_pages ∈ [1, DEMAND_CHUNK_PAGES]`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "chunk_pages is bounded by DEMAND_CHUNK_PAGES (16), so the u64 -> u32 narrowing \
              cannot truncate"
)]
#[must_use]
pub fn chunk_for(region: &DemandRegion, page_base: u64) -> (u64, u32)
{
    let chunk_idx = chunk_index(region, page_base);
    // The region lies within the address space, so its end and the chunk sums stay below
    // `u64::MAX`.
    let chunk_base = region
        .va_base
        .saturating_add(chunk_idx.saturating_mul(CHUNK_BYTES));
    let region_end = region.va_base.saturating_add(region.len);
    let chunk_end = chunk_base.saturating_add(CHUNK_BYTES).min(region_end);
    let chunk_pages = (chunk_end.saturating_sub(chunk_base) / PAGE_SIZE) as u32;
    (chunk_base, chunk_pages)
}

/// The base of the window of `pages` pages a demand fault at `page_base`
/// backs within the unbacked span `[span_start, span_end)`: the span's start
/// when `pages` covers the whole span, else the faulting page, moved down only
/// as far as needed to keep the window inside the span. The window always
/// holds the faulting page. `page_base` lies in the span, and `pages` is at
/// least 1 and at most the span's page count.
#[must_use]
pub fn fault_window(span_start: u64, span_end: u64, page_base: u64, pages: u32) -> u64
{
    let window = u64::from(pages).saturating_mul(PAGE_SIZE);
    page_base
        .min(span_end.saturating_sub(window))
        .max(span_start)
}

/// Pages one leaf page table maps: 512 (2 MiB) under every paging mode of both
/// architectures, the x86-64 page table and the last-level table of RISC-V
/// Sv39, Sv48 and Sv57. A map that stays inside one leaf table needs at most
/// one new page table for each level below the root.
pub const LEAF_TABLE_PAGES: u64 = 512;

/// The windows a map of `pages` pages at the page-aligned address `va` is
/// made in, so that none crosses a leaf page table ([`LEAF_TABLE_PAGES`]):
/// `(first, count)`, the window's first page counted from `va` and its page
/// count, in address order. Each window ends at a leaf-table boundary or at
/// the span's end, so the first starts wherever `va` lies in its table and
/// every later one at a boundary, and together they cover the span once. An
/// empty span has none.
pub fn leaf_windows(va: u64, pages: u64) -> impl Iterator<Item = (u64, u64)>
{
    // Pages of `va`'s leaf table that lie below it.
    let lead = (va / PAGE_SIZE) % LEAF_TABLE_PAGES;
    let mut first: u64 = 0;
    core::iter::from_fn(move || {
        if first >= pages
        {
            return None;
        }
        let into_table = lead.wrapping_add(first) % LEAF_TABLE_PAGES;
        let count = LEAF_TABLE_PAGES
            .saturating_sub(into_table)
            .min(pages.saturating_sub(first));
        let window = (first, count);
        // `count` is at most `pages - first`.
        first = first.saturating_add(count);
        Some(window)
    })
}

/// Replace the value of `cell` by what `f` makes of it, as one
/// compare-and-swap retried while another thread changed the cell in
/// between: `Ok` with the value replaced, or `Err` with the value `f`
/// refused, nothing then changed. The compare-and-swap is the strong one, so
/// a retry follows only another thread's change, never a spurious failure,
/// and a thread alone on the cell makes one attempt. A proof runs one
/// thread: it checks that no attempt fails there and follows no retry, so
/// the loop unrolls once.
pub(crate) fn cas_update(
    cell: &core::sync::atomic::AtomicU64,
    mut f: impl FnMut(u64) -> Option<u64>,
) -> Result<u64, u64>
{
    use core::sync::atomic::Ordering;
    let mut cur = cell.load(Ordering::Relaxed);
    loop
    {
        let Some(next) = f(cur)
        else
        {
            return Err(cur);
        };
        match cell.compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(prev) => return Ok(prev),
            Err(seen) =>
            {
                #[cfg(kani)]
                {
                    kani::assert(false, "a compare-and-swap failed with one thread");
                    kani::assume(false);
                }
                cur = seen;
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // The defect caught: a span step that cuts more than a span, stops
    // above its floor's reach, cuts below its floor, or leaves a top off a
    // chunk, which `SHRINK_REGION` and `UNREGISTER_REGION` would then send
    // to the ledger as a length it refuses, or never finish.
    #[test]
    fn span_top_cuts_at_most_a_span_toward_its_floor()
    {
        for len_pages in 0..=3 * REGION_SPAN_BYTES / PAGE_SIZE + 40
        {
            let len = len_pages * PAGE_SIZE;
            let mut floor = 0;
            while floor <= len
            {
                let top = span_top(len, floor);
                assert!(top >= floor && top <= len, "{len} {floor}");
                assert!(len - top <= REGION_SPAN_BYTES, "{len} {floor}");
                assert_eq!(top % CHUNK_BYTES, 0, "{len} {floor}");
                if floor < len
                {
                    assert!(top < len, "{len} {floor}");
                }
                // A step from a chunk multiple cuts the whole span unless it
                // reaches the floor.
                if len.is_multiple_of(CHUNK_BYTES) && top > floor
                {
                    assert_eq!(len - top, REGION_SPAN_BYTES);
                }
                floor += CHUNK_BYTES;
            }
        }
    }

    #[test]
    fn leaf_windows_tile_a_span_without_crossing_a_leaf_table()
    {
        let table = LEAF_TABLE_PAGES * PAGE_SIZE;
        for lead in [0, 1, 3, LEAF_TABLE_PAGES - 1]
        {
            let va = 64 * table + lead * PAGE_SIZE;
            for pages in [1, 2, 511, 512, 513, 1025, 33_054]
            {
                let windows: Vec<_> = leaf_windows(va, pages).collect();
                let mut next = 0;
                for (i, &(first, count)) in windows.iter().enumerate()
                {
                    assert_eq!(
                        first, next,
                        "lead {lead}, {pages} pages: a gap or an overlap"
                    );
                    assert!(count > 0, "lead {lead}, {pages} pages: an empty window");
                    let start = va / PAGE_SIZE + first;
                    let end = start + count;
                    assert_eq!(
                        start / LEAF_TABLE_PAGES,
                        (end - 1) / LEAF_TABLE_PAGES,
                        "lead {lead}, {pages} pages: window {i} crosses a leaf table"
                    );
                    if i + 1 < windows.len()
                    {
                        assert_eq!(end % LEAF_TABLE_PAGES, 0, "window {i} stops short");
                    }
                    next = first + count;
                }
                assert_eq!(
                    next, pages,
                    "lead {lead}: the windows do not cover the span"
                );
            }
        }
    }

    #[test]
    fn leaf_windows_start_a_new_window_at_each_leaf_table()
    {
        let base = 64 * LEAF_TABLE_PAGES * PAGE_SIZE;
        let aligned: Vec<_> = leaf_windows(base, 1029).collect();
        assert_eq!(aligned, [(0, 512), (512, 512), (1024, 5)]);
        // Three pages before a boundary: the first window ends there.
        let unaligned: Vec<_> = leaf_windows(base + 509 * PAGE_SIZE, 10).collect();
        assert_eq!(unaligned, [(0, 3), (3, 7)]);
        // A span inside one table is one window.
        let inside: Vec<_> = leaf_windows(base + 100 * PAGE_SIZE, 16).collect();
        assert_eq!(inside, [(0, 16)]);
    }

    #[test]
    fn leaf_windows_of_an_empty_span_are_none()
    {
        assert_eq!(leaf_windows(0x4000_0000, 0).count(), 0);
    }

    #[test]
    fn region_grants_refuses_only_an_access_the_protection_lacks()
    {
        use syscall_abi::{FAULT_ACCESS_PRESENT, FAULT_ACCESS_READ, MAP_READ};
        let region = |prot| DemandRegion {
            va_base: 0x1000,
            len: 0x1000,
            prot,
            evict: Evict::Allowed,
        };
        let ro = region(MAP_READ);
        let rw = region(MAP_READ | MAP_WRITABLE);
        let rx = region(MAP_READ | MAP_EXECUTABLE);
        let write = FAULT_ACCESS_WRITE | FAULT_ACCESS_PRESENT;

        assert!(region_grants(&ro, FAULT_ACCESS_READ));
        assert!(!region_grants(&ro, write));
        assert!(!region_grants(&ro, FAULT_ACCESS_EXEC));
        assert!(region_grants(&rw, write));
        assert!(!region_grants(&rw, FAULT_ACCESS_EXEC));
        assert!(region_grants(&rx, FAULT_ACCESS_EXEC));
        assert!(!region_grants(&rx, FAULT_ACCESS_WRITE));
    }

    #[test]
    fn region_contains_is_half_open_at_both_bounds()
    {
        // [0x1000, 0x3000): base included, base+len excluded.
        assert!(region_contains(0x1000, 0x2000, 0x1000));
        assert!(region_contains(0x1000, 0x2000, 0x2FFF));
        assert!(!region_contains(0x1000, 0x2000, 0x3000));
        assert!(!region_contains(0x1000, 0x2000, 0x0FFF));
    }

    #[test]
    fn region_contains_saturates_at_address_space_top()
    {
        // base + len overflows u64; saturating_add pins the end at u64::MAX so a
        // high-address fault inside the region is still claimed.
        assert!(region_contains(u64::MAX - 0x1000, 0x8000, u64::MAX - 1));
    }

    #[test]
    fn regions_overlap_treats_adjacent_ranges_as_disjoint()
    {
        // Back-to-back ranges touch but do not overlap.
        assert!(!regions_overlap(0, 0x1000, 0x1000, 0x1000));
        // One byte of overlap is an overlap.
        assert!(regions_overlap(0, 0x1001, 0x1000, 0x1000));
    }

    #[test]
    fn chunk_for_returns_aligned_window_for_first_chunk()
    {
        let region = DemandRegion {
            va_base: 0x10000,
            len: 0x10_0000,
            prot: 0,
            evict: Evict::Allowed,
        };
        let chunk_bytes = u64::from(DEMAND_CHUNK_PAGES) * PAGE_SIZE;
        // A fault at the region base maps to the first full chunk.
        assert_eq!(chunk_for(&region, 0x10000), (0x10000, DEMAND_CHUNK_PAGES));
        // A page inside the second chunk maps to the second chunk's base, not
        // a window misaligned by dividing by PAGE_SIZE instead of chunk_bytes.
        let (base, _) = chunk_for(&region, 0x10000 + chunk_bytes + PAGE_SIZE);
        assert_eq!(base, 0x10000 + chunk_bytes);
    }

    #[test]
    fn fault_window_backs_the_whole_span_when_the_run_covers_it()
    {
        // A 16-page span backed by 16 pages starts at the span, wherever the
        // fault fell in it.
        for page in [0x10000, 0x15000, 0x1F000]
        {
            assert_eq!(fault_window(0x10000, 0x20000, page, 16), 0x10000);
        }
    }

    #[test]
    fn fault_window_holds_the_faulting_page_inside_the_span()
    {
        let (start, end) = (0x10000, 0x20000);
        // Room above the page: the window starts at it.
        assert_eq!(fault_window(start, end, 0x12000, 4), 0x12000);
        // Near the span's end: the window moves down to end at the span end.
        assert_eq!(fault_window(start, end, 0x1E000, 4), 0x1C000);
        // One page: exactly the faulting page.
        for page in [0x10000, 0x17000, 0x1F000]
        {
            assert_eq!(fault_window(start, end, page, 1), page);
        }
        // Every window holds the page and stays in the span.
        for pages in 1..=16u32
        {
            for i in 0..16u64
            {
                let page = start + i * PAGE_SIZE;
                let base = fault_window(start, end, page, pages);
                let w_end = base + u64::from(pages) * PAGE_SIZE;
                assert!(base >= start && w_end <= end, "{pages} pages at {page:#x}");
                assert!(base <= page && page < w_end, "{pages} pages at {page:#x}");
            }
        }
    }

    #[test]
    fn chunk_count_counts_a_last_chunk_the_region_ends_inside()
    {
        let region = |pages| DemandRegion {
            va_base: 0x10000,
            len: pages * PAGE_SIZE,
            prot: 0,
            evict: Evict::Allowed,
        };
        assert_eq!(chunk_count(&region(0)), 0);
        assert_eq!(chunk_count(&region(1)), 1);
        assert_eq!(chunk_count(&region(16)), 1);
        assert_eq!(chunk_count(&region(17)), 2);
    }

    #[test]
    fn chunk_for_clamps_final_chunk_to_region_end()
    {
        // Region shorter than one chunk: the only chunk is clamped to its length.
        let region = DemandRegion {
            va_base: 0x10000,
            len: 5 * PAGE_SIZE,
            prot: 0,
            evict: Evict::Allowed,
        };
        assert_eq!(chunk_for(&region, 0x10000), (0x10000, 5));
    }
}
