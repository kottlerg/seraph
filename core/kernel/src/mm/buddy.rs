// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/buddy.rs

//! Buddy allocator for physical frames.
//!
//! Manages physical memory as power-of-two blocks (orders `0..=MAX_ORDER`).
//!
//! # Design
//!
//! Free-block links are intrusive: each free block's first bytes hold a
//! [`FreeHeader`] naming the next free block of the same order, reached
//! through a [`PhysWindow`] (the direct physical map in the kernel). No
//! metadata lives outside the free pages, so no RAM size exhausts the
//! allocator; see core/kernel/docs/memory-internals.md § Data Structures.
//!
//! # Initial state
//!
//! `BuddyAllocator::new()` returns an all-zero struct, so a
//! `static mut BuddyAllocator = BuddyAllocator::new()` is placed in `.bss`.
//! The allocator is populated by [`add_region`][BuddyAllocator::add_region]
//! once the direct map is live (core/kernel/docs/initialization.md § Phase 3);
//! an [`alloc`][BuddyAllocator::alloc] before the first `add_region` is a
//! boot-order defect and halts the kernel.
//!
//! # Post-handoff sealing
//!
//! Phase 7 drains every page into userspace Memory caps
//! ([`drain_coalesced`][BuddyAllocator::drain_coalesced]) and then
//! [`seal`][BuddyAllocator::seal]s the allocator; a post-seal
//! [`free_range`][BuddyAllocator::free_range] trips a `debug_assert`. The
//! ownership rule is specified in docs/userspace-memory-model.md § Ownership
//! Boundaries.

use core::marker::PhantomData;

/// Size of a single physical page in bytes.
pub const PAGE_SIZE: usize = 4096;

/// [`PAGE_SIZE`] as a `u64`, a constant divisor for physical byte counts.
const PAGE_BYTES: u64 = PAGE_SIZE as u64;

/// Maximum allocation order. Order N spans 2^N pages (4 KiB..8 MiB). Its
/// sizing envelope is specified in core/kernel/docs/memory-internals.md
/// § Data Structures.
pub const MAX_ORDER: usize = 11;

/// Number of order levels (0 through `MAX_ORDER` inclusive).
const ORDER_COUNT: usize = MAX_ORDER + 1;

/// End-of-list marker. Physical frame 0 is never a buddy block (see
/// [`BuddyAllocator::add_region`]), so address 0 cannot name a free block.
const NONE: u64 = 0;

/// Bins of the drain's bottom-up list merge sort: bin `i` holds a sorted run
/// of `2^i` blocks, so 64 bins sort any count of blocks a `u64` can number.
const SORT_BINS: usize = 64;

/// Call `f(base, size)` for each piece of the extent `[base, base + len)`
/// cut at every boundary `cut` names inside it, in address order: `cut(addr)`
/// gives the first boundary above `addr`, and one at or below `addr` or at or
/// past the extent's end cuts nothing, so every call advances. The pieces
/// cover the extent exactly.
fn for_each_piece(
    base: u64,
    len: u64,
    cut: &impl Fn(u64) -> Option<u64>,
    mut f: impl FnMut(u64, u64),
)
{
    // An extent of free blocks ends at an address, so it does not wrap.
    let end = base.saturating_add(len);
    let mut at = base;
    while at < end
    {
        let next = cut(at).filter(|&b| b > at && b < end).unwrap_or(end);
        f(at, next.saturating_sub(at));
        at = next;
    }
}

/// Link record written into the first bytes of every free block.
#[repr(C)]
pub struct FreeHeader
{
    /// Physical address of the next free block on the same list, or 0.
    next: u64,
    /// Order of the block this header heads.
    order: u64,
}

/// Access to the memory of free blocks.
///
/// # Safety
///
/// For every physical address `phys` of a block the allocator holds as free,
/// [`header`][Self::header] MUST return a pointer, aligned for
/// [`FreeHeader`], through which the block's first `size_of::<FreeHeader>()`
/// bytes are readable and writable and which no other code accesses while the
/// block is free.
pub unsafe trait PhysWindow
{
    /// Pointer to the header slot of the free block at `phys`.
    fn header(phys: u64) -> *mut FreeHeader;
}

/// The kernel's window: the direct physical map, live from Phase 3.
pub struct DirectMap;

// SAFETY: the direct map covers all RAM from Phase 3 on but the kernel-stack
// guard pages, none of them a free block (core/kernel/docs/initialization.md
// § Phase 3; `mm::stack_guard`), the allocator is populated
// only after it is live, and a free block is page-aligned RAM that only the
// allocator accesses (the `add_region` and `free` contracts).
unsafe impl PhysWindow for DirectMap
{
    fn header(phys: u64) -> *mut FreeHeader
    {
        crate::mm::paging::phys_to_virt(phys) as *mut FreeHeader
    }
}

/// The drain's extents outnumbered the caller's capacity.
#[derive(Debug, PartialEq, Eq)]
pub struct DrainOverflow
{
    /// Coalesced extents the free blocks formed.
    pub extents: usize,
}

/// Physical buddy allocator.
///
/// Tracks free frames with per-order singly-linked lists threaded through the
/// free blocks themselves. The struct is all-zero-constructible
/// (`BuddyAllocator::new()`) and safe to store as a `static mut` in the kernel
/// BSS.
pub struct BuddyAllocator<W: PhysWindow = DirectMap>
{
    /// Head block address for each order's free list (0 = empty list).
    free_lists: [u64; ORDER_COUNT],
    /// Total number of free 4 KiB pages across all orders.
    free_pages: usize,
    /// Total number of 4 KiB pages added via `add_region` or
    /// `register_owned_range`. Fixed at boot.
    total_pages: usize,
    /// Set by the first [`add_region`][Self::add_region]; an
    /// [`alloc`][Self::alloc] before it halts the boot.
    populated: bool,
    /// Set by [`seal`][Self::seal] after the Phase-7 drain
    /// (docs/userspace-memory-model.md § Ownership Boundaries).
    /// [`free_range`][Self::free_range] trips on a post-seal free.
    ///
    /// Read only by the `free_range` `debug_assert`, so it is write-only in a
    /// release build (the tripwire is debug-only by design — a misaccounted
    /// page must not brick a release boot; CI's debug matrix enforces it).
    sealed: bool,
    /// The window through which free-block headers are reached.
    window: PhantomData<W>,
}

impl<W: PhysWindow> BuddyAllocator<W>
{
    /// Create an empty allocator with no usable memory.
    ///
    /// All fields are zero, making this suitable for `static mut` BSS
    /// placement. Call [`add_region`][Self::add_region] to populate it.
    pub const fn new() -> Self
    {
        Self {
            free_lists: [NONE; ORDER_COUNT],
            free_pages: 0,
            total_pages: 0,
            populated: false,
            sealed: false,
            window: PhantomData,
        }
    }

    /// Add a contiguous physical region `[start, end)` to the allocator.
    ///
    /// `start` and `end` must be [`PAGE_SIZE`]-aligned. The region is split
    /// into maximally-sized aligned buddy blocks and inserted into free lists;
    /// each block's header is written into its first bytes.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that:
    /// - The region is valid, usable physical RAM not occupied by any live data,
    ///   reachable through `W` (in the kernel, the direct map is live).
    /// - No other code will access the region until frames are allocated from it.
    pub unsafe fn add_region(&mut self, start: u64, end: u64)
    {
        debug_assert!(
            start.is_multiple_of(PAGE_SIZE as u64),
            "start not page-aligned"
        );
        debug_assert!(end.is_multiple_of(PAGE_SIZE as u64), "end not page-aligned");

        self.populated = true;

        // Reserve physical frame 0, the page-table and CSpace pool empty-list
        // sentinel and this allocator's own end-of-list marker; see
        // docs/memory-model.md § Buddy Allocator.
        let start = start.max(PAGE_SIZE as u64);

        let Some(bytes) = end.checked_sub(start).filter(|&bytes| bytes != 0)
        else
        {
            return;
        };

        // Track the running total of installed pages this allocator manages:
        // pages of the address space, far below the saturation point.
        self.total_pages = self
            .total_pages
            .saturating_add((bytes / PAGE_BYTES) as usize);

        // SAFETY: the caller's region is free RAM reachable through W and
        // accessed by nothing else.
        unsafe { self.push_span(start, end) };
    }

    /// Insert the page-aligned span `[start, end)` into the free lists as
    /// maximally-sized, naturally aligned blocks, leaving `total_pages` as is.
    ///
    /// # Safety
    ///
    /// The span is free RAM the allocator owns (added by `add_region`, or
    /// returned unused by an allocation), reachable through `W`.
    unsafe fn push_span(&mut self, start: u64, end: u64)
    {
        let mut cursor = start;
        while let Some(remaining) = end.checked_sub(cursor).filter(|&bytes| bytes != 0)
        {
            let remaining_pages = (remaining / PAGE_BYTES) as usize;
            // Greedily pick the largest order that fits and is naturally aligned.
            let order = (0..=MAX_ORDER)
                .rev()
                .find(|&o| {
                    (1usize << o) <= remaining_pages
                        && cursor.is_multiple_of((PAGE_SIZE << o) as u64)
                })
                .unwrap_or(0);

            // SAFETY: the block lies in the caller's span (this function's
            // contract).
            unsafe { self.push_block(order, cursor) };
            // The block ends at or before `end`; a saturated cursor would end
            // the walk.
            cursor = cursor.saturating_add((PAGE_SIZE << order) as u64);
        }
    }

    /// Allocate a block of `2^order` pages.
    ///
    /// Returns the physical base address, or `None` if no block is available.
    /// Only blocks on a free list carry a header (a merge clears the header of
    /// every buddy it absorbs), and the returned block's own header bytes (its
    /// first 16) are zeroed, so no free-list link survives into an allocated
    /// block; the rest of the block keeps whatever it held.
    ///
    /// An allocation before the first [`add_region`][Self::add_region] halts
    /// the kernel (host test builds return `None`): it is a boot-order defect,
    /// not an out-of-memory condition.
    pub fn alloc(&mut self, order: usize) -> Option<u64>
    {
        if !self.populated
        {
            #[cfg(not(test))]
            crate::fatal("buddy: allocation before the allocator is populated");
            #[cfg(test)]
            return None;
        }
        if order > MAX_ORDER
        {
            return None;
        }

        // Find the smallest available order >= requested.
        let (source_order, _) = self
            .free_lists
            .iter()
            .enumerate()
            .skip(order)
            .find(|&(_, &head)| head != NONE)?;

        let block = self.pop_block(source_order)?;

        // Split the oversized block down to the requested order, pushing each
        // upper half onto the free list for its respective order.
        for current_order in (order..source_order).rev()
        {
            // The upper half lies inside the popped block, so its address
            // does not wrap.
            let buddy_addr = block.wrapping_add((PAGE_SIZE << current_order) as u64);
            // SAFETY: the upper half of a block popped from a free list is
            // free RAM the allocator owns.
            unsafe { self.push_block(current_order, buddy_addr) };
        }

        // SAFETY: `block` was free until the pop above, so W reaches its
        // header slot and nothing else accesses it yet.
        unsafe { W::header(block).write(FreeHeader { next: 0, order: 0 }) };
        Some(block)
    }

    /// Allocate `pages` physically contiguous pages, which may exceed one
    /// `2^MAX_ORDER` block.
    ///
    /// A request that fits one block is served by [`alloc`][Self::alloc] at the
    /// smallest covering order. A larger one takes a run of address-adjacent
    /// `MAX_ORDER` blocks, found by sorting that order's free list, and returns
    /// the run's unused tail to the free lists, so it costs exactly `pages`.
    /// The first page's header bytes are zeroed, as `alloc` zeroes them; the
    /// run's other blocks keep their stale headers, which the caller
    /// overwrites. Boot-time use: the sort is linear-logarithmic in the number
    /// of free `MAX_ORDER` blocks.
    ///
    /// Returns `None` when `pages` is zero or no free run is long enough.
    pub fn alloc_contiguous(&mut self, pages: usize) -> Option<u64>
    {
        let max_pages = 1usize << MAX_ORDER;
        if pages == 0
        {
            return None;
        }
        if pages <= max_pages || !self.populated
        {
            return self.alloc(pages.next_power_of_two().trailing_zeros() as usize);
        }
        let blocks = pages.div_ceil(max_pages) as u64;
        let block_bytes = (PAGE_SIZE << MAX_ORDER) as u64;

        let sorted = self.sort_orders(MAX_ORDER, MAX_ORDER);
        // The run and its end; `find_run` finds only address-adjacent blocks,
        // so the end is an address.
        let run = Self::find_run(sorted, blocks, block_bytes).and_then(|base| {
            let end = blocks
                .checked_mul(block_bytes)
                .and_then(|bytes| base.checked_add(bytes))?;
            Some((base, end))
        });
        let (run_lo, run_hi) = run.unwrap_or((NONE, NONE));

        // Re-list every block outside the run.
        let mut cursor = sorted;
        while cursor != NONE
        {
            // SAFETY: `cursor` is a free block on the sorted chain; its link is
            // read before `push_block` rewrites it.
            let next = unsafe { (*W::header(cursor)).next };
            if cursor < run_lo || cursor >= run_hi
            {
                // SAFETY: a free MAX_ORDER block taken off its list by the sort.
                unsafe { self.push_block(MAX_ORDER, cursor) };
            }
            cursor = next;
        }

        let (base, run_hi) = run?;
        // The run holds `pages`, so the tail starts inside it.
        let tail = (pages as u64)
            .checked_mul(PAGE_SIZE as u64)
            .and_then(|bytes| base.checked_add(bytes))
            .unwrap_or(run_hi);
        // SAFETY: the run's tail past `pages` is free RAM taken off the free
        // list above; nothing else references it.
        unsafe { self.push_span(tail, run_hi) };
        // SAFETY: `base` was free until taken off the list; the caller now owns it.
        unsafe { W::header(base).write(FreeHeader { next: 0, order: 0 }) };
        Some(base)
    }

    /// The lowest base of `blocks` address-adjacent blocks of `block_bytes`
    /// on the address-sorted chain at `head`, read without modifying it.
    fn find_run(head: u64, blocks: u64, block_bytes: u64) -> Option<u64>
    {
        let mut base = NONE;
        let mut len = 0u64;
        // The end of the run so far: the address its next block must have.
        let mut run_end = NONE;
        let mut cursor = head;
        while cursor != NONE
        {
            if len == 0 || cursor != run_end
            {
                base = cursor;
                len = 0;
            }
            // At most `blocks`: the run is returned on reaching it.
            len = len.saturating_add(1);
            if len == blocks
            {
                return Some(base);
            }
            // A block that ends at the end of the address space has no
            // successor; NONE matches no block.
            run_end = cursor.checked_add(block_bytes).unwrap_or(NONE);
            // SAFETY: `cursor` is a free block on the sorted chain.
            cursor = unsafe { (*W::header(cursor)).next };
        }
        None
    }

    /// Free a block of `2^order` pages at the given physical address.
    ///
    /// Merges with the buddy block if it is also free, coalescing upward as
    /// far as possible (up to `MAX_ORDER`).
    ///
    /// # Safety
    ///
    /// The caller must guarantee that:
    /// - Every page of the `2^order` block at `addr` was allocated from this
    ///   buddy (by [`alloc`][Self::alloc], alone or as part of a larger such
    ///   block) and none of it is on a free list.
    /// - The block is no longer accessed by any code.
    /// - `addr` is [`PAGE_SIZE`]-aligned.
    pub unsafe fn free(&mut self, addr: u64, order: usize)
    {
        debug_assert!(order <= MAX_ORDER);
        debug_assert!(addr.is_multiple_of(PAGE_SIZE as u64));

        let mut current_addr = addr;
        let mut current_order = order;

        // Coalesce with the buddy as far as possible.
        while current_order < MAX_ORDER
        {
            let buddy = current_addr ^ ((PAGE_SIZE as u64) << current_order);
            if self.remove_block(current_order, buddy)
            {
                // Merge: the coalesced block begins at the lower address.
                current_addr = current_addr.min(buddy);
                // Below MAX_ORDER here, so the order stays within it.
                current_order = current_order.saturating_add(1);
            }
            else
            {
                break;
            }
        }

        // SAFETY: the merged block is the caller's freed block plus buddies
        // just unlinked from free lists, all free RAM the allocator owns.
        unsafe { self.push_block(current_order, current_addr) };
    }

    /// Total number of free 4 KiB pages in the allocator.
    pub fn free_page_count(&self) -> usize
    {
        self.free_pages
    }

    /// Seal the allocator after the Phase-7 drain.
    ///
    /// Subsequent [`free_range`][Self::free_range] calls trip a `debug_assert`;
    /// the post-handoff ownership rule is in docs/userspace-memory-model.md
    /// § Ownership Boundaries. Called once, at the end of the drain, while the
    /// free list is empty.
    pub fn seal(&mut self)
    {
        self.sealed = true;
    }

    /// Register `size_bytes / PAGE_SIZE` pages as managed but not currently
    /// free.
    ///
    /// Used at boot for owned regions whose pages live outside the free list —
    /// boot-module, init-segment, and reclaim Memory caps minted with
    /// `owns_memory = true` — so `total_pages` records every page the boot
    /// ledger accounts. These caps route to memmgr and are not returned after
    /// the seal (docs/userspace-memory-model.md § Ownership Boundaries).
    ///
    /// # Safety
    ///
    /// Callers must ensure these pages are NOT also added via
    /// [`add_region`][Self::add_region]; double-counting `total_pages`
    /// would inflate the ratio incorrectly. `base` and `size_bytes` must
    /// be `PAGE_SIZE`-aligned.
    pub unsafe fn register_owned_range(&mut self, base: u64, size_bytes: u64)
    {
        debug_assert!(base.is_multiple_of(PAGE_SIZE as u64));
        debug_assert!(size_bytes.is_multiple_of(PAGE_SIZE as u64));
        let _ = base;
        // Pages of the address space, far below the saturation point.
        self.total_pages = self
            .total_pages
            .saturating_add((size_bytes / PAGE_BYTES) as usize);
    }

    /// Free a range `[base, base + size_bytes)` into the buddy as order-0
    /// pages, one per iteration. Adjacent buddies merge inside `free`, so
    /// the range re-coalesces into the largest naturally-aligned blocks
    /// available once all pages are returned.
    ///
    /// Used by [`MemoryObject`](crate::cap::object::MemoryObject) teardown to
    /// return an entire cap-backed region (which need not be a single
    /// power-of-two block after `memory_split`) in one call. Before the
    /// Phase-7 [`seal`][Self::seal] this balances the boot-time ledger; after
    /// it, see the post-seal `debug_assert` below.
    ///
    /// # Safety
    ///
    /// Every 4 KiB page in `[base, base + size_bytes)` must have been
    /// previously allocated from this buddy (directly or via a `memory_split`
    /// sub-region) and must not be accessed by any code during or after
    /// this call. `base` and `size_bytes` must be `PAGE_SIZE`-aligned.
    pub unsafe fn free_range(&mut self, base: u64, size_bytes: u64)
    {
        debug_assert!(base.is_multiple_of(PAGE_SIZE as u64));
        debug_assert!(size_bytes.is_multiple_of(PAGE_SIZE as u64));
        // The sole runtime caller is `cap::object::free_object`'s Memory arm, reached
        // only for an `owns_memory` cap at its last reference. Post-seal this path
        // is unreachable on a correct system (docs/userspace-memory-model.md
        // § Ownership Boundaries); a trip here is a leak into the sealed buddy.
        debug_assert!(
            !self.sealed,
            "post-handoff buddy free — owns_memory cap destroyed after handoff (accounting violation)"
        );

        // The range is RAM (contract), so it ends inside the address space.
        for addr in (base..base.saturating_add(size_bytes)).step_by(PAGE_SIZE)
        {
            // SAFETY: caller's contract — each page was previously allocated
            // and is no longer accessed.
            unsafe { self.free(addr, 0) };
        }
    }

    /// Total number of 4 KiB pages added via [`add_region`][Self::add_region] or
    /// [`register_owned_range`][Self::register_owned_range]. Fixed after boot.
    pub fn total_page_count(&self) -> usize
    {
        self.total_pages
    }

    /// Drain every free block, handing the free memory to `emit` as
    /// address-sorted, maximally coalesced extents, each cut at every boundary
    /// `cut` names inside it: `emit(index, base, size_bytes)` for each index
    /// below `capacity`. `cut(addr)` gives the first boundary above `addr`,
    /// or `None`; Phase 7 passes the NUMA range boundaries
    /// (`crate::numa::next_boundary`), page-aligned, so no extent spans two
    /// nodes ([`for_each_piece`]).
    ///
    /// Returns the number of extents emitted. Every free page leaves the
    /// allocator whatever the outcome. When the extents outnumber `capacity`,
    /// the first `capacity` are emitted and `Err` carries the full extent
    /// count, so the caller can report both.
    ///
    /// The extents still hold the drained blocks' headers in their first
    /// bytes; the caller zeroes each extent before exposing it
    /// (core/kernel/docs/cross-boundary-disclosure.md § Kernel state in
    /// donated memory). Called once during Phase 7, emptying the buddy
    /// (core/kernel/docs/initialization.md § Phase 7: Capability System).
    ///
    /// # Errors
    ///
    /// [`DrainOverflow`] when the extents outnumber `capacity`.
    pub fn drain_coalesced(
        &mut self,
        capacity: usize,
        cut: impl Fn(u64) -> Option<u64>,
        mut emit: impl FnMut(usize, u64, u64),
    ) -> Result<usize, DrainOverflow>
    {
        let sorted = self.drain_sorted();

        let mut extents = 0usize;
        let mut flush = |base: u64, len: u64| {
            for_each_piece(base, len, &cut, |at, size| {
                if extents < capacity
                {
                    emit(extents, at, size);
                }
                // At most the free pages' count.
                extents = extents.saturating_add(1);
            });
        };
        let mut current: Option<(u64, u64)> = None;
        let mut cursor = sorted;
        while cursor != NONE
        {
            // SAFETY: `cursor` heads a drained block on the sorted chain; its
            // memory has not been released to anyone yet.
            let header = unsafe { W::header(cursor).read() };
            let size = (PAGE_SIZE as u64) << header.order;
            current = match current
            {
                // The extent ends at the block's end, an address, so its
                // length does not saturate.
                Some((base, len)) if base.checked_add(len) == Some(cursor) =>
                {
                    Some((base, len.saturating_add(size)))
                }
                Some((base, len)) =>
                {
                    flush(base, len);
                    Some((cursor, size))
                }
                None => Some((cursor, size)),
            };
            cursor = header.next;
        }
        if let Some((base, len)) = current
        {
            flush(base, len);
        }

        if extents > capacity
        {
            return Err(DrainOverflow { extents });
        }
        Ok(extents)
    }

    /// Number of extents [`drain_coalesced`][Self::drain_coalesced] would emit
    /// now with the same `cut`, leaving every free block free: the blocks are
    /// sorted by address as the drain sorts them, the maximal runs cut and
    /// counted, and each block pushed back onto the free list of its order,
    /// so the same blocks stay free at the same orders and the free page
    /// count is unchanged.
    ///
    /// Phase 7 sizes the `InitInfo` descriptor array from this count before
    /// it reserves the array and drains the remainder into it.
    pub fn coalesced_extent_count(&mut self, cut: impl Fn(u64) -> Option<u64>) -> usize
    {
        let mut cursor = self.drain_sorted();
        let mut extents = 0usize;
        let mut count = |base: u64, len: u64| {
            // At most the free pages' count.
            for_each_piece(base, len, &cut, |_, _| extents = extents.saturating_add(1));
        };
        let mut current: Option<(u64, u64)> = None;
        while cursor != NONE
        {
            // SAFETY: `cursor` heads a drained block on the sorted chain; its
            // memory has not been released to anyone.
            let header = unsafe { W::header(cursor).read() };
            let size = (PAGE_SIZE as u64) << header.order;
            current = match current
            {
                // As in the drain: the run ends at the block's start.
                Some((base, len)) if base.checked_add(len) == Some(cursor) =>
                {
                    Some((base, len.saturating_add(size)))
                }
                Some((base, len)) =>
                {
                    count(base, len);
                    Some((cursor, size))
                }
                None => Some((cursor, size)),
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a header's order is at most MAX_ORDER"
            )]
            // SAFETY: the block left its free list in `drain_sorted` and the
            // allocator still owns it; its header was read above, so
            // rewriting it loses nothing.
            unsafe {
                self.push_block(header.order as usize, cursor);
            }
            cursor = header.next;
        }
        if let Some((base, len)) = current
        {
            count(base, len);
        }
        extents
    }

    // ── Free list operations ─────────────────────────────────────────────────

    /// Push a free block address onto the head of the free list for `order`,
    /// writing its header.
    ///
    /// # Safety
    ///
    /// `addr` is a free block of `2^order` pages that the allocator owns and
    /// `W` reaches. `order` is at most [`MAX_ORDER`]; a block of a larger
    /// order, which has no list, is left off every list.
    unsafe fn push_block(&mut self, order: usize, addr: u64)
    {
        debug_assert!(order <= MAX_ORDER, "push_block: order past MAX_ORDER");
        let Some(head) = self.free_lists.get_mut(order)
        else
        {
            return;
        };
        // SAFETY: caller's contract.
        unsafe {
            W::header(addr).write(FreeHeader {
                next: *head,
                order: order as u64,
            });
        }
        *head = addr;
        // Pages of the address space, far below the saturation point.
        self.free_pages = self.free_pages.saturating_add(1 << order);
    }

    /// Pop the head block from the free list for `order`. Returns `None` if
    /// empty, or if `order` names no list.
    fn pop_block(&mut self, order: usize) -> Option<u64>
    {
        let head = self.free_lists.get_mut(order)?;
        let addr = *head;
        if addr == NONE
        {
            return None;
        }
        // SAFETY: `addr` heads a free list, so it is a free block whose header
        // `push_block` wrote and W reaches.
        *head = unsafe { (*W::header(addr)).next };
        // `push_block` counted the block's pages, so the count does not
        // saturate.
        self.free_pages = self.free_pages.saturating_sub(1 << order);
        Some(addr)
    }

    /// Remove a specific block address from the free list for `order`.
    ///
    /// Returns `true` if found and removed, with its header cleared. O(n) in
    /// list length; acceptable at boot time. Reads only the headers of blocks
    /// on the list, never the target unless it is on the list, since it may be
    /// allocated. `false` when `order` names no list.
    fn remove_block(&mut self, order: usize, target: u64) -> bool
    {
        let Some(head) = self.free_lists.get_mut(order)
        else
        {
            return false;
        };
        // `prev` is the block whose header links to `cur`
        // (NONE means `free_lists[order]` itself points to `cur`).
        let mut prev = NONE;
        let mut cur = *head;

        while cur != NONE
        {
            // SAFETY: `cur` is on a free list, so its header is live.
            let next = unsafe { (*W::header(cur)).next };
            if cur == target
            {
                if prev == NONE
                {
                    *head = next;
                }
                else
                {
                    // SAFETY: `prev` is on the same free list.
                    unsafe { (*W::header(prev)).next = next };
                }
                // The block is absorbed into a merged block whose header sits
                // at the merged base; clearing this one keeps the rule that
                // only blocks on a free list carry a header.
                // SAFETY: `cur` was free until the unlink above; the caller
                // owns it as part of the block being merged.
                unsafe { W::header(cur).write(FreeHeader { next: 0, order: 0 }) };
                // `push_block` counted the block's pages, so the count does
                // not saturate.
                self.free_pages = self.free_pages.saturating_sub(1 << order);
                return true;
            }
            prev = cur;
            cur = next;
        }

        false
    }

    /// Empty every free list into one chain sorted by address and return its
    /// head. Each block's header keeps its order; `free_pages` drops to 0.
    ///
    /// A bottom-up merge sort over the intrusive links: no buffer, and a
    /// stack of [`SORT_BINS`] list heads.
    fn drain_sorted(&mut self) -> u64
    {
        self.sort_orders(0, MAX_ORDER)
    }

    /// Empty the free lists of orders `lo..=hi` into one chain sorted by
    /// address and return its head; each block's header keeps its order.
    fn sort_orders(&mut self, lo: usize, hi: usize) -> u64
    {
        let mut bins = [NONE; SORT_BINS];
        for order in lo..=hi
        {
            while let Some(block) = self.pop_block(order)
            {
                // SAFETY: `block` was just popped; the drain owns its header.
                unsafe { (*W::header(block)).next = NONE };
                let mut carry = block;
                for bin in &mut bins
                {
                    if *bin == NONE
                    {
                        *bin = carry;
                        carry = NONE;
                        break;
                    }
                    carry = Self::merge(*bin, carry);
                    *bin = NONE;
                }
                debug_assert!(carry == NONE, "drain sort bins exhausted");
            }
        }
        bins.iter().fold(NONE, |acc, &bin| Self::merge(bin, acc))
    }

    /// Merge two address-sorted chains of drained blocks into one.
    fn merge(mut a: u64, mut b: u64) -> u64
    {
        let mut head = NONE;
        let mut tail = NONE;
        while a != NONE && b != NONE
        {
            let take = if a < b { &mut a } else { &mut b };
            let block = *take;
            // SAFETY: `block` is a drained block on one of the two chains.
            *take = unsafe { (*W::header(block)).next };
            Self::link(&mut head, tail, block);
            tail = block;
        }
        Self::link(&mut head, tail, if a == NONE { b } else { a });
        head
    }

    /// Append `block` (possibly a chain, possibly empty) after `tail`, or make
    /// it the chain's `head` when the chain is empty.
    fn link(head: &mut u64, tail: u64, block: u64)
    {
        if tail == NONE
        {
            *head = block;
        }
        else
        {
            // SAFETY: `tail` is a drained block on the chain being built.
            unsafe { (*W::header(tail)).next = block };
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    std::thread_local! {
        /// Backing for the header slots of synthetic physical addresses.
        static HEADERS: RefCell<HashMap<u64, Box<FreeHeader>>> = RefCell::new(HashMap::new());
    }

    /// A window that backs only the header slot of each address it is asked
    /// for, so tests can manage terabytes of synthetic physical memory.
    struct SparseWindow;

    // SAFETY: each address maps to its own boxed header that lives in the
    // thread-local map for the rest of the test thread; nothing else uses it.
    unsafe impl PhysWindow for SparseWindow
    {
        fn header(phys: u64) -> *mut FreeHeader
        {
            HEADERS.with(|map| {
                let mut map = map.borrow_mut();
                let slot = map
                    .entry(phys)
                    .or_insert_with(|| Box::new(FreeHeader { next: 0, order: 0 }));
                core::ptr::from_mut::<FreeHeader>(slot.as_mut())
            })
        }
    }

    type Alloc = BuddyAllocator<SparseWindow>;

    /// Base of the synthetic test regions: 1 GiB, aligned to every order.
    const BASE: u64 = 1 << 30;

    fn pages(n: u64) -> u64
    {
        n * PAGE_SIZE as u64
    }

    /// An allocator holding the single region `[BASE, BASE + pages(n))`.
    fn with_region(n: u64) -> Alloc
    {
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot; nothing else uses them.
        unsafe { alloc.add_region(BASE, BASE + pages(n)) };
        alloc
    }

    #[test]
    fn alloc_before_population_is_refused()
    {
        let mut alloc = Alloc::new();
        assert_eq!(alloc.alloc(0), None);
        assert_eq!(alloc.free_page_count(), 0);
    }

    #[test]
    fn add_region_counts_every_page()
    {
        // 3 pages pack as an order-1 and an order-0 block.
        let alloc = with_region(3);
        assert_eq!(alloc.free_page_count(), 3);
        assert_eq!(alloc.total_page_count(), 3);
    }

    #[test]
    fn add_region_based_at_zero_excludes_frame_zero()
    {
        // Frame 0 is the PT/CSpace pool empty sentinel and the free lists'
        // end marker, so the buddy never manages it.
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(0, pages(8)) };
        assert_eq!(alloc.free_page_count(), 7);
        assert_eq!(alloc.total_page_count(), 7);
        for _ in 0..7
        {
            assert_ne!(alloc.alloc(0), Some(0));
        }
        assert_eq!(alloc.alloc(0), None);
    }

    #[test]
    fn add_region_single_zero_page_adds_nothing()
    {
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(0, pages(1)) };
        assert_eq!(alloc.free_page_count(), 0);
        assert_eq!(alloc.total_page_count(), 0);
    }

    #[test]
    fn alloc_returns_none_when_exhausted()
    {
        let mut alloc = with_region(1);
        assert_eq!(alloc.alloc(0), Some(BASE));
        assert_eq!(alloc.alloc(0), None);
    }

    #[test]
    fn alloc_order_too_large_returns_none()
    {
        let mut alloc = with_region(1 << MAX_ORDER);
        assert_eq!(alloc.alloc(MAX_ORDER + 1), None);
    }

    // Defect caught: a list operation that indexes past the free lists for an
    // order no list has, instead of finding nothing there.
    #[test]
    fn an_order_past_max_order_has_no_list()
    {
        let mut alloc = with_region(1 << MAX_ORDER);
        assert_eq!(alloc.pop_block(MAX_ORDER + 1), None);
        assert!(!alloc.remove_block(MAX_ORDER + 1, BASE));
        assert_eq!(alloc.free_page_count(), 1 << MAX_ORDER);
    }

    #[test]
    fn alloc_splits_a_larger_block_into_aligned_halves()
    {
        // 8 pages pack as one order-3 block; an order-1 request splits it.
        let mut alloc = with_region(8);
        let block = alloc.alloc(1).expect("order-1 alloc");
        assert_eq!(block % pages(2), 0);
        assert_eq!(alloc.free_page_count(), 6);
    }

    #[test]
    fn alloc_clears_the_handed_out_blocks_header()
    {
        // The returned block headed a free list (it carried a link); the alloc
        // path must leave no link in the header bytes.
        let mut alloc = with_region(4);
        let a = alloc.alloc(0).expect("first alloc");
        let b = alloc
            .alloc(0)
            .expect("second alloc, popped from a list head");
        for block in [a, b]
        {
            // SAFETY: the slot is backed by SparseWindow and no longer free.
            let header = unsafe { SparseWindow::header(block).read() };
            assert_eq!((header.next, header.order), (0, 0));
        }
    }

    #[test]
    fn merged_block_handed_out_carries_no_interior_header()
    {
        // Splitting the 4-page block leaves headers at pages 1 (order 0) and
        // 2 (order 1); freeing page 0 merges both back. The order-2 block then
        // handed out must hold no header at any sub-block base. Page 2 is the
        // one that discriminates: page 1 went onto an empty order-0 list, so
        // its header reads `{0, 0}` even without the merge-time clear.
        let mut alloc = with_region(4);
        let a = alloc.alloc(0).expect("split alloc");
        // SAFETY: `a` came from this allocator and is unused.
        unsafe { alloc.free(a, 0) };
        let block = alloc.alloc(2).expect("merged block");
        for offset in 0..4
        {
            // SAFETY: the slot is backed by SparseWindow and no longer free.
            let header = unsafe { SparseWindow::header(block + pages(offset)).read() };
            assert_eq!((header.next, header.order), (0, 0), "page {offset}");
        }
    }

    #[test]
    fn free_coalesces_buddies_across_levels()
    {
        let mut alloc = with_region(4);
        let blocks: Vec<u64> = (0..4).map(|_| alloc.alloc(0).expect("alloc")).collect();
        assert_eq!(alloc.free_page_count(), 0);
        for &b in &blocks
        {
            // SAFETY: each block came from this allocator and is unused.
            unsafe { alloc.free(b, 0) };
        }
        assert_eq!(alloc.free_page_count(), 4);
        assert_eq!(alloc.alloc(2), Some(BASE));
    }

    #[test]
    fn free_range_returns_every_page()
    {
        let mut alloc = with_region(8);
        let block = alloc.alloc(3).expect("order-3 alloc");
        // SAFETY: the block came from this allocator and is unused.
        unsafe { alloc.free_range(block, pages(8)) };
        assert_eq!(alloc.free_page_count(), 8);
        assert_eq!(alloc.alloc(3), Some(BASE));
    }

    #[test]
    fn add_region_packs_single_max_order_block()
    {
        // An aligned 2^MAX_ORDER-page region packs as one block, not as
        // smaller ones, so the largest order stays allocatable.
        let mut alloc = with_region(1 << MAX_ORDER);
        assert_eq!(alloc.alloc(MAX_ORDER), Some(BASE));
        assert_eq!(alloc.free_page_count(), 0);
    }

    /// Pages in one `MAX_ORDER` block.
    const M: u64 = 1 << MAX_ORDER;

    // Defect caught: a per-CPU slab larger than one buddy block halting the
    // boot (the former one-block rule), or a run that leaks its unused tail.
    #[test]
    fn a_contiguous_request_past_one_block_takes_a_run_and_returns_its_tail()
    {
        let mut alloc = with_region(3 * M);
        let base = alloc
            .alloc_contiguous(usize::try_from(M + 1).unwrap())
            .expect("run");
        assert_eq!(base, BASE);
        assert_eq!(alloc.free_page_count() as u64, 3 * M - (M + 1));
        // The tail past the request is allocatable again, right after it.
        assert_eq!(alloc.alloc(0), Some(BASE + pages(M + 1)));
    }

    #[test]
    fn a_contiguous_run_skips_blocks_that_are_not_adjacent()
    {
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE, BASE + pages(M)) };
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(2 * M), BASE + pages(4 * M)) };
        let base = alloc
            .alloc_contiguous(usize::try_from(2 * M).unwrap())
            .expect("run");
        assert_eq!(base, BASE + pages(2 * M));
        assert_eq!(alloc.alloc(MAX_ORDER), Some(BASE));
        assert_eq!(alloc.free_page_count(), 0);
    }

    #[test]
    fn a_contiguous_request_with_no_long_enough_run_fails_and_keeps_every_block()
    {
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE, BASE + pages(M)) };
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(2 * M), BASE + pages(3 * M)) };
        assert_eq!(
            alloc.alloc_contiguous(usize::try_from(M + 1).unwrap()),
            None
        );
        assert_eq!(alloc.free_page_count() as u64, 2 * M);
        assert!(alloc.alloc(MAX_ORDER).is_some());
        assert!(alloc.alloc(MAX_ORDER).is_some());
    }

    #[test]
    fn a_contiguous_request_within_one_block_rounds_to_its_order()
    {
        let mut alloc = with_region(8);
        assert_eq!(alloc.alloc_contiguous(3), Some(BASE));
        assert_eq!(alloc.free_page_count(), 4);
    }

    #[test]
    fn a_contiguous_request_of_a_power_of_two_takes_exactly_that_block()
    {
        let mut alloc = with_region(8);
        assert_eq!(alloc.alloc_contiguous(4), Some(BASE));
        assert_eq!(alloc.free_page_count(), 4);
    }

    #[test]
    fn a_contiguous_request_of_exactly_one_largest_block_leaves_the_other_whole()
    {
        let mut alloc = with_region(2 * M);
        let first = alloc
            .alloc_contiguous(usize::try_from(M).unwrap())
            .expect("one block");
        assert_eq!(alloc.free_page_count() as u64, M);
        // The other block is whole: one more largest-block request takes it.
        let second = alloc.alloc(MAX_ORDER).expect("the other block");
        let mut bases = [first, second];
        bases.sort_unstable();
        assert_eq!(bases, [BASE, BASE + pages(M)]);
        assert_eq!(alloc.free_page_count(), 0);
    }

    #[test]
    fn a_contiguous_request_for_no_pages_is_refused()
    {
        let mut alloc = with_region(8);
        assert_eq!(alloc.alloc_contiguous(0), None);
        assert_eq!(alloc.free_page_count(), 8);
    }

    #[test]
    fn more_max_order_blocks_than_the_old_pool_are_all_accounted()
    {
        // 5000 order-11 blocks (about 39 GiB) exceed the 4096-node pool the
        // allocator once had; every page must stay allocatable.
        const BLOCKS: u64 = 5000;
        let mut alloc = with_region(BLOCKS << MAX_ORDER);
        assert_eq!(
            alloc.free_page_count(),
            usize::try_from(BLOCKS).unwrap() << MAX_ORDER
        );
        let mut seen = std::collections::HashSet::new();
        while let Some(block) = alloc.alloc(MAX_ORDER)
        {
            assert!(seen.insert(block));
        }
        assert_eq!(seen.len() as u64, BLOCKS);
        assert_eq!(alloc.free_page_count(), 0);
    }

    #[test]
    fn drain_coalesces_blocks_of_all_orders_in_address_order()
    {
        // Two regions added high first, the upper one fragmented by an alloc
        // and a hole; the drain must report sorted, merged extents.
        let mut alloc = Alloc::new();
        let high = BASE + pages(1 << 12);
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(high, high + pages(5000)) };
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(3), BASE + pages(100)) };
        let taken = alloc.alloc(0).expect("alloc");
        let free_before = alloc.free_page_count() as u64;

        let mut out = [(0u64, 0u64); 8];
        let n = alloc
            .drain_coalesced(out.len(), |_| None, |i, base, size| out[i] = (base, size))
            .expect("fits");
        let extents = &out[..n];
        assert!(extents.windows(2).all(|w| w[0].0 + w[0].1 < w[1].0));
        assert_eq!(extents.iter().map(|e| e.1).sum::<u64>(), pages(free_before));
        assert!(extents.iter().all(|&(b, s)| taken < b || taken >= b + s));
        // The order-0 request took page 3, the lower region's only order-0
        // block; the 5000-page upper region stays one extent.
        assert_eq!(taken, BASE + pages(3));
        assert_eq!(extents, [(BASE + pages(4), pages(96)), (high, pages(5000))]);
        assert_eq!(alloc.free_page_count(), 0);
    }

    // Defect caught: a count that differs from what the drain then emits, or
    // one that loses or moves free blocks, so the descriptor array sized from
    // it is too small or the buddy afterwards hands out the wrong pages.
    #[test]
    fn extent_count_matches_the_drain_and_leaves_the_blocks_free()
    {
        let mut alloc = Alloc::new();
        let high = BASE + pages(1 << 12);
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(high, high + pages(5000)) };
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(3), BASE + pages(100)) };
        // Page 3, the lower region's only order-0 block, so it moves that
        // extent's base without splitting it.
        let taken = alloc.alloc(0).expect("alloc");
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(200), BASE + pages(201)) };
        let free_before = alloc.free_page_count();

        let counted = alloc.coalesced_extent_count(|_| None);
        assert_eq!(alloc.free_page_count(), free_before);
        // Counting twice changes nothing.
        assert_eq!(alloc.coalesced_extent_count(|_| None), counted);

        let mut out = [(0u64, 0u64); 8];
        let n = alloc
            .drain_coalesced(out.len(), |_| None, |i, base, size| out[i] = (base, size))
            .expect("fits");
        assert_eq!(n, counted);
        assert_eq!(n, 3);
        assert_eq!(
            out[..n].iter().map(|e| e.1).sum::<u64>(),
            pages(free_before as u64)
        );
        assert!(out[..n].iter().all(|&(b, s)| taken < b || taken >= b + s));
    }

    // Defect caught: taking a block and returning the tail past the pages
    // kept splitting the free memory into more than two new extents, so the
    // InitInfo region Phase 7 sizes from the count plus two is too small for
    // the drain that follows.
    #[test]
    fn taking_a_block_and_returning_its_tail_adds_at_most_two_extents()
    {
        for (offset, len) in [(0u64, 3u64), (0, 64), (1, 100), (7, 13), (3, 5000)]
        {
            for (order, keep) in [(0usize, 1usize), (1, 1), (2, 3), (3, 5), (6, 40), (6, 64)]
            {
                let mut alloc = Alloc::new();
                // SAFETY: SparseWindow backs every header slot.
                unsafe { alloc.add_region(BASE + pages(offset), BASE + pages(offset + len)) };
                // SAFETY: SparseWindow backs every header slot.
                unsafe {
                    alloc.add_region(
                        BASE + pages(offset + len + 9),
                        BASE + pages(offset + len + 40),
                    );
                }
                let before = alloc.coalesced_extent_count(|_| None);
                let Some(block) = alloc.alloc(order)
                else
                {
                    continue;
                };
                let tail = (1u64 << order) - keep as u64;
                if tail != 0
                {
                    // SAFETY: the tail pages are the end of the block just
                    // taken, so this buddy allocated them.
                    unsafe { alloc.free_range(block + pages(keep as u64), pages(tail)) };
                }
                let after = alloc.coalesced_extent_count(|_| None);
                assert!(
                    after <= before + 2,
                    "{before} -> {after}, order {order} keep {keep}"
                );
                let mut out = [(0u64, 0u64); 8];
                let n = alloc
                    .drain_coalesced(out.len(), |_| None, |i, base, size| out[i] = (base, size))
                    .expect("fits");
                assert_eq!(n, after);
                assert!(
                    out[..n]
                        .iter()
                        .all(|&(b, s)| b + s <= block || b >= block + pages(keep as u64))
                );
            }
        }
    }

    // Defect caught: a drain that hands out a RAM extent across a NUMA range
    // boundary, so a Memory cap spans two nodes; or a count that disagrees
    // with the cut drain, so the InitInfo array sized from it is too small.
    #[test]
    fn drain_cuts_every_extent_at_each_boundary_inside_it()
    {
        // A boundary inside a block (page 1000), one on a block edge (page
        // 4096), one below the RAM and one above it.
        let bounds = [
            BASE,
            BASE + pages(1000),
            BASE + pages(4096),
            BASE + pages(9000),
        ];
        let cut = |addr: u64| bounds.iter().copied().find(|&b| b > addr);
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(3), BASE + pages(5000)) };
        let free_before = alloc.free_page_count() as u64;
        let counted = alloc.coalesced_extent_count(cut);
        let mut out = [(0u64, 0u64); 8];
        let n = alloc
            .drain_coalesced(out.len(), cut, |i, base, size| out[i] = (base, size))
            .expect("fits");
        assert_eq!(n, counted);
        assert_eq!(
            &out[..n],
            [
                (BASE + pages(3), pages(997)),
                (BASE + pages(1000), pages(3096)),
                (BASE + pages(4096), pages(904)),
            ]
        );
        assert_eq!(
            out[..n].iter().map(|e| e.1).sum::<u64>(),
            pages(free_before)
        );
        assert!(
            out[..n]
                .iter()
                .all(|&(b, s)| bounds.iter().all(|&x| x <= b || x >= b + s))
        );
    }

    // Defect caught: a cut that names a boundary at or below the address it
    // was asked about stalls the drain or emits an empty extent.
    #[test]
    fn a_boundary_at_or_below_the_address_cuts_nothing()
    {
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(1), BASE + pages(300)) };
        let stale = |addr: u64| Some(addr);
        assert_eq!(alloc.coalesced_extent_count(stale), 1);
        let mut out = [(0u64, 0u64); 2];
        let n = alloc
            .drain_coalesced(out.len(), stale, |i, base, size| out[i] = (base, size))
            .expect("fits");
        assert_eq!(&out[..n], [(BASE + pages(1), pages(299))]);
    }

    #[test]
    fn drain_reports_extents_that_do_not_fit()
    {
        let mut alloc = Alloc::new();
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE, BASE + pages(1)) };
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(2), BASE + pages(3)) };
        // SAFETY: SparseWindow backs every header slot.
        unsafe { alloc.add_region(BASE + pages(4), BASE + pages(5)) };
        let mut out = [(0u64, 0u64); 2];
        assert_eq!(
            alloc.drain_coalesced(out.len(), |_| None, |i, base, size| out[i] = (base, size)),
            Err(DrainOverflow { extents: 3 })
        );
        assert_eq!(out, [(BASE, pages(1)), (BASE + pages(2), pages(1))]);
        assert_eq!(alloc.free_page_count(), 0);
    }
}
