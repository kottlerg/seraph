// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pool/cache.rs

//! The receive threads' caches of free demand-chunk runs
//! (`services/memmgr/docs/memory-pool.md` § Per-CPU caches).
//!
//! Each receive thread, one per CPU, has a cache node ([`Node::Cache`]) on
//! the free pool's chain of them. Its runs are [`Node::Run`] slots of exactly
//! [`DEMAND_CHUNK_PAGES`] pages, in ascending physical order, in neither the
//! pool's address tree nor a size tree, so a demand fault that backs a
//! whole chunk takes the cache's first run without a selection or a split. A cached run is free: it is
//! owned, mapped nowhere and charged to no budget node, and
//! [`FreePool::free_pages`] counts it, from the refill that takes it off the
//! pool to the pop or the drain that ends its stay. The ledger lock G guards
//! the caches as it does the pool: a thread pops and refills only its own
//! cache, and any thread drains them all.
//!
//! A refill runs in three steps, so its splits run with G released:
//! [`FreePool::begin_refill`] takes one run of up to the cache's room, and
//! of no more pages than the caller's room, off the pool, from the thread's
//! own NUMA node first and else the nearest that has one ([`NodeOrder`]),
//! counted as cached;
//! [`Refill::split`] splits it into chunk runs, with G released;
//! [`FreePool::end_refill`] files them on the cache, unless a drain ran since
//! the refill began, and gives back to the pool what it cannot file. While it
//! is in flight the run is free but not selectable
//! ([`FreePool::selectable_pages`]): no selection reaches it, so no admission
//! or draw counts it.

use core::sync::atomic::Ordering;

use super::{FreePool, NodeOrder};
use crate::arena::{
    Arena, CacheNode, NODE_NULL, Node, NodeIdx, OwnedSlots, SLOT_CACHE_MARK, SLOT_CACHE_SLOTS,
    SlotStore,
};
use crate::{CHUNK_BYTES, DEMAND_CHUNK_PAGES, FreeRun, GRANT_RUN_SLOTS, PAGE_SIZE};

/// The most runs one cache holds. ubench's `fault_rate` faults half of it per
/// window at one CPU (`CHUNKS` in `services/ubench/src/fault_rate.rs`), so its
/// windows draw from a full cache and hold no refill; a smaller bound fails
/// that line.
pub const CACHE_CHUNKS_MAX: u32 = 32;

/// The share of the pool every cache together may hold at most, as a
/// divisor: the caches of all receive threads hold at most
/// `pool_total / CACHE_POOL_SHARE` pages ([`cache_bound`]).
pub const CACHE_POOL_SHARE: u64 = 128;

/// The pages of one cached run.
const CHUNK: u64 = DEMAND_CHUNK_PAGES as u64;

/// The runs one cache of a pool of `pool_total` pages with `threads`
/// receive threads holds at most: the lesser of [`CACHE_CHUNKS_MAX`] and
/// `pool_total / (CACHE_POOL_SHARE * threads * DEMAND_CHUNK_PAGES)`. `0`,
/// which a pool of fewer than `CACHE_POOL_SHARE * threads` chunks gives,
/// leaves every cache empty.
#[must_use]
pub fn cache_bound(pool_total: u64, threads: u64) -> u32
{
    let share = CACHE_POOL_SHARE
        .saturating_mul(threads.max(1))
        .saturating_mul(CHUNK);
    let chunks = pool_total
        .checked_div(share)
        .unwrap_or(0)
        .min(u64::from(CACHE_CHUNKS_MAX));
    // At most `CACHE_CHUNKS_MAX`, so it fits a `u32`.
    u32::try_from(chunks).unwrap_or(CACHE_CHUNKS_MAX)
}

/// How far a receive thread's turn refills its caches: its run cache of free
/// demand-chunk runs ([`FreePool::begin_refill`]), its slot cache of free
/// arena slots (`Arena::fill_cache`), and the free arena slots a grant takes
/// (services/memmgr/docs/memory-pool.md § Per-CPU caches).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheFill
{
    /// A turn that served a fault or a grant (`REQUEST_MEMORY_CAPS`), or
    /// received none: a cache refills only once it is below its mark, a run
    /// cache below half its bound and a slot cache below [`SLOT_CACHE_MARK`],
    /// and the arena grows only as far as the request itself needs. Faults
    /// and one-chunk grants drawn from full caches thus take half a run
    /// cache's bound before one of them refills it.
    Mark,
    /// A turn that handled any other request, under the exclusive hold of G
    /// it took for that request: each cache below its bound refills to it,
    /// and the arena keeps [`CacheFill::arena_headroom`] slots free beside
    /// the slot cache, so the next grant takes its slots with no growth.
    Full,
}

impl CacheFill
{
    /// The most runs a run cache of `bound` runs holds with a refill due:
    /// fewer than half the bound for [`CacheFill::Mark`], fewer than the
    /// bound for [`CacheFill::Full`].
    #[must_use]
    pub const fn mark(self, bound: u32) -> u32
    {
        match self
        {
            Self::Mark => bound.saturating_sub(1) / 2,
            Self::Full => bound.saturating_sub(1),
        }
    }

    /// The slots below which a slot cache refills: [`SLOT_CACHE_MARK`] for
    /// [`CacheFill::Mark`], [`SLOT_CACHE_SLOTS`] for [`CacheFill::Full`].
    #[must_use]
    pub const fn slots(self) -> u64
    {
        match self
        {
            Self::Mark => SLOT_CACHE_MARK,
            Self::Full => SLOT_CACHE_SLOTS,
        }
    }

    /// The free arena slots the turn leaves beside the slot cache, outside
    /// the arena's reserve: none for [`CacheFill::Mark`]; for
    /// [`CacheFill::Full`], those a grant checks for before any run leaves
    /// the pool, [`GRANT_RUN_SLOTS`] and a charged grant's holder link
    /// (`handle_request_memory_caps`).
    #[must_use]
    pub const fn arena_headroom(self) -> u64
    {
        match self
        {
            Self::Mark => 0,
            Self::Full => GRANT_RUN_SLOTS + 1,
        }
    }
}

/// The pages from `phys_base` up to the next physical address that is a
/// multiple of [`CHUNK_BYTES`]: `0` for an aligned base.
pub(super) const fn head_to_chunk_alignment(phys_base: u64) -> u64
{
    (CHUNK_BYTES.wrapping_sub(phys_base % CHUNK_BYTES) % CHUNK_BYTES) / PAGE_SIZE
}

/// A run [`FreePool::begin_refill`] took off the pool for a cache, counted
/// as cached until [`FreePool::end_refill`] files its chunk runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Refill
{
    run: FreeRun,
    /// Pages at the run's start below its first [`CHUNK_BYTES`]-aligned
    /// physical address, which the split gives back rather than cache.
    head: u64,
    /// [`FreePool::drains`] when the refill began.
    drains: u64,
}

/// The chunk runs a refill's split made, the head below their aligned
/// start, and the rest of its run a refused split left whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct RefillRuns
{
    chunks: [FreeRun; CACHE_CHUNKS_MAX as usize],
    count: usize,
    head: Option<FreeRun>,
    rest: Option<FreeRun>,
    drains: u64,
}

const NO_RUN: FreeRun = FreeRun {
    cap_slot: 0,
    page_count: 0,
    phys_base: 0,
};

impl Refill
{
    /// The run the refill took.
    #[must_use]
    pub const fn run(&self) -> FreeRun
    {
        self.run
    }

    /// Split the run into chunk runs of [`DEMAND_CHUNK_PAGES`] pages by
    /// `split(cap_slot, offset)` (the kernel's `memory_split`, as in
    /// [`FreePool::take_exactly`]), with G released: the run is the refill's
    /// alone. The head below the run's first [`CHUNK_BYTES`]-aligned
    /// physical address is split off first, so each chunk run starts at an
    /// aligned address, congruent with the aligned demand chunk it backs. A
    /// refused split ends the splitting, and what is left of the run past the
    /// runs made so far stays whole.
    pub fn split(self, mut split: impl FnMut(u64, u64) -> Option<u64>) -> RefillRuns
    {
        let mut out = RefillRuns {
            chunks: [NO_RUN; CACHE_CHUNKS_MAX as usize],
            count: 0,
            head: None,
            rest: None,
            drains: self.drains,
        };
        let mut left = self.run;
        if self.head > 0
        {
            let head_bytes = self.head.saturating_mul(PAGE_SIZE);
            let Some(tail) = split(left.cap_slot, head_bytes)
            else
            {
                out.rest = Some(left);
                return out;
            };
            out.head = Some(FreeRun {
                page_count: self.head,
                ..left
            });
            left = FreeRun {
                cap_slot: tail,
                page_count: left.page_count.saturating_sub(self.head),
                phys_base: left.phys_base.saturating_add(head_bytes),
            };
        }
        while left.page_count > CHUNK && out.count < out.chunks.len()
        {
            let Some(tail) = split(left.cap_slot, CHUNK_BYTES)
            else
            {
                break;
            };
            out.push(FreeRun {
                page_count: CHUNK,
                ..left
            });
            left = FreeRun {
                cap_slot: tail,
                page_count: left.page_count.saturating_sub(CHUNK),
                phys_base: left.phys_base.saturating_add(CHUNK_BYTES),
            };
        }
        if left.page_count == CHUNK && out.count < out.chunks.len()
        {
            out.push(left);
        }
        else
        {
            out.rest = Some(left);
        }
        out
    }
}

impl RefillRuns
{
    fn push(&mut self, run: FreeRun)
    {
        if let Some(slot) = self.chunks.get_mut(self.count)
        {
            *slot = run;
            self.count = self.count.saturating_add(1);
        }
    }

    /// Take the next run: the rest, then the head, then the chunk runs.
    pub fn pop(&mut self) -> Option<FreeRun>
    {
        if let Some(rest) = self.rest.take().or_else(|| self.head.take())
        {
            return Some(rest);
        }
        self.count = self.count.checked_sub(1)?;
        self.chunks.get(self.count).copied()
    }

    /// Pages of the runs held.
    #[must_use]
    pub fn pages(&self) -> u64
    {
        let chunks = self.chunks.get(..self.count).unwrap_or(&[]);
        chunks
            .iter()
            .chain(self.head.iter())
            .chain(self.rest.iter())
            .fold(0, |sum, r| sum.saturating_add(r.page_count))
    }
}

/// The cache node slot `idx` holds, or `None` for any other slot.
fn cache_of<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<CacheNode>
{
    match arena.get(idx).node
    {
        Node::Cache(c) => Some(c),
        Node::Free
        | Node::Run(_)
        | Node::Pooled(_)
        | Node::Deferred(_)
        | Node::Budget(_)
        | Node::Region(_)
        | Node::Frame(_)
        | Node::Process(_)
        | Node::Caps(_)
        | Node::Commit(_)
        | Node::Handle(_)
        | Node::Limit(_)
        | Node::ChunkDir(_)
        | Node::Chunk(_)
        | Node::Disk(_)
        | Node::Object(_)
        | Node::ZeroFrame(_)
        | Node::Reclaim(_)
        | Node::Grant(_)
        | Node::Cells(_)
        | Node::Badge(_)
        | Node::Owned(_)
        | Node::Holder(_)
        | Node::Reserve(_) => None,
    }
}

/// The run slot `idx` holds, or `None` for any other slot.
fn run_of<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<FreeRun>
{
    if idx == NODE_NULL
    {
        return None;
    }
    match arena.get(idx).node
    {
        Node::Run(r) => Some(r),
        Node::Free
        | Node::Pooled(_)
        | Node::Deferred(_)
        | Node::Budget(_)
        | Node::Region(_)
        | Node::Frame(_)
        | Node::Process(_)
        | Node::Caps(_)
        | Node::Commit(_)
        | Node::Handle(_)
        | Node::Limit(_)
        | Node::ChunkDir(_)
        | Node::Chunk(_)
        | Node::Disk(_)
        | Node::Object(_)
        | Node::ZeroFrame(_)
        | Node::Reclaim(_)
        | Node::Cache(_)
        | Node::Grant(_)
        | Node::Badge(_)
        | Node::Owned(_)
        | Node::Cells(_)
        | Node::Holder(_)
        | Node::Reserve(_) => None,
    }
}

impl FreePool
{
    /// Pages of the cached runs: on a cache, or taken off the pool by a
    /// refill not yet ended. [`FreePool::free_pages`] counts them.
    #[must_use]
    pub fn cached_pages(&self) -> u64
    {
        self.cached.load(Ordering::Relaxed)
    }

    /// Pages of the runs on a cache, which a drain returns to the pool: the
    /// listed pages less the reserved ones, exact under an exclusive hold of
    /// the ledger lock.
    #[must_use]
    pub fn listed_pages(&self) -> u64
    {
        self.listed
            .load(Ordering::Relaxed)
            .saturating_sub(self.reserved.load(Ordering::Relaxed))
    }

    /// Give a receive thread a cache: a new, empty cache node on the pool's
    /// chain, in a slot outside the arena's reserve. `None` when the arena
    /// has no such slot.
    pub fn add_cache<S: SlotStore>(&mut self, arena: &mut Arena<S>) -> Option<NodeIdx>
    {
        let idx = arena.alloc(
            Node::Cache(CacheNode {
                runs: NODE_NULL,
                count: 0,
            }),
            self.caches,
        )?;
        self.caches = idx;
        Some(idx)
    }

    /// Runs on the cache `cache`; `0` for a slot that holds no cache.
    #[must_use]
    pub fn cache_len<S: SlotStore>(&self, arena: &Arena<S>, cache: NodeIdx) -> u32
    {
        if cache == NODE_NULL
        {
            return 0;
        }
        cache_of(arena, cache).map_or(0, |c| c.count)
    }

    /// Take the first run of the cache `cache`, of [`DEMAND_CHUNK_PAGES`]
    /// pages, freeing its slot. `None` when the cache is empty, or the slot
    /// holds no cache.
    pub fn cache_pop<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        cache: NodeIdx,
    ) -> Option<FreeRun>
    {
        if cache == NODE_NULL
        {
            return None;
        }
        let c = cache_of(arena, cache)?;
        let run = run_of(arena, c.runs)?;
        let next = arena.get(c.runs).next;
        arena.free(c.runs);
        arena.set_node(
            cache,
            Node::Cache(CacheNode {
                runs: next,
                count: c.count.saturating_sub(1),
            }),
        );
        *self.listed.get_mut() = self
            .listed
            .load(Ordering::Relaxed)
            .saturating_sub(run.page_count);
        *self.cached.get_mut() = self
            .cached
            .load(Ordering::Relaxed)
            .saturating_sub(run.page_count);
        Some(run)
    }

    /// Take `pages` of the cached runs out of the selectable pages
    /// ([`FreePool::selectable_pages`]) and the cached ones, for the pop of a
    /// demand fault served under the ledger lock held shared
    /// ([`FreePool::cache_pop_owned`]), only when `room` of the selectable
    /// pages is at least `pages`: the free pages the fault's charge may take
    /// out of that many (`crate::Ledger::fault_shared`). One compare-and-swap
    /// of the pages on a cache checks the room and takes them, so takes made
    /// at once never pass it together. `room` must not fall as the
    /// selectable pages rise. Only such takes move the selectable pages while
    /// the lock is held shared, the pool's lists moving only under an
    /// exclusive hold. Returns whether it took them; nothing changes when it
    /// did not.
    pub fn reserve_listed(&self, pages: u64, room: impl Fn(u64) -> u64) -> bool
    {
        let taken = self.take_listed(pages, room);
        if taken
        {
            self.cached.fetch_sub(pages, Ordering::Relaxed);
        }
        taken
    }

    /// Take `pages` out of the listed pages, those off the pool's lists that
    /// a selection reaches, when `room` of the selectable pages is at least
    /// `pages`: one compare-and-swap of the listed pages, which every take
    /// under a shared hold makes, a cached run's
    /// ([`FreePool::reserve_listed`]) or a reserved one's
    /// ([`FreePool::reserve_reserved`]), so takes made at once never pass the
    /// room together.
    pub(super) fn take_listed(&self, pages: u64, room: impl Fn(u64) -> u64) -> bool
    {
        let pooled = self.free_pages.load(Ordering::Relaxed);
        crate::cas_update(&self.listed, |listed| {
            let left = listed.checked_sub(pages)?;
            (room(pooled.saturating_add(listed)) >= pages).then_some(left)
        })
        .is_ok()
    }

    /// Give back `pages` a [`FreePool::reserve_listed`] took, whose run
    /// stays on its cache, through a shared reference as that took them.
    pub fn unreserve_listed(&self, pages: u64)
    {
        self.cached.fetch_add(pages, Ordering::Relaxed);
        self.listed.fetch_add(pages, Ordering::Relaxed);
    }

    /// Take the first run of the cache `cache`, which the owner of `slots`
    /// owns, as [`FreePool::cache_pop`] does, through a shared reference: the
    /// run and its slot, which stays the owner's, still holding the run, for
    /// the caller to write (a demand fault's frame record). The pages were
    /// taken out of the listed and cached ones first
    /// ([`FreePool::reserve_listed`]). `None`, changing nothing, when the
    /// cache is empty or the slot holds no cache.
    pub fn cache_pop_owned<S: SlotStore>(
        &self,
        slots: &OwnedSlots<'_, S>,
        cache: NodeIdx,
    ) -> Option<(FreeRun, NodeIdx)>
    {
        if cache == NODE_NULL
        {
            return None;
        }
        let arena = slots.reader();
        let c = cache_of(arena, cache)?;
        let run = run_of(arena, c.runs)?;
        let next = arena.get(c.runs).next;
        slots.set_node(
            cache,
            Node::Cache(CacheNode {
                runs: next,
                count: c.count.saturating_sub(1),
            }),
        );
        Some((run, c.runs))
    }

    /// The first run of the cache `cache` and its slot, which
    /// [`FreePool::cache_pop_owned`] would take; `None` when the cache is
    /// empty or the slot holds no cache.
    #[must_use]
    pub fn cache_first<S: SlotStore>(
        &self,
        arena: &Arena<S>,
        cache: NodeIdx,
    ) -> Option<(FreeRun, NodeIdx)>
    {
        if cache == NODE_NULL
        {
            return None;
        }
        let c = cache_of(arena, cache)?;
        Some((run_of(arena, c.runs)?, c.runs))
    }

    /// File `run`, a free run of exactly [`DEMAND_CHUNK_PAGES`] pages, on
    /// the cache `cache` at its physical position, in a slot outside the
    /// arena's reserve, and count it as cached.
    ///
    /// # Errors
    /// Returns the run back, changing nothing, when it is of another size,
    /// `cache` holds no cache, or the arena has no such slot.
    pub fn cache_push<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        cache: NodeIdx,
        run: FreeRun,
    ) -> Result<(), FreeRun>
    {
        if run.page_count != CHUNK || cache == NODE_NULL
        {
            return Err(run);
        }
        let Some(c) = cache_of(arena, cache)
        else
        {
            return Err(run);
        };
        let Some(idx) = arena.alloc(Node::Run(run), NODE_NULL)
        else
        {
            return Err(run);
        };
        let mut prev = NODE_NULL;
        let mut cur = c.runs;
        while let Some(r) = run_of(arena, cur)
        {
            if r.phys_base > run.phys_base
            {
                break;
            }
            prev = cur;
            cur = arena.get(cur).next;
        }
        arena.set_next(idx, cur);
        let runs = if prev == NODE_NULL
        {
            idx
        }
        else
        {
            arena.set_next(prev, idx);
            c.runs
        };
        arena.set_node(
            cache,
            Node::Cache(CacheNode {
                runs,
                count: c.count.saturating_add(1),
            }),
        );
        *self.listed.get_mut() = self.listed.load(Ordering::Relaxed).saturating_add(CHUNK);
        *self.cached.get_mut() = self.cached.load(Ordering::Relaxed).saturating_add(CHUNK);
        Ok(())
    }

    /// Begin a refill of the cache `cache`, bounded at `bound` runs
    /// ([`cache_bound`]), when it holds `fill`'s mark or fewer
    /// ([`CacheFill::mark`]): take one run
    /// of the cache's room in chunks, at most `room` pages, off the pool,
    /// halving it while no run covers it, down to one chunk, split off its
    /// covering run by `split` (the kernel's `memory_split`), and count it
    /// as cached. The run comes from the classes in `order`, the receive
    /// thread's ([`NodeOrder`]): its own node's first, halved down to one
    /// chunk there before any other class is tried, then each other class
    /// that holds a run of a chunk or more, nearest first, a class with none
    /// passed over by one descent of its size tree. So a refill takes at most
    /// one descent for each class and the halving search of one, whatever the
    /// node count, and on one node exactly the halving search. A run that
    /// covers the chunks from its first [`CHUNK_BYTES`]-aligned physical
    /// address is preferred when `room` holds the head below that address
    /// too: the refill then also takes the head, which [`Refill::split`] gives
    /// back, so the chunk runs it caches are aligned. Until
    /// [`FreePool::end_refill`] the run counts in the free pages but not in the
    /// selectable ones ([`FreePool::selectable_pages`]), since no selection
    /// reaches it. `None`, changing nothing, when the
    /// cache needs no refill, `cache` holds no cache, `room` is under one
    /// chunk, or no class has a run for one chunk.
    #[expect(
        clippy::too_many_arguments,
        reason = "the refill's inputs are independent: the cache, its bound and mark, the room, \
                  the thread's node order and the kernel's split"
    )]
    pub fn begin_refill<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        cache: NodeIdx,
        bound: u32,
        fill: CacheFill,
        room: u64,
        order: &NodeOrder,
        mut split: impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<Refill>
    {
        if cache == NODE_NULL
        {
            return None;
        }
        let c = cache_of(arena, cache)?;
        if bound == 0 || c.count > fill.mark(bound)
        {
            return None;
        }
        // At most `bound`, so the lesser fits a `u32`.
        let fits = u32::try_from(room / CHUNK).unwrap_or(u32::MAX);
        let room_chunks = bound.saturating_sub(c.count).min(fits);
        if room_chunks == 0
        {
            return None;
        }
        for (i, class) in order.classes().enumerate()
        {
            // A class with an empty size tree holds no run. On a pool of more
            // than one node, and past the first class on any, a class with no
            // run of a chunk is passed over by one descent.
            if self.sizes_of(class) == NODE_NULL
                || ((i > 0 || self.place.is_some())
                    && self
                        .largest_in(arena, class)
                        .and_then(|idx| super::pooled_of(arena, idx))
                        .is_none_or(|p| p.run().page_count < CHUNK))
            {
                continue;
            }
            let mut chunks = room_chunks;
            loop
            {
                let want = chunks.saturating_mul(DEMAND_CHUNK_PAGES);
                if let Some((run, head)) =
                    self.take_for_refill(arena, class, want, room, &mut split)
                {
                    *self.cached.get_mut() = self
                        .cached
                        .load(Ordering::Relaxed)
                        .saturating_add(run.page_count);
                    return Some(Refill {
                        run,
                        head,
                        drains: self.drains,
                    });
                }
                if chunks <= 1
                {
                    break;
                }
                chunks /= 2;
            }
        }
        None
    }

    /// Take `want` pages of class `class` for a refill off the pool, with the
    /// head below their first [`CHUNK_BYTES`]-aligned physical address when a
    /// run covers both and the two fit `room`: the run
    /// [`FreePool::covering_in`] finds in the class for `want` when it does,
    /// else the one it finds for `want + CHUNK - 1` pages, which always covers
    /// both; else `want` pages from the first. Returns the run and its head's
    /// pages.
    fn take_for_refill<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        class: u16,
        want: u32,
        room: u64,
        split: &mut impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<(FreeRun, u64)>
    {
        let want_pages = u64::from(want);
        let aligned_in = |idx| {
            let run = super::pooled_of(arena, idx)?.run();
            let head = head_to_chunk_alignment(run.phys_base);
            let pages = want_pages.saturating_add(head);
            (run.page_count >= pages && pages <= room).then_some((idx, head))
        };
        let first = self.covering_in(arena, class, want_pages)?;
        let (idx, head) = aligned_in(first)
            .or_else(|| {
                let wider = self.covering_in(arena, class, want_pages.saturating_add(CHUNK - 1))?;
                aligned_in(wider)
            })
            .unwrap_or((first, 0));
        // `head` is below `CHUNK`, so the sum fits a `u32` when `want` does
        // with room for a chunk.
        let take = u32::try_from(u64::from(want).saturating_add(head)).ok()?;
        let (cap_slot, phys_base) = self.take_exactly(arena, idx, take, split)?;
        let run = FreeRun {
            cap_slot,
            page_count: u64::from(take),
            phys_base,
        };
        Some((run, head))
    }

    /// End a refill of the cache `cache` with the runs its split made: its
    /// pages leave the cached count, and each chunk run is filed on the cache
    /// ([`FreePool::cache_push`]) unless a drain ran since the refill began,
    /// or the cache is full at `bound`, and returns to the pool otherwise, as
    /// the rest of a refused split does, merging with its neighbours as every
    /// run that joins the pool does. `runs` keeps the runs neither took for
    /// want of an arena slot, which the owner files once the arena grows.
    pub fn end_refill<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        cache: NodeIdx,
        bound: u32,
        runs: &mut RefillRuns,
    )
    {
        *self.cached.get_mut() = self
            .cached
            .load(Ordering::Relaxed)
            .saturating_sub(runs.pages());
        let drained = runs.drains != self.drains;
        let mut kept = RefillRuns {
            chunks: [NO_RUN; CACHE_CHUNKS_MAX as usize],
            count: 0,
            head: None,
            rest: None,
            drains: runs.drains,
        };
        while let Some(run) = runs.pop()
        {
            let filed = !drained
                && self.cache_len(arena, cache) < bound
                && self.cache_push(arena, cache, run).is_ok();
            if filed
            {
                continue;
            }
            if let Err(run) = self.push(arena, run)
            {
                if run.page_count == CHUNK
                {
                    kept.push(run);
                }
                else if kept.rest.is_none()
                {
                    kept.rest = Some(run);
                }
                else
                {
                    kept.head = Some(run);
                }
            }
        }
        *runs = kept;
    }

    /// Return every cache's runs to the pool, each filed as
    /// [`FreePool::push_node`] files a run, merging with its neighbours; a
    /// refill in flight files none of its runs on a cache after this
    /// ([`FreePool::end_refill`]). Their slots become the pool's, or are freed
    /// by a merge, so a drain needs no fresh slot. Returns the pages returned.
    pub fn drain_caches<S: SlotStore>(&mut self, arena: &mut Arena<S>) -> u64
    {
        self.drains = self.drains.wrapping_add(1);
        let mut drained: u64 = 0;
        let mut cache = self.caches;
        while let Some(c) = cache_of(arena, cache)
        {
            let mut idx = c.runs;
            while let Some(run) = run_of(arena, idx)
            {
                let next = arena.get(idx).next;
                self.push_node(arena, idx);
                drained = drained.saturating_add(run.page_count);
                idx = next;
            }
            arena.set_node(
                cache,
                Node::Cache(CacheNode {
                    runs: NODE_NULL,
                    count: 0,
                }),
            );
            cache = arena.get(cache).next;
        }
        *self.listed.get_mut() = self.listed.load(Ordering::Relaxed).saturating_sub(drained);
        *self.cached.get_mut() = self.cached.load(Ordering::Relaxed).saturating_sub(drained);
        drained
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arena::test_store::VecStore;

    fn arena() -> Arena<VecStore>
    {
        let mut a = Arena::new(VecStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { a.add_page() };
        a
    }

    fn run(cap_slot: u64, page_count: u64, phys_base: u64) -> FreeRun
    {
        FreeRun {
            cap_slot,
            page_count,
            phys_base,
        }
    }

    fn pooled(pool: &FreePool, a: &Arena<VecStore>) -> Vec<FreeRun>
    {
        let mut v = Vec::new();
        pool.for_each(a, |r| v.push(r));
        v
    }

    /// A split that hands out fresh cap slots from `next`.
    fn splitter(next: &mut u64) -> impl FnMut(u64, u64) -> Option<u64> + '_
    {
        move |_, _| {
            *next += 1;
            Some(*next)
        }
    }

    #[test]
    fn bound_is_the_lesser_of_the_cap_and_the_pool_share()
    {
        // 128 threads' share of a pool of 128 * 128 * 16 pages is one chunk.
        assert_eq!(cache_bound(CACHE_POOL_SHARE * 128 * CHUNK, 128), 1);
        assert_eq!(cache_bound(CACHE_POOL_SHARE * 128 * CHUNK - 1, 128), 0);
        assert_eq!(cache_bound(u64::MAX, 8), CACHE_CHUNKS_MAX);
        assert_eq!(cache_bound(CACHE_POOL_SHARE * CHUNK * 5, 0), 5);
    }

    #[test]
    fn cached_runs_count_as_free_but_not_as_pooled()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 4, 0x10_0000)).unwrap();
        pool.cache_push(&mut a, cache, run(2, CHUNK, 0x20_0000))
            .unwrap();
        assert_eq!(pool.free_pages(), 4 + CHUNK);
        assert_eq!(pool.pooled_pages(), 4);
        assert_eq!((pool.cached_pages(), pool.listed_pages()), (CHUNK, CHUNK));
        assert_eq!(pool.run_count(), 1);
        assert_eq!(pool.largest_pages(&a), 4);
    }

    #[test]
    fn push_refuses_a_run_of_another_size_and_pop_takes_the_lowest_base()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        assert!(
            pool.cache_push(&mut a, cache, run(9, CHUNK - 1, 0))
                .is_err()
        );
        assert!(
            pool.cache_push(&mut a, NODE_NULL, run(9, CHUNK, 0))
                .is_err()
        );
        for (cap, base) in [(1, 0x30_0000), (2, 0x10_0000), (3, 0x20_0000)]
        {
            pool.cache_push(&mut a, cache, run(cap, CHUNK, base))
                .unwrap();
        }
        assert_eq!(pool.cache_len(&a, cache), 3);
        let order: Vec<u64> = core::iter::from_fn(|| pool.cache_pop(&mut a, cache))
            .map(|r| r.cap_slot)
            .collect();
        assert_eq!(order, [2, 3, 1]);
        assert_eq!((pool.cache_len(&a, cache), pool.free_pages()), (0, 0));
        assert_eq!(pool.cache_pop(&mut a, cache), None);
        assert_eq!(pool.cache_pop(&mut a, NODE_NULL), None);
    }

    #[test]
    fn a_refill_takes_the_room_splits_it_and_files_chunk_runs()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0)).unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        assert_eq!(refill.run().page_count, 8 * CHUNK);
        // Taken off the pool, counted as cached: the free pages are unchanged.
        assert_eq!(pool.free_pages(), 100 * CHUNK);
        assert_eq!(pool.pooled_pages(), 92 * CHUNK);
        let mut runs = refill.split(splitter(&mut caps));
        assert_eq!(runs.pages(), 8 * CHUNK);
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(runs.pop(), None);
        assert_eq!(pool.cache_len(&a, cache), 8);
        assert_eq!(pool.free_pages(), 100 * CHUNK);
        assert_eq!(
            (pool.cached_pages(), pool.listed_pages()),
            (8 * CHUNK, 8 * CHUNK)
        );
        let first = pool.cache_pop(&mut a, cache).unwrap();
        assert_eq!((first.cap_slot, first.phys_base), (1, 0));
        // Above half the bound: no refill.
        assert!(
            pool.begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split
            )
            .is_none()
        );
    }

    // Defect caught: a run cache refilled at half its bound or fewer, so a
    // burst of faults that drew half the bound from a full cache refilled
    // it on the fault path, and that refill's tree work followed the pool's
    // layout.
    #[test]
    fn the_fault_path_mark_is_below_half_and_a_request_turn_fills_to_the_bound()
    {
        for (bound, mark, full) in [
            (0, 0, 0),
            (1, 0, 0),
            (2, 0, 1),
            (3, 1, 2),
            (8, 3, 7),
            (32, 15, 31),
        ]
        {
            assert_eq!(CacheFill::Mark.mark(bound), mark, "bound {bound}");
            assert_eq!(CacheFill::Full.mark(bound), full, "bound {bound}");
        }
        assert_eq!(CacheFill::Mark.slots(), SLOT_CACHE_MARK);
        assert_eq!(CacheFill::Full.slots(), SLOT_CACHE_SLOTS);
        assert_eq!(CacheFill::Mark.arena_headroom(), 0);
        assert_eq!(CacheFill::Full.arena_headroom(), GRANT_RUN_SLOTS + 1);
    }

    #[test]
    fn half_the_bound_drawn_from_a_full_cache_leaves_no_refill_due_on_the_fault_path()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0)).unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Full,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 8);
        for _ in 0..4
        {
            pool.cache_pop(&mut a, cache).unwrap();
        }
        assert!(
            pool.begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split
            )
            .is_none()
        );
        pool.cache_pop(&mut a, cache).unwrap();
        // One more draw puts the cache below half: the fault path refills it.
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        assert_eq!(refill.run().page_count, 5 * CHUNK);
    }

    #[test]
    fn a_request_turn_refills_a_cache_one_run_short_of_its_bound()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0)).unwrap();
        for (cap, base) in (0..7).map(|i| (20 + i, 0x100_0000 + i * CHUNK_BYTES))
        {
            pool.cache_push(&mut a, cache, run(cap, CHUNK, base))
                .unwrap();
        }
        assert!(
            pool.begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split
            )
            .is_none()
        );
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Full,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        assert_eq!(refill.run().page_count, CHUNK);
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 8);
        assert!(
            pool.begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Full,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split
            )
            .is_none()
        );
    }

    fn no_split(_: u64, _: u64) -> Option<u64>
    {
        panic!("split must not run")
    }

    /// A merge the kernel accepts.
    const fn merge_all(_: u64, _: u64) -> bool
    {
        true
    }

    // Defect caught: chunk runs cached at the physical offset of whatever run
    // the refill took, so no chunk they back is congruent with its aligned
    // 64 KiB virtual window and none can be one Svnapot translation.
    #[test]
    fn a_refill_from_a_misaligned_run_caches_aligned_chunk_runs()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0x3000)).unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        // The 13 pages below 0x1_0000, then 8 chunks.
        assert_eq!(refill.run().page_count, 8 * CHUNK + 13);
        assert_eq!(pool.free_pages(), 100 * CHUNK);
        let mut runs = refill.split(splitter(&mut caps));
        assert_eq!(runs.pages(), 8 * CHUNK + 13);
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(runs.pop(), None);
        assert_eq!(pool.cache_len(&a, cache), 8);
        assert_eq!(pool.free_pages(), 100 * CHUNK);
        assert!(pooled(&pool, &a).contains(&run(1, 13, 0x3000)));
        for expected in (0..8).map(|i| 0x1_0000 + i * CHUNK_BYTES)
        {
            let chunk = pool.cache_pop(&mut a, cache).unwrap();
            assert_eq!((chunk.page_count, chunk.phys_base), (CHUNK, expected));
        }
    }

    #[test]
    fn a_refill_no_run_covers_from_an_aligned_address_takes_a_misaligned_run()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 2 * CHUNK, 0x3000)).unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        assert_eq!(refill.run().page_count, 2 * CHUNK);
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 2);
        assert_eq!(pool.cache_pop(&mut a, cache).unwrap().phys_base, 0x3000);
    }

    #[test]
    fn a_refill_takes_no_head_past_its_room()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0x3000)).unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                2 * CHUNK + 12,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        // Two chunks fit the room, but not with the 13-page head.
        assert_eq!(refill.run().page_count, 2 * CHUNK);
        assert_eq!(refill.run().phys_base, 0x3000);
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 2);
    }

    #[test]
    fn a_refused_head_split_returns_the_whole_run_to_the_pool()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 4 * CHUNK + 13, 0x3000)).unwrap();
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                4,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split,
            )
            .unwrap();
        let mut runs = refill.split(|_, _| None);
        assert_eq!(runs.pages(), 4 * CHUNK + 13);
        pool.end_refill(&mut a, cache, 4, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 0);
        assert_eq!(pooled(&pool, &a), [run(1, 4 * CHUNK + 13, 0x3000)]);
        assert_eq!(
            (pool.free_pages(), pool.cached_pages()),
            (4 * CHUNK + 13, 0)
        );
    }

    #[test]
    fn a_refill_takes_no_more_than_the_room_and_is_not_selectable_in_flight()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0)).unwrap();
        assert!(
            pool.begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                CHUNK - 1,
                &NodeOrder::ONE_NODE,
                no_split
            )
            .is_none()
        );
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                3 * CHUNK + 5,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        assert_eq!(refill.run().page_count, 3 * CHUNK);
        // Free, but out of every selection's reach until it ends.
        assert_eq!(pool.free_pages(), 100 * CHUNK);
        assert_eq!(pool.selectable_pages(), 97 * CHUNK);
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 3);
        assert_eq!(pool.selectable_pages(), 100 * CHUNK);
    }

    #[test]
    fn a_refill_halves_its_room_until_a_run_covers_it()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 3 * CHUNK, 0)).unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        // 8 and 4 chunks find no run; 2 do.
        assert_eq!(refill.run().page_count, 2 * CHUNK);
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, cache, 8, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 2);
        let mut empty = FreePool::new(merge_all);
        let none = empty.add_cache(&mut a).unwrap();
        assert!(
            empty
                .begin_refill(
                    &mut a,
                    none,
                    8,
                    CacheFill::Mark,
                    u64::MAX,
                    &NodeOrder::ONE_NODE,
                    no_split
                )
                .is_none()
        );
        assert!(
            pool.begin_refill(
                &mut a,
                cache,
                0,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split
            )
            .is_none()
        );
    }

    /// The node class of a test run of cap `cap`: its hundreds.
    fn hundreds(cap: u64) -> u16
    {
        crate::pool::node_class(cap / 100)
    }

    // Defect caught: a refill that takes another node's run while its own
    // node holds one of a chunk, that falls back to a node other than the
    // nearest that holds a chunk, that halves its room down in a node holding
    // only runs below a chunk, or that reaches the none class before a node.
    #[test]
    fn a_refill_takes_its_own_node_first_then_the_nearest_with_a_chunk()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        pool.place_by(hundreds);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 100 * CHUNK, 0)).unwrap();
        pool.push(&mut a, run(101, 2 * CHUNK, 0x1000_0000)).unwrap();
        pool.push(&mut a, run(201, CHUNK - 1, 0x2000_0000)).unwrap();
        pool.push(&mut a, run(90_001, 100 * CHUNK, 0x3000_0000))
            .unwrap();
        // From node 1, node 2 is the nearest, then node 0.
        let order = NodeOrder::by_distance(1, 3, |_, to| if to == 2 { 15 } else { 30 });
        let mut caps = 10;
        let refill_from = |pool: &mut FreePool, a: &mut Arena<VecStore>, caps: &mut u64| {
            let refill = pool
                .begin_refill(
                    a,
                    cache,
                    8,
                    CacheFill::Mark,
                    u64::MAX,
                    &order,
                    splitter(caps),
                )
                .unwrap();
            let taken = refill.run();
            let mut runs = refill.split(splitter(caps));
            pool.end_refill(a, cache, 8, &mut runs);
            assert_eq!(runs.pop(), None);
            (taken.phys_base, taken.page_count)
        };
        // Node 1's two chunks, the room halved down to them.
        assert_eq!(
            refill_from(&mut pool, &mut a, &mut caps),
            (0x1000_0000, 2 * CHUNK)
        );
        // Node 1 is empty and node 2 holds no chunk: node 0, at the full room.
        assert_eq!(refill_from(&mut pool, &mut a, &mut caps), (0, 6 * CHUNK));
        assert_eq!(pool.cache_len(&a, cache), 8);
        let left = |class| {
            pool.largest_in(&a, class)
                .and_then(|c| crate::pool::pooled_of(&a, c))
                .map(|p| p.run())
        };
        assert_eq!(left(2), Some(run(201, CHUNK - 1, 0x2000_0000)));
        assert_eq!(
            left(crate::NODE_NONE).map(|r| r.page_count),
            Some(100 * CHUNK)
        );
        assert_eq!(left(0).map(|r| r.page_count), Some(94 * CHUNK));
    }

    // Defect caught: a refill that ends at the last node with no chunk while
    // a region no one node holds has one, or that reads a node's runs on a
    // pool that files them under one class.
    #[test]
    fn a_refill_falls_back_to_the_none_class_last()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        pool.place_by(hundreds);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, CHUNK - 1, 0)).unwrap();
        pool.push(&mut a, run(90_001, 3 * CHUNK, 0x3000_0000))
            .unwrap();
        let mut caps = 10;
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                8,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        assert_eq!(
            (refill.run().phys_base, refill.run().page_count),
            (0x3000_0000, 2 * CHUNK)
        );
    }

    #[test]
    fn a_refused_split_leaves_the_rest_whole_for_the_pool()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let cache = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 4 * CHUNK, 0)).unwrap();
        let refill = pool
            .begin_refill(
                &mut a,
                cache,
                4,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                no_split,
            )
            .unwrap();
        let mut splits = 0;
        let mut runs = refill.split(|_, _| {
            splits += 1;
            (splits == 1).then_some(50)
        });
        assert_eq!(runs.pages(), 4 * CHUNK);
        pool.end_refill(&mut a, cache, 4, &mut runs);
        assert_eq!(pool.cache_len(&a, cache), 1);
        assert_eq!(pooled(&pool, &a), [run(50, 3 * CHUNK, CHUNK_BYTES)]);
        assert_eq!(pool.free_pages(), 4 * CHUNK);
        assert_eq!(pool.cached_pages(), CHUNK);
    }

    #[test]
    fn a_drain_returns_every_cache_in_order_and_voids_a_refill_in_flight()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_all);
        let one = pool.add_cache(&mut a).unwrap();
        let two = pool.add_cache(&mut a).unwrap();
        pool.push(&mut a, run(1, 1, 0x15_0000)).unwrap();
        pool.push(&mut a, run(9, 8 * CHUNK, 0x100_0000)).unwrap();
        pool.cache_push(&mut a, one, run(2, CHUNK, 0x20_0000))
            .unwrap();
        pool.cache_push(&mut a, one, run(3, CHUNK, 0x10_0000))
            .unwrap();
        pool.cache_push(&mut a, two, run(4, CHUNK, 0x18_0000))
            .unwrap();
        let mut caps = 20;
        let refill = pool
            .begin_refill(
                &mut a,
                two,
                4,
                CacheFill::Mark,
                u64::MAX,
                &NodeOrder::ONE_NODE,
                splitter(&mut caps),
            )
            .unwrap();
        let in_flight = refill.run().page_count;
        let total = pool.free_pages();
        assert_eq!(pool.drain_caches(&mut a), 3 * CHUNK);
        assert_eq!((pool.cache_len(&a, one), pool.cache_len(&a, two)), (0, 0));
        assert_eq!(pool.listed_pages(), 0);
        assert_eq!(pool.cached_pages(), in_flight);
        assert_eq!(pool.free_pages(), total);
        let bases: Vec<u64> = pooled(&pool, &a).iter().map(|r| r.phys_base).collect();
        assert!(bases.windows(2).all(|w| w[0] < w[1]), "{bases:x?}");
        assert_eq!(bases.len(), 5);
        // The refill began before the drain: its runs go to the pool.
        let mut runs = refill.split(splitter(&mut caps));
        pool.end_refill(&mut a, two, 4, &mut runs);
        assert_eq!(pool.cache_len(&a, two), 0);
        // Its chunk runs merged back with the rest of the run they came from.
        assert_eq!(pooled(&pool, &a).len(), 5);
        assert!(
            pooled(&pool, &a)
                .iter()
                .any(|r| (r.phys_base, r.page_count) == (0x100_0000, 8 * CHUNK))
        );
        assert_eq!(pool.cached_pages(), 0);
        assert_eq!(pool.free_pages(), total);
        let sum: u64 = pooled(&pool, &a).iter().map(|r| r.page_count).sum();
        assert_eq!(sum, total);
        // Every run on the pool's list is selectable again.
        let grant = pool.select(
            &mut a,
            u32::try_from(CHUNK).unwrap(),
            crate::Fit::Contiguous,
            no_split,
        );
        grant.unwrap();
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// The most pages a count holds in the proof: far above any pool, and
    /// low enough that no sum of two overflows.
    const PAGES_BOUND: u64 = 1 << 40;

    fn any_pages() -> u64
    {
        let pages: u64 = kani::any();
        kani::assume(pages < PAGES_BOUND);
        pages
    }

    // Bounds: the take's compare-and-swap loop, which one thread runs once
    // (`crate::cas_update`), so an unwind of 2 proves it ends. Any pooled,
    // listed and cached pages, any take of at least one page, as a fault's,
    // and the room a shared fault checks (`crate::Ledger::fault_shared`):
    // the free pages outside `promised` at the selectable pages, with any
    // allowance and `promised`, less any floor.
    #[kani::proof]
    #[kani::unwind(2)]
    fn a_take_of_cached_pages_is_the_admission_at_the_pages_it_read()
    {
        let pool = FreePool::new(|_, _| false);
        let (pooled, listed, pages) = (any_pages(), any_pages(), any_pages());
        kani::assume(pages >= 1);
        let cached = listed + any_pages();
        pool.free_pages.store(pooled, Ordering::Relaxed);
        pool.listed.store(listed, Ordering::Relaxed);
        pool.cached.store(cached, Ordering::Relaxed);
        let (allowance, promised, floor) = (any_pages(), any_pages(), any_pages());
        let uncommitted_free = |selectable: u64| {
            (selectable + allowance)
                .saturating_sub(promised)
                .min(selectable)
        };
        let admitted = listed >= pages && uncommitted_free(pooled + listed) >= pages + floor;
        let taken = pool.reserve_listed(pages, |selectable| {
            uncommitted_free(selectable).saturating_sub(floor)
        });
        assert_eq!(taken, admitted, "a take and the admission differ");
        let moved = if taken { pages } else { 0 };
        assert_eq!(pool.listed.load(Ordering::Relaxed), listed - moved);
        assert_eq!(pool.cached.load(Ordering::Relaxed), cached - moved);
        assert_eq!(pool.free_pages.load(Ordering::Relaxed), pooled);
    }
}
