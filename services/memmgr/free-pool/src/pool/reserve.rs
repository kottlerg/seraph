// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pool/reserve.rs

//! Superpage windows: the aligned runs held for the chunks of a demand
//! region's 2 MiB windows (`services/memmgr/docs/memory-pool.md` § Superpage
//! windows).
//!
//! A fault that opens a window takes one free run `W` of [`SUPERPAGE_PAGES`]
//! pages starting at a [`SUPERPAGE_BYTES`]-aligned physical address
//! ([`FreePool::take_superpage`]) and keeps it whole, under one cap, for the
//! life of the window: the window's record ([`Node::Reserve`]) holds `W`,
//! the mask of its reserved chunks and the count of the chunks a frame record
//! holds on it. A fault on a reserved chunk backs the chunk with its part of
//! `W`, on `W`'s cap at the part's offset, its frame record naming the
//! window's ([`crate::arena::FrameDesc::window`]), and clears the chunk's
//! bit, with no split; a chunk given back to its window sets it again. So a
//! window its process fills whole is one aligned run, which the kernel maps
//! with one large leaf. `W` goes back to the pool whole once nothing holds a
//! part of it, and is split only by a demotion, before a chunk's run leaves
//! the window alone ([`crate::Ledger::demote_window`]).
//!
//! The pages of a window's free chunks are free: mapped nowhere, charged to
//! no budget node, and counted in the free and the selectable pages, as a
//! cached run is ([`FreePool::reserved_pages`]). Every selection that comes
//! up short releases windows to the pool, the oldest first
//! ([`FreePool::oldest_window`]), before it reports short, so a window never
//! fails a request the pool could meet. The records of windows with a
//! reserved chunk are chained from the pool in the order they were opened,
//! each linking back through [`ReserveNode::prev`], so a release unlinks one
//! in one step; a shared fault that takes a window's last reserved chunk
//! leaves its record on the chain for the next exclusive turn to prune
//! ([`FreePool::prune_filled`]). The chain holds at most
//! [`crate::RESERVING_WINDOWS_MAX`] records ([`crate::Ledger::window_room`]),
//! so a walk of it is bounded.
//!
//! A window's run comes from one node class, the faulting thread's window
//! class ([`FreePool::window_class`]): its own node's, or, on a node with no
//! memory, the nearest node's that has some. Its record keeps the class
//! ([`ReserveNode::class`]), and only a thread of that window class takes a
//! reserved chunk's part of it.

use core::sync::atomic::Ordering;

use super::{FreePool, NodeOrder, pooled_of};
use crate::arena::{Arena, NODE_NULL, Node, NodeIdx, ReserveNode, SlotStore};
use crate::{FreeRun, PAGE_SIZE, SUPERPAGE_BYTES, SUPERPAGE_PAGES};

/// The pages of one superpage run.
const SUPERPAGE: u64 = SUPERPAGE_PAGES as u64;

/// The pages of the chunks of a window whose bits `mask` sets.
fn chunk_pages(mask: u32) -> u64
{
    u64::from(mask.count_ones()).saturating_mul(u64::from(crate::DEMAND_CHUNK_PAGES))
}

/// Pages from `phys_base` up to the next [`SUPERPAGE_BYTES`]-aligned
/// physical address: `0` for an aligned base.
const fn head_to_superpage(phys_base: u64) -> u64
{
    (SUPERPAGE_BYTES.wrapping_sub(phys_base % SUPERPAGE_BYTES) % SUPERPAGE_BYTES) / PAGE_SIZE
}

/// The window record slot `idx` holds, or `None` when it holds another node.
#[must_use]
pub fn window_record<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<ReserveNode>
{
    if let Node::Reserve(w) = arena.get(idx).node
    {
        Some(w)
    }
    else
    {
        None
    }
}

/// The pooled run at `idx` and the pages below its first
/// [`SUPERPAGE_BYTES`]-aligned physical address, when it holds a whole
/// aligned superpage past them.
fn holds_superpage<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<(NodeIdx, u64)>
{
    let run = pooled_of(arena, idx)?.run();
    let head = head_to_superpage(run.phys_base);
    (run.page_count >= head.saturating_add(SUPERPAGE)).then_some((idx, head))
}

impl FreePool
{
    /// Pages of the runs reserved for the chunks of superpage windows: free,
    /// and counted in [`FreePool::free_pages`] and
    /// [`FreePool::selectable_pages`], since every selection that comes up
    /// short releases them first.
    #[must_use]
    pub fn reserved_pages(&self) -> u64
    {
        self.reserved.load(Ordering::Relaxed)
    }

    /// The window class of a receive thread whose own node's class is
    /// `home`: the node class a superpage window its fault opens takes its
    /// run from ([`FreePool::take_superpage`]), and the only one whose
    /// windows' reserved chunks its faults take. It is `home` when a run has
    /// been filed under it, the node having memory ([`FreePool::class_filed`]),
    /// else the first node class of the thread's order, `order_of(home)`, that
    /// has had one, the nearest node with memory, where its refill and its
    /// selection take from too (`services/memmgr/docs/memory-pool.md` §
    /// Per-CPU caches); `home` when none has. [`crate::NODE_NONE`] is never a window
    /// class: its runs are no node's memory, local to no thread, and the RAM
    /// the kernel gives lies in one node (`CAP_INFO_MEMORY_NODE`), so a
    /// window class is a node, below [`crate::MAX_NODES`]. `order_of` is
    /// called only when `home` has no memory. On a pool of one node it is
    /// class 0.
    #[must_use]
    pub fn window_class(&self, home: u16, order_of: impl FnOnce(u16) -> NodeOrder) -> u8
    {
        let node = |class: u16| u8::try_from(class).ok();
        if self.place.is_none()
        {
            return 0;
        }
        if let Some(home) = node(home).filter(|&h| self.class_filed(u16::from(h)))
        {
            return home;
        }
        order_of(home)
            .classes()
            .find_map(|class| node(class).filter(|_| self.class_filed(class)))
            .or_else(|| node(home))
            .unwrap_or(0)
    }

    /// Take a run of [`SUPERPAGE_PAGES`] pages starting at a
    /// [`SUPERPAGE_BYTES`]-aligned physical address off the pool, from class
    /// `class` alone, the faulting thread's window class
    /// ([`FreePool::window_class`]), so a window is never taken from a node
    /// farther than the one its thread's chunks come from: the run
    /// [`FreePool::covering_in`] finds for a superpage when it holds an
    /// aligned one, else the run it finds for twice that less a page, which
    /// always holds one: at most two descents. The pages below the aligned
    /// address are split off by `split` (the kernel's `memory_split`, as in
    /// [`FreePool::take_exactly`]) and go back to the pool. The run leaves the
    /// free pages, as a selection's does. `None`, changing nothing, when the
    /// class holds no aligned superpage, the arena has no free slot for the
    /// head, or a split is refused.
    pub fn take_superpage<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        class: u8,
        mut split: impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<FreeRun>
    {
        let class = u16::from(class);
        // The head goes back to the pool in a slot of its own.
        if arena.available() == 0
        {
            return None;
        }
        let (idx, head) = self
            .covering_in(arena, class, SUPERPAGE)
            .and_then(|idx| holds_superpage(arena, idx))
            .or_else(|| {
                self.covering_in(arena, class, SUPERPAGE.saturating_mul(2).saturating_sub(1))
                    .and_then(|idx| holds_superpage(arena, idx))
            })?;
        let take = u32::try_from(head.saturating_add(SUPERPAGE)).ok()?;
        let (cap_slot, phys_base) = self.take_exactly(arena, idx, take, &mut split)?;
        if head == 0
        {
            return Some(FreeRun {
                cap_slot,
                page_count: SUPERPAGE,
                phys_base,
            });
        }
        let head_bytes = head.saturating_mul(PAGE_SIZE);
        let Some(tail) = split(cap_slot, head_bytes)
        else
        {
            // A free slot was checked above, and `take_exactly` freed or kept
            // the run's own, so the push finds one.
            let _ = self.push(
                arena,
                FreeRun {
                    cap_slot,
                    page_count: u64::from(take),
                    phys_base,
                },
            );
            return None;
        };
        // As above, the push finds a slot.
        let _ = self.push(
            arena,
            FreeRun {
                cap_slot,
                page_count: head,
                phys_base,
            },
        );
        Some(FreeRun {
            cap_slot: tail,
            page_count: SUPERPAGE,
            phys_base: phys_base.saturating_add(head_bytes),
        })
    }

    /// Open the record of a superpage window of the region whose slot is
    /// `reg` on the run `window` ([`FreePool::take_superpage`]), `first`
    /// being the index in the region of its first chunk and `free` its
    /// reserved chunks ([`ReserveNode::free`]), every other chunk held by the
    /// faulting one's frame record, and `class` the class `window` was taken
    /// from ([`ReserveNode::class`]), at the end of the chain, and
    /// count it opened ([`FreePool::window_counts`]) and its free chunks'
    /// pages reserved ([`FreePool::add_reserved`]). `None`, changing nothing,
    /// when the arena has no free slot.
    pub fn open_window<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        (reg, first, class): (NodeIdx, u64, u8),
        window: FreeRun,
        free: u32,
    ) -> Option<NodeIdx>
    {
        let record = ReserveNode {
            reg,
            first,
            cap_slot: window.cap_slot,
            phys_base: window.phys_base,
            class,
            free,
            // The faulting chunk is the one chunk not reserved.
            held: 1,
            span: crate::SUPERPAGE_SPAN,
            chained: false,
            prev: NODE_NULL,
        };
        let w = arena.alloc(Node::Reserve(record), NODE_NULL)?;
        if free != 0
        {
            self.chain(arena, w);
        }
        self.windows_opened = self.windows_opened.wrapping_add(1);
        self.add_reserved(chunk_pages(free));
        Some(w)
    }

    /// Link the record `w` at the end of the chain, the newest, unless it is
    /// on it.
    pub fn chain<S: SlotStore>(&mut self, arena: &mut Arena<S>, w: NodeIdx)
    {
        let Some(mut record) = window_record(arena, w).filter(|r| !r.chained)
        else
        {
            return;
        };
        record.prev = self.windows_tail;
        record.chained = true;
        arena.set_node(w, Node::Reserve(record));
        arena.set_next(w, NODE_NULL);
        if self.windows_tail == NODE_NULL
        {
            self.windows = w;
        }
        else
        {
            arena.set_next(self.windows_tail, w);
        }
        self.windows_tail = w;
        self.windows_chained = self.windows_chained.saturating_add(1);
    }

    /// The window records on the chain ([`FreePool::chain`]).
    #[must_use]
    pub const fn chained_windows(&self) -> u64
    {
        self.windows_chained
    }

    /// Unlink the record `w` from the chain when it is on it; the record
    /// stays in its slot.
    pub fn unchain<S: SlotStore>(&mut self, arena: &mut Arena<S>, w: NodeIdx)
    {
        let Some(mut record) = window_record(arena, w).filter(|r| r.chained)
        else
        {
            return;
        };
        let next = arena.get(w).next;
        if record.prev == NODE_NULL
        {
            self.windows = next;
        }
        else
        {
            arena.set_next(record.prev, next);
        }
        if let Some(mut after) = window_record(arena, next)
        {
            after.prev = record.prev;
            arena.set_node(next, Node::Reserve(after));
        }
        else
        {
            self.windows_tail = record.prev;
        }
        record.prev = NODE_NULL;
        record.chained = false;
        arena.set_node(w, Node::Reserve(record));
        arena.set_next(w, NODE_NULL);
        self.windows_chained = self.windows_chained.saturating_sub(1);
    }

    /// Count `pages`, of chunks free in their windows' runs, in the reserved
    /// pages and the listed ones a selection reaches.
    pub fn add_reserved(&mut self, pages: u64)
    {
        *self.reserved.get_mut() = self.reserved_pages().saturating_add(pages);
        *self.listed.get_mut() = self.listed.load(Ordering::Relaxed).saturating_add(pages);
    }

    /// Take `pages` out of the reserved pages and the listed ones: a chunk's
    /// part of its window's run that a frame record holds from now on, or a
    /// window's run that leaves the window ([`FreePool::return_window`]).
    pub fn take_reserved(&mut self, pages: u64)
    {
        *self.reserved.get_mut() = self.reserved_pages().saturating_sub(pages);
        *self.listed.get_mut() = self.listed.load(Ordering::Relaxed).saturating_sub(pages);
    }

    /// Take `pages` out of the selectable pages and the reserved ones, for a
    /// chunk a fault takes from its window with the ledger lock held shared,
    /// only when `room` of the selectable pages is at least `pages`: by the
    /// compare-and-swap of the listed pages that a shared take of a cached run
    /// makes too ([`FreePool::reserve_listed`]), so takes of either made at
    /// once never pass the room together. `room` must not fall as the
    /// selectable pages rise. Returns whether it took them; nothing changes
    /// when it did not.
    pub fn reserve_reserved(&self, pages: u64, room: impl Fn(u64) -> u64) -> bool
    {
        let taken = self.take_listed(pages, room);
        if taken
        {
            self.reserved.fetch_sub(pages, Ordering::Relaxed);
        }
        taken
    }

    /// Give back `pages` a [`FreePool::reserve_reserved`] took, whose chunk
    /// stays free in its window, through a shared reference as that took them.
    pub fn unreserve_reserved(&self, pages: u64)
    {
        self.reserved.fetch_add(pages, Ordering::Relaxed);
        self.listed.fetch_add(pages, Ordering::Relaxed);
    }

    /// Give the run of the window whose record is `w` back to the pool, no
    /// frame record holding any part of it: the record leaves the chain, the
    /// run, `W` or what a refused split left of it ([`ReserveNode::span`]),
    /// moves from the reserved pages to the pool's, filed in the record's slot
    /// as [`FreePool::push_node`] files a run, so the return needs no fresh
    /// slot. Returns its pages; `0`, changing nothing, for a slot that holds no
    /// record.
    pub fn return_window<S: SlotStore>(&mut self, arena: &mut Arena<S>, w: NodeIdx) -> u64
    {
        let Some(record) = window_record(arena, w)
        else
        {
            return 0;
        };
        self.unchain(arena, w);
        self.take_reserved(chunk_pages(record.free));
        let pages = u64::from(record.span).saturating_mul(u64::from(crate::DEMAND_CHUNK_PAGES));
        arena.set_node(
            w,
            Node::Run(FreeRun {
                cap_slot: record.cap_slot,
                page_count: pages,
                phys_base: record.phys_base,
            }),
        );
        self.push_node(arena, w);
        pages
    }

    /// Close the record `w` of a window none of whose run is left: off the
    /// chain, its slot freed.
    pub fn close_window<S: SlotStore>(&mut self, arena: &mut Arena<S>, w: NodeIdx)
    {
        if window_record(arena, w).is_some()
        {
            self.unchain(arena, w);
            arena.free(w);
        }
    }

    /// Count a superpage window filled: a fault took its last reserved chunk,
    /// and every chunk of it is backed by its one aligned run. A fault with
    /// the ledger lock held shared counts it too, so the count is atomic.
    pub fn count_window_filled(&self)
    {
        self.windows_filled.fetch_add(1, Ordering::Relaxed);
    }

    /// Note that a fault with the ledger lock held shared took a window's
    /// last reserved chunk: the window's record stays on the chain, which
    /// only an exclusive holder writes, for the next to unlink
    /// ([`FreePool::prune_filled`]).
    pub fn note_shared_last_take(&self)
    {
        self.filled_pending.fetch_add(1, Ordering::Relaxed);
    }

    /// The superpage windows opened so far, and the windows filled: counts
    /// that only move up, wrapping.
    #[must_use]
    pub fn window_counts(&self) -> (u64, u64)
    {
        (
            self.windows_opened,
            self.windows_filled.load(Ordering::Relaxed),
        )
    }

    /// Unlink from the chain each record a fault with the ledger lock held
    /// shared left with no reserved chunk ([`FreePool::note_shared_last_take`]):
    /// a walk of the chain, at most [`crate::RESERVING_WINDOWS_MAX`] records,
    /// only when such a fault came since the last prune. Each exclusive turn
    /// calls it, so the chain holds the records of windows with a reserved
    /// chunk and those of the windows filled since.
    pub fn prune_filled<S: SlotStore>(&mut self, arena: &mut Arena<S>)
    {
        if *self.filled_pending.get_mut() == 0
        {
            return;
        }
        *self.filled_pending.get_mut() = 0;
        let mut at = self.windows;
        while let Some(record) = window_record(arena, at)
        {
            let next = arena.get(at).next;
            if record.free == 0
            {
                self.unchain(arena, at);
            }
            at = next;
        }
    }

    /// The oldest window that holds a reserved chunk, its record's slot and
    /// the record: the first on the chain once filled records are pruned
    /// ([`FreePool::prune_filled`]). `None` when no window does.
    #[must_use]
    pub fn oldest_window<S: SlotStore>(&self, arena: &Arena<S>) -> Option<(NodeIdx, ReserveNode)>
    {
        let mut at = self.windows;
        while let Some(record) = window_record(arena, at)
        {
            if record.free != 0
            {
                return Some((at, record));
            }
            at = arena.get(at).next;
        }
        None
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

    const fn merge_none(_: u64, _: u64) -> bool
    {
        false
    }

    /// A split that hands out fresh cap slots from `next`.
    fn splitter(next: &mut u64) -> impl FnMut(u64, u64) -> Option<u64> + '_
    {
        move |_, _| {
            *next += 1;
            Some(*next)
        }
    }

    const MIB: u64 = 0x10_0000;

    #[test]
    fn a_superpage_is_taken_aligned_and_its_head_and_tail_stay_pooled()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        // 1 MiB below the first 2 MiB boundary: a head of 256 pages.
        pool.push(&mut a, run(1, 1024, MIB)).unwrap();
        let mut next = 100;
        let taken = pool.take_superpage(&mut a, 0, splitter(&mut next)).unwrap();
        assert_eq!((taken.page_count, taken.phys_base), (SUPERPAGE, 2 * MIB));
        assert_eq!(taken.phys_base % SUPERPAGE_BYTES, 0);
        assert_eq!(pool.free_pages(), 1024 - SUPERPAGE);
        assert_eq!(pool.run_count(), 2);
        assert_eq!(pool.reserved_pages(), 0);
    }

    #[test]
    fn a_superpage_comes_from_the_best_fit_else_the_best_fit_for_twice_less_a_page()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        // 600 pages from 1 page past 2 MiB: its first aligned address is 511
        // pages in, so it holds no aligned superpage.
        pool.push(&mut a, run(1, 600, 2 * MIB + 0x1000)).unwrap();
        // 900 pages from 9 MiB hold one at 10 MiB, but the best fit for
        // 1023 pages is the next run.
        pool.push(&mut a, run(2, 900, 9 * MIB)).unwrap();
        pool.push(&mut a, run(3, 4000, 64 * MIB)).unwrap();
        let mut next = 100;
        let taken = pool.take_superpage(&mut a, 0, splitter(&mut next)).unwrap();
        assert_eq!(taken.phys_base, 64 * MIB);
        assert_eq!(pool.free_pages(), 600 + 900 + 4000 - SUPERPAGE);
        // The best fit for a superpage holds one when its base is aligned.
        pool.push(&mut a, run(4, 520, 32 * MIB)).unwrap();
        let taken = pool.take_superpage(&mut a, 0, splitter(&mut next)).unwrap();
        assert_eq!(taken.phys_base, 32 * MIB);
    }

    #[test]
    fn no_superpage_is_taken_when_no_run_holds_an_aligned_one()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        pool.push(&mut a, run(1, 1000, 2 * MIB + 0x1000)).unwrap();
        pool.push(&mut a, run(2, SUPERPAGE - 1, 8 * MIB)).unwrap();
        let mut next = 100;
        assert!(
            pool.take_superpage(&mut a, 0, splitter(&mut next))
                .is_none()
        );
        assert_eq!(pool.free_pages(), 1000 + SUPERPAGE - 1);
        assert_eq!(pool.run_count(), 2);
    }

    #[test]
    fn a_refused_head_split_leaves_the_pool_whole()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        pool.push(&mut a, run(1, 1024, MIB)).unwrap();
        assert!(
            pool.take_superpage(&mut a, 0, |_, off| {
                // The run's own split past head and superpage succeeds; the
                // head's is refused.
                (off == (256 + SUPERPAGE) * PAGE_SIZE).then_some(7)
            })
            .is_none()
        );
        assert_eq!((pool.free_pages(), pool.run_count()), (1024, 2));
    }

    #[test]
    fn reserved_runs_count_as_free_and_selectable_until_taken_or_returned()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        pool.push(&mut a, run(1, 4, 0)).unwrap();
        let chunk = u64::from(crate::DEMAND_CHUNK_PAGES);
        let w = pool
            .open_window(&mut a, (7, 32, 0), run(11, SUPERPAGE, 2 * MIB), 0b11)
            .unwrap();
        assert_eq!(pool.reserved_pages(), 2 * chunk);
        assert_eq!(pool.free_pages(), 4 + 2 * chunk);
        assert_eq!(pool.selectable_pages(), 4 + 2 * chunk);
        assert_eq!(pool.pooled_pages(), 4);
        assert_eq!(pool.window_counts(), (1, 0));
        let (oldest, window) = pool.oldest_window(&a).unwrap();
        assert_eq!(
            (oldest, window.reg, window.first, window.free, window.span),
            (w, 7, 32, 0b11, crate::SUPERPAGE_SPAN)
        );
        assert_eq!((window.cap_slot, window.phys_base), (11, 2 * MIB));

        // A fault's take under an exclusive hold: chunk 1's part of the run
        // is held from now on.
        pool.take_reserved(chunk);
        a.set_node(
            w,
            Node::Reserve(ReserveNode {
                free: 0b01,
                ..window
            }),
        );
        assert_eq!(
            (pool.reserved_pages(), pool.free_pages()),
            (chunk, 4 + chunk)
        );
        // A take under a shared hold checks its bound and the pages reserved.
        assert!(!pool.reserve_reserved(chunk, |_| chunk - 1));
        assert!(!pool.reserve_reserved(2 * chunk, |selectable| selectable));
        assert!(pool.reserve_reserved(chunk, |selectable| {
            assert_eq!(selectable, 4 + chunk);
            selectable
        }));
        assert_eq!(pool.reserved_pages(), 0);
        pool.unreserve_reserved(chunk);
        assert_eq!(pool.reserved_pages(), chunk);

        // Nothing held on it any more, the run goes back whole in the
        // record's slot, and its pages are the pool's.
        assert_eq!(pool.return_window(&mut a, w), SUPERPAGE);
        assert_eq!(pool.reserved_pages(), 0);
        assert_eq!(pool.pooled_pages(), 4 + SUPERPAGE);
        assert_eq!(pool.free_pages(), 4 + SUPERPAGE);
        assert!(pool.oldest_window(&a).is_none());
        // A slot that holds no record returns nothing.
        assert_eq!(pool.return_window(&mut a, w), 0);
    }

    #[test]
    fn windows_close_in_any_order_and_the_oldest_open_one_is_first()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        let open = |pool: &mut FreePool, a: &mut Arena<VecStore>, first: u64| {
            pool.open_window(a, (1, first, 0), run(first, SUPERPAGE, first * MIB), 1)
                .unwrap()
        };
        let opened: Vec<NodeIdx> = (0..3u64).map(|i| open(&mut pool, &mut a, i * 32)).collect();
        let first = |pool: &FreePool, a: &Arena<VecStore>| pool.oldest_window(a).map(|(w, _)| w);
        assert_eq!(first(&pool, &a), Some(opened[0]));
        // The middle one, then the oldest, then the last.
        pool.close_window(&mut a, opened[1]);
        assert_eq!(first(&pool, &a), Some(opened[0]));
        pool.close_window(&mut a, opened[0]);
        assert_eq!(first(&pool, &a), Some(opened[2]));
        let w = open(&mut pool, &mut a, 99);
        pool.close_window(&mut a, opened[2]);
        assert_eq!(first(&pool, &a), Some(w));
        pool.close_window(&mut a, w);
        assert!(first(&pool, &a).is_none());
        assert_eq!(pool.window_counts(), (4, 0));
    }

    // A fault with the ledger lock held shared that takes a window's last
    // reserved chunk leaves its record, which reserves no chunk, on the chain;
    // the next exclusive holder's prune unlinks it, the record staying for
    // its window's run, and the oldest window skips it meanwhile.
    #[test]
    fn a_shared_fill_leaves_its_record_to_the_prune_which_unlinks_it()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        let filled = pool
            .open_window(&mut a, (1, 0, 0), run(1, SUPERPAGE, 2 * MIB), 0b1)
            .unwrap();
        let open = pool
            .open_window(&mut a, (1, 32, 0), run(2, SUPERPAGE, 4 * MIB), 0b1)
            .unwrap();
        let record = window_record(&a, filled).unwrap();
        a.set_node(filled, Node::Reserve(ReserveNode { free: 0, ..record }));
        pool.note_shared_last_take();
        assert_eq!(pool.chained_windows(), 2);
        assert_eq!(pool.oldest_window(&a).map(|(w, _)| w), Some(open));
        let slots = a.free_count();
        pool.prune_filled(&mut a);
        assert!(!window_record(&a, filled).unwrap().chained);
        assert_eq!(a.free_count(), slots);
        assert_eq!(pool.chained_windows(), 1);
        assert_eq!(pool.oldest_window(&a).map(|(w, _)| w), Some(open));
        // A prune with no shared fill since walks nothing.
        pool.prune_filled(&mut a);
        assert!(window_record(&a, open).unwrap().chained);
        assert_eq!(pool.chained_windows(), 1);
    }

    /// Classes of the runs of the class tests: caps below 10 are node 0's,
    /// below 20 node 1's, and the others node 2's.
    const fn three_nodes(cap: u64) -> u16
    {
        if cap < 10
        {
            0
        }
        else if cap < 20
        {
            1
        }
        else
        {
            2
        }
    }

    // Defect caught: a window's run taken from a farther node while the
    // faulting thread's own node holds chunk-sized runs, which put all 32
    // chunks of the window on a remote node.
    #[test]
    fn a_superpage_is_taken_from_the_given_class_alone()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        pool.place_by(three_nodes);
        // Node 0 holds chunk-sized runs and no aligned superpage; node 1
        // holds one.
        pool.push(&mut a, run(1, 600, 2 * MIB + 0x1000)).unwrap();
        pool.push(&mut a, run(11, 4000, 64 * MIB)).unwrap();
        let mut next = 100;
        assert!(
            pool.take_superpage(&mut a, 0, splitter(&mut next))
                .is_none()
        );
        assert_eq!((pool.free_pages(), pool.run_count()), (4600, 2));
        let taken = pool.take_superpage(&mut a, 1, splitter(&mut next)).unwrap();
        assert_eq!(taken.phys_base, 64 * MIB);
        assert!(
            pool.take_superpage(&mut a, 2, splitter(&mut next))
                .is_none()
        );
    }

    // Defect caught: a thread on a node with no memory left without windows,
    // or one whose node has memory given a window class elsewhere.
    #[test]
    fn the_window_class_is_the_home_node_else_the_nearest_with_memory()
    {
        // Node 2 is nearer to node 0 than node 1 is.
        let order = |home: u16| {
            NodeOrder::by_distance(u32::from(home), 3, |from, to| {
                if from.abs_diff(to) == 2 { 15 } else { 20 }
            })
        };
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        pool.place_by(three_nodes);
        pool.push(&mut a, run(11, 64, 0)).unwrap();
        pool.push(&mut a, run(21, 64, 4 * MIB)).unwrap();
        // Node 0 has no memory: its nearest node with memory.
        assert_eq!(pool.window_class(0, order), 2);
        // A node with memory is its own window class, its order not read.
        let read = core::cell::Cell::new(false);
        let watched = |home: u16| {
            read.set(true);
            order(home)
        };
        assert_eq!(pool.window_class(1, watched), 1);
        assert!(!read.get());
        // A node whose runs have all left the pool still has memory.
        let mut next = 100;
        let only = pool.covering_in(&a, 1, 64).unwrap();
        assert!(
            pool.take_exactly(&mut a, only, 64, splitter(&mut next))
                .is_some()
        );
        assert_eq!(pool.window_class(1, order), 1);
        // On a pool of one node every thread's window class is class 0.
        let one = FreePool::new(merge_none);
        assert_eq!(one.window_class(3, order), 0);
        // Memory no node holds is no window class: with no node's memory
        // filed, a thread keeps its own node's class and opens no window.
        let mut none = FreePool::new(merge_none);
        none.place_by(|_| crate::NODE_NONE);
        none.push(&mut a, run(31, 64, 8 * MIB)).unwrap();
        assert!(none.class_filed(crate::NODE_NONE));
        assert_eq!(none.window_class(1, order), 1);
    }
}
