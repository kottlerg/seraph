// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pool/reserve.rs

//! Superpage windows: the free runs reserved for the chunks of a demand
//! region's 2 MiB windows (`services/memmgr/docs/memory-pool.md` § Superpage
//! windows).
//!
//! A fault on a chunk whose superpage window lies whole in its region and
//! holds no entry takes one free run of [`SUPERPAGE_PAGES`] pages starting at a
//! [`SUPERPAGE_BYTES`]-aligned physical address ([`FreePool::take_superpage`]),
//! carves the run of its own chunk, congruent with it, out of it, and
//! reserves the window's other chunks on the rest, held unsplit: each span of
//! reserved chunks lies on one run, in a slot of its own outside the pool's
//! trees, which the entry of the span's first chunk names
//! ([`crate::chunk::ChunkState::Reserved`]), and the window's record
//! ([`Node::Reserve`]) marks the chunks still reserved. A later fault on a
//! reserved chunk carves its run out of its span's with no selection
//! ([`crate::Ledger::take_reserved_chunk`]), so once every chunk of the window
//! is mapped its pages are one aligned run and the kernel maps them with one
//! large leaf.
//!
//! A reserved run is free: mapped nowhere, charged to no budget node, and
//! counted in the free and the selectable pages, as a cached run is
//! ([`FreePool::reserved_pages`]). Every selection that comes up short
//! releases reservations to the pool, the oldest window first
//! ([`FreePool::oldest_window`]), before it reports short, so a reservation
//! never fails a request the pool could meet. The window records are chained
//! from the pool in the order they were opened, each linking back through
//! [`ReserveNode::prev`], so the take or release of a window's last reserved
//! chunk unlinks its record in one step.

use core::sync::atomic::Ordering;

use super::{FreePool, NodeOrder, pooled_of};
use crate::arena::{Arena, NODE_NULL, Node, NodeIdx, ReserveNode, SlotStore};
use crate::{FreeRun, PAGE_SIZE, SUPERPAGE_BYTES, SUPERPAGE_PAGES};

/// The pages of one superpage run.
const SUPERPAGE: u64 = SUPERPAGE_PAGES as u64;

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

    /// Take a run of [`SUPERPAGE_PAGES`] pages starting at a
    /// [`SUPERPAGE_BYTES`]-aligned physical address off the pool, from the
    /// classes in `order`, the faulting thread's ([`NodeOrder`]), its own
    /// node's first. In each class the run [`FreePool::covering_in`] finds
    /// for a superpage is taken when it holds an aligned one, else the run it
    /// finds for twice that less a page, which always holds one: at most two
    /// descents a class. The pages below the aligned address are split off by
    /// `split` (the kernel's `memory_split`, as in
    /// [`FreePool::take_exactly`]) and go back to the pool. The run leaves the
    /// free pages, as a selection's does. `None`, changing nothing, when no
    /// class holds an aligned superpage, the arena has no free slot for the
    /// head, or a split is refused.
    pub fn take_superpage<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        order: &NodeOrder,
        mut split: impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<FreeRun>
    {
        // The head goes back to the pool in a slot of its own.
        if arena.available() == 0
        {
            return None;
        }
        for class in order.classes()
        {
            if self.sizes_of(class) == NODE_NULL
            {
                continue;
            }
            let Some((idx, head)) = self
                .covering_in(arena, class, SUPERPAGE)
                .and_then(|idx| holds_superpage(arena, idx))
                .or_else(|| {
                    self.covering_in(arena, class, SUPERPAGE.saturating_mul(2).saturating_sub(1))
                        .and_then(|idx| holds_superpage(arena, idx))
                })
            else
            {
                continue;
            };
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
                // A free slot was checked above, and `take_exactly` freed or
                // kept the run's own, so the push finds one.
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
            return Some(FreeRun {
                cap_slot: tail,
                page_count: SUPERPAGE,
                phys_base: phys_base.saturating_add(head_bytes),
            });
        }
        None
    }

    /// Open the record of a superpage window of the region whose slot is
    /// `reg`, `first` being the index in the region of its first chunk and
    /// `untaken` its chunks reserved ([`ReserveNode::untaken`]), at the end
    /// of the chain, and count it opened ([`FreePool::window_counts`]). The
    /// caller adds the pages of the runs it reserves for them
    /// ([`FreePool::add_reserved`]). `None` when the arena has no free slot.
    pub fn open_window<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        reg: NodeIdx,
        first: u64,
        untaken: u32,
    ) -> Option<NodeIdx>
    {
        let window = ReserveNode {
            reg,
            first,
            untaken,
            cut: false,
            prev: self.windows_tail,
        };
        let w = arena.alloc(Node::Reserve(window), NODE_NULL)?;
        if self.windows_tail == NODE_NULL
        {
            self.windows = w;
        }
        else
        {
            arena.set_next(self.windows_tail, w);
        }
        self.windows_tail = w;
        self.windows_opened = self.windows_opened.wrapping_add(1);
        Some(w)
    }

    /// Count `pages`, of runs held for windows' reserved chunks, in the
    /// reserved pages and the listed ones a selection reaches.
    pub fn add_reserved(&mut self, pages: u64)
    {
        *self.reserved.get_mut() = self.reserved_pages().saturating_add(pages);
        *self.listed.get_mut() = self.listed.load(Ordering::Relaxed).saturating_add(pages);
    }

    /// Take `pages`, of a run carved for a reserved chunk's fault, out of the
    /// reserved pages, so the fault's record of it moves its pages to the
    /// process as a selection's are.
    pub fn take_reserved(&mut self, pages: u64)
    {
        *self.reserved.get_mut() = self.reserved_pages().saturating_sub(pages);
        *self.listed.get_mut() = self.listed.load(Ordering::Relaxed).saturating_sub(pages);
    }

    /// Take `pages` out of the selectable pages and the reserved ones, for a
    /// run a fault carves for a reserved chunk with the ledger lock held
    /// shared, only when `room` of the selectable pages is at least `pages`:
    /// by the compare-and-swap of the listed pages that a shared take of a
    /// cached run makes too ([`FreePool::reserve_listed`]), so takes of
    /// either made at once never pass the room together. `room` must not
    /// fall as the selectable pages rise. Returns whether it took them;
    /// nothing changes when it did not.
    pub fn reserve_reserved(&self, pages: u64, room: impl Fn(u64) -> u64) -> bool
    {
        let taken = self.take_listed(pages, room);
        if taken
        {
            self.reserved.fetch_sub(pages, Ordering::Relaxed);
        }
        taken
    }

    /// Give back `pages` a [`FreePool::reserve_reserved`] took, whose run
    /// stays reserved, through a shared reference as that took them.
    pub fn unreserve_reserved(&self, pages: u64)
    {
        self.reserved.fetch_add(pages, Ordering::Relaxed);
        self.listed.fetch_add(pages, Ordering::Relaxed);
    }

    /// Release the run in slot `piece`, held for a span of a window's
    /// reserved chunks, to the pool: it is filed as [`FreePool::push_node`]
    /// files a run, merging with its neighbours, so the release needs no
    /// fresh slot, and moves from the reserved pages to the pool's. Returns
    /// its pages; `0`, changing nothing, for a slot that holds no run.
    pub fn release_piece<S: SlotStore>(&mut self, arena: &mut Arena<S>, piece: NodeIdx) -> u64
    {
        let Node::Run(run) = arena.get(piece).node
        else
        {
            return 0;
        };
        self.take_reserved(run.page_count);
        self.push_node(arena, piece);
        run.page_count
    }

    /// Drop one reserved chunk, whose entry a cut, a discard or a region's
    /// release retires, from the window whose record is `w`, the run of a
    /// span it heads released by the caller ([`FreePool::release_piece`]):
    /// the record counts its reserved chunks from then on and is marked cut
    /// ([`ReserveNode::cut`]), so no chunk of it is taken, and it is closed
    /// with its last reserved chunk.
    pub fn retire_reserved<S: SlotStore>(&mut self, arena: &mut Arena<S>, w: NodeIdx)
    {
        let Some(mut window) = window_record(arena, w)
        else
        {
            return;
        };
        window.untaken &= window.untaken.wrapping_sub(1);
        window.cut = true;
        arena.set_node(w, Node::Reserve(window));
        if window.untaken == 0
        {
            self.close_window(arena, w);
        }
    }

    /// Count a superpage window filled: the fault that took its last
    /// reserved chunk found it backed whole from one aligned run once its
    /// chunks were mapped ([`crate::Ledger::note_window_filled`]).
    pub const fn count_window_filled(&mut self)
    {
        self.windows_filled = self.windows_filled.wrapping_add(1);
    }

    /// The superpage windows opened so far, and the windows found filled,
    /// backed whole from one aligned run, as the fault that took a window's
    /// last reserved chunk ends ([`crate::Ledger::note_window_filled`]):
    /// counts that only move up, wrapping.
    #[must_use]
    pub const fn window_counts(&self) -> (u64, u64)
    {
        (self.windows_opened, self.windows_filled)
    }

    /// Unlink the record `w` from the chain and free its slot: one whose
    /// last reserved chunk was taken or retired, or a window released whole.
    /// A slot that holds no window record is left as it is.
    pub fn close_window<S: SlotStore>(&mut self, arena: &mut Arena<S>, w: NodeIdx)
    {
        let Some(window) = window_record(arena, w)
        else
        {
            return;
        };
        let next = arena.get(w).next;
        if window.prev == NODE_NULL
        {
            self.windows = next;
        }
        else
        {
            arena.set_next(window.prev, next);
        }
        if let Some(mut after) = window_record(arena, next)
        {
            after.prev = window.prev;
            arena.set_node(next, Node::Reserve(after));
        }
        else
        {
            self.windows_tail = window.prev;
        }
        arena.free(w);
    }

    /// The oldest window that holds a reserved chunk, its record's slot and
    /// the record: the first on the chain. `None` when no chunk is reserved.
    #[must_use]
    pub fn oldest_window<S: SlotStore>(&self, arena: &Arena<S>) -> Option<(NodeIdx, ReserveNode)>
    {
        window_record(arena, self.windows).map(|window| (self.windows, window))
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
        let taken = pool
            .take_superpage(&mut a, &NodeOrder::ONE_NODE, splitter(&mut next))
            .unwrap();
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
        let taken = pool
            .take_superpage(&mut a, &NodeOrder::ONE_NODE, splitter(&mut next))
            .unwrap();
        assert_eq!(taken.phys_base, 64 * MIB);
        assert_eq!(pool.free_pages(), 600 + 900 + 4000 - SUPERPAGE);
        // The best fit for a superpage holds one when its base is aligned.
        pool.push(&mut a, run(4, 520, 32 * MIB)).unwrap();
        let taken = pool
            .take_superpage(&mut a, &NodeOrder::ONE_NODE, splitter(&mut next))
            .unwrap();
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
            pool.take_superpage(&mut a, &NodeOrder::ONE_NODE, splitter(&mut next))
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
            pool.take_superpage(&mut a, &NodeOrder::ONE_NODE, |_, off| {
                // The run's own split past head and superpage succeeds; the
                // head's is refused.
                (off == (256 + SUPERPAGE) * PAGE_SIZE).then_some(7)
            })
            .is_none()
        );
        assert_eq!((pool.free_pages(), pool.run_count()), (1024, 2));
    }

    #[test]
    fn reserved_runs_count_as_free_and_selectable_until_taken_or_released()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        pool.push(&mut a, run(1, 4, 0)).unwrap();
        let chunk = u64::from(crate::DEMAND_CHUNK_PAGES);
        let w = pool.open_window(&mut a, 7, 32, 0b11).unwrap();
        let piece = a
            .alloc(Node::Run(run(11, 2 * chunk, 2 * MIB)), NODE_NULL)
            .unwrap();
        pool.add_reserved(2 * chunk);
        assert_eq!(pool.reserved_pages(), 2 * chunk);
        assert_eq!(pool.free_pages(), 4 + 2 * chunk);
        assert_eq!(pool.selectable_pages(), 4 + 2 * chunk);
        assert_eq!(pool.pooled_pages(), 4);
        assert_eq!(pool.window_counts(), (1, 0));
        let (oldest, window) = pool.oldest_window(&a).unwrap();
        assert_eq!(
            (oldest, window.reg, window.first, window.untaken, window.cut),
            (w, 7, 32, 0b11, false)
        );

        // A fault's take under an exclusive hold.
        pool.take_reserved(chunk);
        a.set_node(
            piece,
            Node::Run(run(12, chunk, 2 * MIB + crate::CHUNK_BYTES)),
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

        assert_eq!(pool.release_piece(&mut a, piece), chunk);
        assert_eq!((pool.reserved_pages(), pool.free_pages()), (0, 4 + chunk));
        assert_eq!(pool.pooled_pages(), 4 + chunk);
        // A slot that holds no run releases nothing.
        assert_eq!(pool.release_piece(&mut a, w), 0);
        pool.close_window(&mut a, w);
        assert!(pool.oldest_window(&a).is_none());
    }

    #[test]
    fn windows_close_in_any_order_and_the_oldest_open_one_is_first()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        let opened: Vec<NodeIdx> = (0..3u64)
            .map(|i| pool.open_window(&mut a, 1, i * 32, 1).unwrap())
            .collect();
        let first = |pool: &FreePool, a: &Arena<VecStore>| pool.oldest_window(a).map(|(w, _)| w);
        assert_eq!(first(&pool, &a), Some(opened[0]));
        // The middle one, then the oldest, then the last.
        pool.close_window(&mut a, opened[1]);
        assert_eq!(first(&pool, &a), Some(opened[0]));
        pool.close_window(&mut a, opened[0]);
        assert_eq!(first(&pool, &a), Some(opened[2]));
        let w = pool.open_window(&mut a, 1, 99, 1).unwrap();
        pool.close_window(&mut a, opened[2]);
        assert_eq!(first(&pool, &a), Some(w));
        pool.close_window(&mut a, w);
        assert!(first(&pool, &a).is_none());
        assert_eq!(pool.window_counts(), (4, 0));
    }

    #[test]
    fn a_retired_chunk_marks_its_window_cut_and_the_last_one_closes_it()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_none);
        let w = pool.open_window(&mut a, 1, 0, 0b1010).unwrap();
        pool.retire_reserved(&mut a, w);
        let (_, window) = pool.oldest_window(&a).unwrap();
        assert_eq!((window.untaken.count_ones(), window.cut), (1, true));
        pool.retire_reserved(&mut a, w);
        assert!(pool.oldest_window(&a).is_none());
    }
}
