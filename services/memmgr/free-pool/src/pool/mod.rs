// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pool/mod.rs

//! The free pool: arena-backed free runs, filed by physical base and by size.
//!
//! Each run is a [`Node::Pooled`] slot in two structures at once. One is the
//! address tree, an AA tree (a balanced binary search tree) ordered by
//! `phys_base` and threaded through the runs' own slots, so a run finds its
//! physical neighbours, joins the pool and leaves it in `O(log P)` steps, P
//! the runs, with no slot beyond its own. A run that joins merges with each
//! neighbour it is adjacent to, when the kernel accepts the merge, so the pool
//! needs no coalescing pass. The other is the list of the run's size class: a
//! two-level segregated fit, whose classes split each power of two of pages
//! into [`CLASS_SPLIT`] equal parts, with a bitmap of the non-empty classes
//! of each power and a bitmap of the non-empty powers. A selection reads one
//! class head and finds the next non-empty class above it by the bitmaps, so
//! its steps do not depend on how many runs the pool holds or the order they
//! came back in. The run count is bounded by the arena, that is by RAM, not by
//! a constant. Grant selection ([`FreePool::select`]) lives here too so its
//! fit and partial-grant rules are host-tested. See
//! `services/memmgr/docs/memory-pool.md` § Free-Pool Data Structure and
//! § Allocation.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall_abi::{MSG_CAP_SLOTS_MAX, PAGE_SIZE};

use crate::FreeRun;
use crate::arena::{Arena, NODE_NULL, Node, NodeIdx, SlotStore};

mod cache;

pub use cache::{CACHE_CHUNKS_MAX, CACHE_POOL_SHARE, Refill, RefillRuns, cache_bound};

/// Runs one grant reply can carry: the IPC reply-side cap-slot capacity.
pub const MAX_GRANT_RUNS: usize = MSG_CAP_SLOTS_MAX;

/// One granted entry: `(cap_slot, page_count, phys_base)`.
pub type GrantEntry = (u64, u32, u64);

/// A selection: the granted entries, `count` of them valid. Its page total
/// MAY be below the request for a best-effort grant (see
/// [`FreePool::select`]).
#[derive(Clone, Copy, Debug)]
pub struct Grant
{
    pub entries: [GrantEntry; MAX_GRANT_RUNS],
    pub count: usize,
}

impl Grant
{
    /// The valid entries.
    #[must_use]
    pub fn entries(&self) -> &[GrantEntry]
    {
        self.entries.get(..self.count).unwrap_or(&self.entries)
    }
}

/// How a selection may cover a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit
{
    /// One run covering the whole request (`REQUIRE_CONTIGUOUS`).
    Contiguous,
    /// Any runs, up to [`MAX_GRANT_RUNS`], possibly covering less than the
    /// request (a partial grant).
    BestEffort,
    /// One run: the whole request when a run covers it, else the largest run
    /// whole, which then covers less than the request (a demand fault's
    /// fallback on a fragmented pool).
    UpTo,
}

/// Why a selection found nothing to grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectError
{
    /// No single run covers a `REQUIRE_CONTIGUOUS` request, or its split
    /// failed; for [`Fit::UpTo`], the pool is empty or the covering run's
    /// split failed.
    Contiguous,
    /// The pool's free pages do not cover a best-effort request, or no run
    /// could be taken.
    BestEffort,
}

/// A run on the free pool, with its node in the address tree and on its size
/// class's list: the run's cap, base and page count; its node's level in the
/// tree, in the page-count word's top bits ([`LEVEL_SHIFT`]); its left child
/// in the tree, its right child being the slot's `next` link; and its
/// neighbours on its class's list. [`NODE_NULL`] ends each link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PooledRun
{
    cap_slot: u64,
    phys_base: u64,
    pages: u64,
    left: NodeIdx,
    class_prev: NodeIdx,
    class_next: NodeIdx,
}

/// The bit of a pooled run's page-count word at which its node's level in the
/// address tree starts. A run's bytes lie in the address space, so its page
/// count is below `2^52`; the level, at most 65 for the at most `2^64` nodes
/// a tree can hold, fits the 8 bits above.
const LEVEL_SHIFT: u32 = 56;

/// The page-count bits of a pooled run's page-count word.
const PAGES_MASK: u64 = (1 << LEVEL_SHIFT) - 1;

// Every page count a run's bytes can have fits below the level.
const _: () = assert!(u64::MAX / PAGE_SIZE <= PAGES_MASK);

impl PooledRun
{
    /// `run` as a node of level 1 with no children, on no class list.
    const fn leaf(run: FreeRun) -> Self
    {
        Self {
            cap_slot: run.cap_slot,
            phys_base: run.phys_base,
            pages: (run.page_count & PAGES_MASK) | (1 << LEVEL_SHIFT),
            left: NODE_NULL,
            class_prev: NODE_NULL,
            class_next: NODE_NULL,
        }
    }

    /// The run.
    #[must_use]
    pub const fn run(&self) -> FreeRun
    {
        FreeRun {
            cap_slot: self.cap_slot,
            page_count: self.pages & PAGES_MASK,
            phys_base: self.phys_base,
        }
    }

    /// Replace the run, keeping the node's level and links.
    const fn set_run(&mut self, run: FreeRun)
    {
        self.cap_slot = run.cap_slot;
        self.phys_base = run.phys_base;
        self.pages = (run.page_count & PAGES_MASK) | (self.pages & !PAGES_MASK);
    }

    /// The node's level in the address tree.
    const fn level(&self) -> u64
    {
        self.pages.wrapping_shr(LEVEL_SHIFT)
    }

    /// Set the node's level in the address tree.
    const fn set_level(&mut self, level: u64)
    {
        self.pages = (self.pages & PAGES_MASK) | level.wrapping_shl(LEVEL_SHIFT);
    }
}

/// The deepest path from the address tree's root the tree's operations
/// record. An AA tree of n nodes is at most `2 * log2(n + 1)` deep, and the
/// arena holds fewer than `2^58` slots of 64 bytes in a 64-bit address space,
/// so no tree is deeper than 116.
const PATH_MAX: usize = 128;

// The bound above: 2 * log2 of the slots a 64-bit address space holds.
const _: () =
    assert!(2 * (u64::BITS - crate::arena::SLOT_SIZE.trailing_zeros()) as usize <= PATH_MAX);

/// The child of a node of the address tree a path goes on to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side
{
    Left,
    Right,
}

/// A path from the address tree's root: the nodes passed, and for each
/// whether the path went on to its right child.
struct Path
{
    nodes: [NodeIdx; PATH_MAX],
    right: u128,
    len: usize,
}

// One direction bit per node of a path.
const _: () = assert!(PATH_MAX == u128::BITS as usize);

impl Path
{
    const fn new() -> Self
    {
        Self {
            nodes: [NODE_NULL; PATH_MAX],
            right: 0,
            len: 0,
        }
    }

    /// Add `node` to the path, with the side the path leaves it by.
    #[expect(
        clippy::unreachable,
        reason = "an AA tree of the slots an address space holds is at most 116 deep (PATH_MAX); a deeper path means the tree's links are corrupt"
    )]
    fn push(&mut self, node: NodeIdx, side: Side)
    {
        let Some(slot) = self.nodes.get_mut(self.len)
        else
        {
            unreachable!("free pool: address tree deeper than PATH_MAX");
        };
        *slot = node;
        let bit = 1u128.wrapping_shl(u32::try_from(self.len).unwrap_or(0));
        self.right = match side
        {
            Side::Left => self.right & !bit,
            Side::Right => self.right | bit,
        };
        self.len = self.len.saturating_add(1);
    }

    /// The `i`th node of the path and the side it leaves it by.
    fn get(&self, i: usize) -> (NodeIdx, Side)
    {
        let node = self.nodes.get(i).copied().unwrap_or(NODE_NULL);
        let bit = 1u128.wrapping_shl(u32::try_from(i).unwrap_or(0));
        let side = if self.right & bit == 0
        {
            Side::Left
        }
        else
        {
            Side::Right
        };
        (node, side)
    }

    /// Replace the `i`th node, keeping its side.
    fn replace(&mut self, i: usize, node: NodeIdx)
    {
        if let Some(slot) = self.nodes.get_mut(i)
        {
            *slot = node;
        }
    }

    /// Take the last node off the path.
    fn pop(&mut self) -> Option<NodeIdx>
    {
        self.len = self.len.checked_sub(1)?;
        self.nodes.get(self.len).copied()
    }
}

/// Size classes per power of two of pages, as a power of two: each power
/// `[2^k, 2^(k+1))` with `k >= CLASS_SPLIT_BITS` splits into [`CLASS_SPLIT`]
/// classes of equal width, and every count below `2 * CLASS_SPLIT` pages is a
/// class of its own.
const CLASS_SPLIT_BITS: u32 = 3;

/// Size classes per power of two of pages.
pub const CLASS_SPLIT: usize = 1 << CLASS_SPLIT_BITS;

/// [`CLASS_SPLIT`] as a page count.
const SPLIT_PAGES: u64 = 1 << CLASS_SPLIT_BITS;

/// Rows of classes: row 0 holds the counts below [`CLASS_SPLIT`], one page
/// each, and row `k - CLASS_SPLIT_BITS + 1` the power `2^k`, up to the
/// largest power a `u64` page count has (`k = 63`). A power of two, so a row
/// number the row bitmap yields indexes the class bitmaps without a bound
/// check; the rows past the last are always empty.
const ROWS: usize = 64;

/// Size classes: [`CLASS_SPLIT`] per row.
const CLASSES: usize = ROWS * CLASS_SPLIT;

/// A class word with only the bit past its last class set: the count of
/// trailing zeros of a word that holds no class at or above some column, with
/// this bit added, is [`CLASS_SPLIT`], so the count needs no test for zero.
const PAST_ROW: u64 = 1 << SPLIT_PAGES;

/// The size class of a run of `pages` pages: `row * CLASS_SPLIT + column`,
/// where the row is the power of two the count lies in and the column the
/// part of it. Computed without a branch on the count. A count of 0, which no
/// run has, falls in class 0.
#[must_use]
pub fn class_of(pages: u64) -> usize
{
    // The highest set bit of `pages`, at least `CLASS_SPLIT_BITS`: the
    // power the count lies in, with the counts below `CLASS_SPLIT` taken as
    // that power's.
    let top = 63u32.wrapping_sub((pages | SPLIT_PAGES).leading_zeros());
    let shift = top.wrapping_sub(CLASS_SPLIT_BITS);
    // 1 for a count at or above `CLASS_SPLIT`, whose row follows its power;
    // 0 for one below, all in row 0.
    let above = pages.wrapping_shr(top) & 1;
    let row = u64::from(shift).wrapping_add(above);
    let column = pages.wrapping_shr(shift) & (SPLIT_PAGES - 1);
    // `row <= 61` and `column < CLASS_SPLIT`, so the class is below `CLASSES`
    // and the conversion is exact.
    usize::try_from(row.wrapping_mul(SPLIT_PAGES).wrapping_add(column)).unwrap_or(0)
}

/// The row of class `class`: the power of two of its page counts.
const fn row_of(class: usize) -> usize
{
    class.wrapping_shr(CLASS_SPLIT_BITS)
}

/// The bit of class `class` in its row's class word.
fn column_bit(class: usize) -> u8
{
    // Below `CLASS_SPLIT`, so the conversion is exact.
    1u8.wrapping_shl(u32::try_from(class & (CLASS_SPLIT - 1)).unwrap_or(0))
}

/// The bit of row `row` in the row word.
fn row_bit(row: usize) -> u64
{
    // Below `ROWS`, so the conversion is exact.
    1u64.wrapping_shl(u32::try_from(row & (ROWS - 1)).unwrap_or(0))
}

/// The first class of row `row`.
const fn row_start(row: usize) -> usize
{
    row.wrapping_shl(CLASS_SPLIT_BITS)
}

/// The free pool: the address tree's root and the kernel's merge, the size
/// classes' list heads and bitmaps, the running totals, and the receive threads' caches of
/// free demand-chunk runs (`cache`). The totals are atomics, so a holder of
/// the ledger lock shared reads them; each is written through `&mut self`,
/// but for the pages of the cached runs, which a shared demand fault's take
/// of a cached run lowers through `&self` by a compare-and-swap that checks
/// the room ([`FreePool::reserve_listed`]).
pub struct FreePool
{
    /// The root of the address tree, [`NODE_NULL`] for an empty pool.
    root: NodeIdx,
    /// The kernel's `memory_merge`: `merge(parent, tail)` folds the run of
    /// cap `tail`, which starts where the run of cap `parent` ends, into
    /// `parent`, and returns whether it did. Every run that joins the pool is
    /// offered to each neighbour it is adjacent to through it.
    merge: fn(u64, u64) -> bool,
    /// The first run of each size class, [`NODE_NULL`] for an empty one.
    class_heads: [NodeIdx; CLASSES],
    /// Bit `c` of row `r`'s word: class `r * CLASS_SPLIT + c` holds a run.
    class_bits: [u8; ROWS],
    /// Bit `r`: row `r` holds a run.
    row_bits: u64,
    /// Pages of the runs on the pool's lists.
    free_pages: AtomicU64,
    /// Runs on the pool's lists.
    runs: AtomicU64,
    /// The first cache node ([`Node::Cache`]), chained through the cache
    /// nodes' slot links; [`NODE_NULL`] while no receive thread has one.
    caches: NodeIdx,
    /// Pages of the cached runs, on a cache or in a refill in flight.
    cached: AtomicU64,
    /// Pages of the runs on a cache.
    listed: AtomicU64,
    /// Drains so far ([`FreePool::drain_caches`]): a refill that began
    /// before the last drain files no run on a cache.
    drains: u64,
}

// Every bit of a row's class word names a class of that row.
const _: () = assert!(CLASS_SPLIT == u8::BITS as usize);
// Every row has a bit in the row word.
const _: () = assert!(ROWS == u64::BITS as usize);

/// The pooled run slot `idx` holds, or `None` when it holds another node
/// (or is [`NODE_NULL`]).
pub(crate) fn pooled_of<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<PooledRun>
{
    match arena.get(idx).node
    {
        Node::Pooled(p) => Some(p),
        Node::Free
        | Node::Run(_)
        | Node::Deferred(_)
        | Node::Budget(_)
        | Node::Region(_)
        | Node::Frame(_)
        | Node::Process(_)
        | Node::ChunkDir(_)
        | Node::Chunk(_)
        | Node::Caps(_)
        | Node::Commit(_)
        | Node::Handle(_)
        | Node::Limit(_)
        | Node::Disk(_)
        | Node::Object(_)
        | Node::ZeroFrame(_)
        | Node::Reclaim(_)
        | Node::Cache(_)
        | Node::Grant(_)
        | Node::Cells(_)
        | Node::Holder(_) => None,
    }
}

/// Rewrite the pooled run at `idx` by `f`, keeping its slot link. A slot
/// that holds no pooled run is left as it is.
fn update<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, f: impl FnOnce(&mut PooledRun))
{
    if let Some(mut p) = pooled_of(arena, idx)
    {
        f(&mut p);
        arena.set_node(idx, Node::Pooled(p));
    }
}

/// The pooled run slot `idx` holds and its right child in the address tree
/// (the slot's `next` link), or `None` when it holds another node (or is
/// [`NODE_NULL`]).
fn tree_node<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<(PooledRun, NodeIdx)>
{
    if idx == NODE_NULL
    {
        return None;
    }
    let slot = arena.get(idx);
    pooled_in(slot.node).map(|p| (p, slot.next))
}

/// The pooled run `node` is, if it is one.
const fn pooled_in(node: Node) -> Option<PooledRun>
{
    if let Node::Pooled(p) = node
    {
        Some(p)
    }
    else
    {
        None
    }
}

/// Write the pooled run `p` into slot `idx` with right child `right`.
fn write_node<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, p: PooledRun, right: NodeIdx)
{
    arena.set(
        idx,
        crate::arena::Slot {
            node: Node::Pooled(p),
            next: right,
        },
    );
}

/// The level of the node at `idx` in the address tree, 0 for none.
fn level_of<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> u64
{
    tree_node(arena, idx).map_or(0, |(p, _)| p.level())
}

/// Set the `side` child of the node at `parent` to `child`.
fn set_child<S: SlotStore>(arena: &mut Arena<S>, parent: NodeIdx, side: Side, child: NodeIdx)
{
    let Some((mut p, r)) = tree_node(arena, parent)
    else
    {
        return;
    };
    match side
    {
        Side::Right if r != child => arena.set_next(parent, child),
        Side::Left if p.left != child =>
        {
            p.left = child;
            write_node(arena, parent, p, r);
        }
        Side::Left | Side::Right =>
        {}
    }
}

/// The right child of the node at `idx`, [`NODE_NULL`] for none.
fn right_of<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> NodeIdx
{
    tree_node(arena, idx).map_or(NODE_NULL, |(_, r)| r)
}

/// The first byte past `run`, `None` past the address space.
fn end_of(run: &FreeRun) -> Option<u64>
{
    run.page_count
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| run.phys_base.checked_add(bytes))
}

/// AA skew: when the node at `t` has a left child of its own level, rotate
/// right so that the child is the subtree's root. Returns the subtree's root.
fn skew<S: SlotStore>(arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
{
    let Some((mut tp, tr)) = tree_node(arena, t)
    else
    {
        return t;
    };
    let l = tp.left;
    let Some((lp, lr)) = tree_node(arena, l)
    else
    {
        return t;
    };
    if lp.level() != tp.level()
    {
        return t;
    }
    tp.left = lr;
    write_node(arena, t, tp, tr);
    write_node(arena, l, lp, t);
    l
}

/// AA split: when the node at `t` has a right grandchild on the right of its
/// own level, rotate left and raise the right child's level, so that the
/// child is the subtree's root. Returns the subtree's root.
fn split<S: SlotStore>(arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
{
    let Some((tp, r)) = tree_node(arena, t)
    else
    {
        return t;
    };
    let Some((mut rp, rr)) = tree_node(arena, r)
    else
    {
        return t;
    };
    if level_of(arena, rr) != tp.level()
    {
        return t;
    }
    write_node(arena, t, tp, rp.left);
    rp.left = t;
    rp.set_level(rp.level().saturating_add(1));
    write_node(arena, r, rp, rr);
    r
}

/// Rebalance the node at `t` on an insert's path: skew, then split.
fn insert_rebalance<S: SlotStore>(arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
{
    let t = skew(arena, t);
    split(arena, t)
}

/// Rebalance the node at `t` on a removal's path: lower its level, and its
/// right child's, to one above its lower child's; then skew it, its right
/// child and its right grandchild, and split it and its right child.
fn remove_rebalance<S: SlotStore>(arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
{
    let Some((mut tp, tr)) = tree_node(arena, t)
    else
    {
        return t;
    };
    let should = level_of(arena, tp.left)
        .min(level_of(arena, tr))
        .saturating_add(1);
    if should < tp.level()
    {
        tp.set_level(should);
        write_node(arena, t, tp, tr);
        if let Some((mut rp, rr)) = tree_node(arena, tr)
            && should < rp.level()
        {
            rp.set_level(should);
            write_node(arena, tr, rp, rr);
        }
    }
    let t = skew(arena, t);
    let r = right_of(arena, t);
    if r != NODE_NULL
    {
        let r = skew(arena, r);
        set_child(arena, t, Side::Right, r);
        let rr = right_of(arena, r);
        if rr != NODE_NULL
        {
            let rr = skew(arena, rr);
            set_child(arena, r, Side::Right, rr);
        }
    }
    let t = split(arena, t);
    let r = right_of(arena, t);
    if r != NODE_NULL
    {
        let r = split(arena, r);
        set_child(arena, t, Side::Right, r);
    }
    t
}

impl FreePool
{
    /// An empty pool whose joining runs merge through `merge`, the kernel's
    /// `memory_merge`.
    #[must_use]
    pub const fn new(merge: fn(u64, u64) -> bool) -> Self
    {
        Self {
            root: NODE_NULL,
            merge,
            class_heads: [NODE_NULL; CLASSES],
            class_bits: [0; ROWS],
            row_bits: 0,
            free_pages: AtomicU64::new(0),
            runs: AtomicU64::new(0),
            caches: NODE_NULL,
            cached: AtomicU64::new(0),
            listed: AtomicU64::new(0),
            drains: 0,
        }
    }

    /// Pages in free runs: owned by memmgr and lent to no process, on the
    /// pool's lists or cached ([`FreePool::cached_pages`]). Falls on
    /// allocation, rises on reclamation; the observable `QUERY_POOL_STATUS`
    /// reports as `free`.
    #[must_use]
    pub fn free_pages(&self) -> u64
    {
        self.free_pages
            .load(Ordering::Relaxed)
            .saturating_add(self.cached.load(Ordering::Relaxed))
    }

    /// Pages of the runs on the pool's lists, which a selection takes from:
    /// the free pages less the cached ones.
    #[must_use]
    pub fn pooled_pages(&self) -> u64
    {
        self.free_pages.load(Ordering::Relaxed)
    }

    /// Pages a selection reaches: the runs on the pool's lists, and those on
    /// a cache, which a failed selection drains into the pool first. The run
    /// of a refill in flight ([`FreePool::begin_refill`]) is not among
    /// them, so every admission and draw reads these rather than the free
    /// pages.
    #[must_use]
    pub fn selectable_pages(&self) -> u64
    {
        self.free_pages
            .load(Ordering::Relaxed)
            .saturating_add(self.listed.load(Ordering::Relaxed))
    }

    /// Runs on the list.
    #[must_use]
    pub fn run_count(&self) -> u64
    {
        self.runs.load(Ordering::Relaxed)
    }

    /// Pages of the largest run, `0` when empty.
    #[must_use]
    pub fn largest_pages<S: SlotStore>(&self, arena: &Arena<S>) -> u64
    {
        self.largest(arena)
            .and_then(|idx| pooled_of(arena, idx))
            .map_or(0, |p| p.run().page_count)
    }

    /// File `run` in the pool: merged into a neighbour it is adjacent to when
    /// the kernel accepts, else in a fresh slot outside the arena's reserve.
    ///
    /// # Errors
    /// Returns the run back when it merges with no neighbour and the arena has
    /// no free slot outside its reserve; the owner grows the arena and retries.
    pub fn push<S: SlotStore>(&mut self, arena: &mut Arena<S>, run: FreeRun)
    -> Result<(), FreeRun>
    {
        let idx = arena.alloc(Node::Run(run), NODE_NULL).unwrap_or(NODE_NULL);
        self.insert(arena, run, idx)
    }

    /// File `run` like [`FreePool::push`], but into a reserved slot when it
    /// needs a slot and no other is free: for the returns the arena's reserve
    /// exists for.
    ///
    /// # Errors
    /// Returns the run back when it merges with no neighbour and the arena has
    /// no free slot at all.
    pub fn push_reserved<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        run: FreeRun,
    ) -> Result<(), FreeRun>
    {
        let idx = arena
            .alloc_reserved(Node::Run(run), NODE_NULL)
            .unwrap_or(NODE_NULL);
        self.insert(arena, run, idx)
    }

    /// File the run slot `idx` already holds (a [`Node::Run`], such as a
    /// reclaimed frame rewritten in place), so reclamation never needs a fresh
    /// slot: the run merges into a neighbour, freeing the slot, or the slot
    /// joins the pool. The slot's `next` link is the pool's from here on, so a
    /// caller walking a list through it reads the link first. A slot that does
    /// not hold a run is ignored.
    pub fn push_node<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx)
    {
        if let Node::Run(run) = arena.get(idx).node
        {
            // A held slot is always filed, so the insert cannot fail.
            let _ = self.insert(arena, run, idx);
        }
    }

    /// File `run`, held in slot `idx` (a [`Node::Run`], or [`NODE_NULL`]
    /// for none). One descent of the address tree finds its neighbours. When
    /// the one below ends where `run` starts and the kernel merges them, it
    /// absorbs `run`, and then the one above when that starts where the joined
    /// run ends and merges too; else when the one above starts where `run`
    /// ends and merges, `run` absorbs it in its slot; else `run` joins the
    /// tree in `idx`. A merge frees `idx`. At most two merges, `O(log P)`
    /// steps.
    ///
    /// # Errors
    /// Returns the run back, changing nothing, when it merges with no
    /// neighbour and `idx` is [`NODE_NULL`].
    fn insert<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        run: FreeRun,
        idx: NodeIdx,
    ) -> Result<(), FreeRun>
    {
        let mut path = Path::new();
        let (below, above) = self.descend(arena, run.phys_base, idx, &mut path);
        if self.merge_below(arena, run, below, above) || self.merge_above(arena, run, below, above)
        {
            if idx != NODE_NULL
            {
                arena.free(idx);
            }
            return Ok(());
        }
        if idx == NODE_NULL
        {
            return Err(run);
        }
        arena.set(
            idx,
            crate::arena::Slot {
                node: Node::Pooled(PooledRun::leaf(run)),
                next: NODE_NULL,
            },
        );
        self.rebuild(arena, &path, idx, insert_rebalance);
        self.link_class(arena, idx, class_of(run.page_count));
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_add(run.page_count);
        // Each filed run holds its own slot, so the count stays below the slot count.
        *self.runs.get_mut() = self.runs.load(Ordering::Relaxed).saturating_add(1);
        Ok(())
    }

    /// Descend the address tree to where a node of `phys_base` and slot `idx`
    /// belongs, recording the path, and return its neighbours: the node of the
    /// greatest key below and of the least key above (base, then slot index),
    /// [`NODE_NULL`] for none.
    fn descend<S: SlotStore>(
        &self,
        arena: &Arena<S>,
        phys_base: u64,
        idx: NodeIdx,
        path: &mut Path,
    ) -> (NodeIdx, NodeIdx)
    {
        let (mut below, mut above) = (NODE_NULL, NODE_NULL);
        let mut cur = self.root;
        while let Some((p, right)) = tree_node(arena, cur)
        {
            if (p.phys_base, cur) < (phys_base, idx)
            {
                path.push(cur, Side::Right);
                below = cur;
                cur = right;
            }
            else
            {
                path.push(cur, Side::Left);
                above = cur;
                cur = p.left;
            }
        }
        (below, above)
    }

    /// Fold `run` into `below`, its neighbour below, when `below` ends where
    /// `run` starts and the kernel merges them; then fold `above`, the
    /// neighbour above, into the joined run the same way, its slot leaving the
    /// pool. Returns whether `run` was folded.
    fn merge_below<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        run: FreeRun,
        below: NodeIdx,
        above: NodeIdx,
    ) -> bool
    {
        let Some(b) = pooled_of(arena, below).map(|p| p.run())
        else
        {
            return false;
        };
        if end_of(&b) != Some(run.phys_base) || !(self.merge)(b.cap_slot, run.cap_slot)
        {
            return false;
        }
        let mut joined = FreeRun {
            page_count: b.page_count.saturating_add(run.page_count),
            ..b
        };
        let mut gained = run.page_count;
        if let Some(a) = pooled_of(arena, above)
            && end_of(&joined) == Some(a.phys_base)
            && (self.merge)(b.cap_slot, a.cap_slot)
        {
            // `above` leaves the tree, its class and the totals; its pages come
            // back with `below`'s.
            self.unlink(arena, above, a);
            arena.free(above);
            joined.page_count = joined.page_count.saturating_add(a.run().page_count);
            gained = gained.saturating_add(a.run().page_count);
        }
        self.refile(arena, below, joined);
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_add(gained);
        true
    }

    /// Fold `above`, `run`'s neighbour above, into `run` when it starts where
    /// `run` ends and the kernel merges them: `above`'s slot takes `run`'s cap
    /// and base and the joined count. Its key moves down to `run`'s base, which
    /// keeps the tree's order since `below` lies below that base. Returns
    /// whether `run` was folded.
    fn merge_above<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        run: FreeRun,
        below: NodeIdx,
        above: NodeIdx,
    ) -> bool
    {
        let Some(a) = pooled_of(arena, above).map(|p| p.run())
        else
        {
            return false;
        };
        let below_lower = pooled_of(arena, below).is_none_or(|p| p.phys_base < run.phys_base);
        if !below_lower
            || end_of(&run) != Some(a.phys_base)
            || !(self.merge)(run.cap_slot, a.cap_slot)
        {
            return false;
        }
        self.refile(
            arena,
            above,
            FreeRun {
                page_count: run.page_count.saturating_add(a.page_count),
                ..run
            },
        );
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_add(run.page_count);
        true
    }

    /// Hang `child` at the end of `path` and rebalance each node of the path
    /// by `rebalance`, deepest first, hanging each result in its parent's
    /// place; the last is the new root.
    fn rebuild<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        path: &Path,
        mut child: NodeIdx,
        rebalance: fn(&mut Arena<S>, NodeIdx) -> NodeIdx,
    )
    {
        let mut i = path.len;
        while let Some(at) = i.checked_sub(1)
        {
            let (node, side) = path.get(at);
            set_child(arena, node, side, child);
            child = rebalance(arena, node);
            i = at;
        }
        self.root = child;
    }

    /// Take the pooled run `p` at `idx` out of the address tree. Its slot
    /// keeps the run, with stale links. A node with a left child changes places
    /// with its predecessor, a leaf in an AA tree, rather than take its data,
    /// since the class lists and the callers name runs by slot.
    fn tree_remove<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx, p: PooledRun)
    {
        let mut path = Path::new();
        let mut cur = self.root;
        while cur != idx
        {
            let Some((c, right)) = tree_node(arena, cur)
            else
            {
                // Not in the tree: nothing to take out.
                return;
            };
            if (c.phys_base, cur) < (p.phys_base, idx)
            {
                path.push(cur, Side::Right);
                cur = right;
            }
            else
            {
                path.push(cur, Side::Left);
                cur = c.left;
            }
        }
        let right = arena.get(idx).next;
        if p.left == NODE_NULL
        {
            // A node with no left child is at level 1, its right child a leaf
            // or none, which takes its place.
            self.rebuild(arena, &path, right, remove_rebalance);
            return;
        }
        let at = path.len;
        path.push(idx, Side::Left);
        let mut pred = p.left;
        let mut pred_node = None;
        while let Some((q, r)) = tree_node(arena, pred)
        {
            pred_node = Some(q);
            if r == NODE_NULL
            {
                break;
            }
            path.push(pred, Side::Right);
            pred = r;
        }
        let Some(mut q) = pred_node
        else
        {
            return;
        };
        // The predecessor takes `idx`'s place, children and level; its own
        // left child, none in a valid tree, takes the predecessor's old place,
        // which may be `idx`'s left link, now its own.
        let orphan = q.left;
        q.left = p.left;
        q.set_level(p.level());
        arena.set(
            pred,
            crate::arena::Slot {
                node: Node::Pooled(q),
                next: right,
            },
        );
        path.replace(at, pred);
        self.rebuild(arena, &path, orphan, remove_rebalance);
    }

    /// Put the pooled run at `idx` at the head of class `class`'s list and
    /// mark the class non-empty.
    fn link_class<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx, class: usize)
    {
        let Some(head) = self.class_heads.get_mut(class)
        else
        {
            return;
        };
        let old = *head;
        *head = idx;
        update(arena, idx, |p| {
            p.class_prev = NODE_NULL;
            p.class_next = old;
        });
        update(arena, old, |p| p.class_prev = idx);
        let row = row_of(class);
        if let Some(bits) = self.class_bits.get_mut(row)
        {
            *bits |= column_bit(class);
        }
        self.row_bits |= row_bit(row);
    }

    /// Take the pooled run `p` at `idx` off class `class`'s list, marking
    /// the class, and its row, empty when it was the last.
    fn unlink_class<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        idx: NodeIdx,
        p: PooledRun,
        class: usize,
    )
    {
        if p.class_prev == NODE_NULL
        {
            if let Some(head) = self.class_heads.get_mut(class)
                && *head == idx
            {
                *head = p.class_next;
            }
        }
        else
        {
            update(arena, p.class_prev, |q| q.class_next = p.class_next);
        }
        update(arena, p.class_next, |q| q.class_prev = p.class_prev);
        if self.class_heads.get(class) == Some(&NODE_NULL)
        {
            let row = row_of(class);
            if let Some(bits) = self.class_bits.get_mut(row)
            {
                *bits &= !column_bit(class);
                if *bits == 0
                {
                    self.row_bits &= !row_bit(row);
                }
            }
        }
    }

    /// Take the pooled run `p` at `idx` out of the address tree and off its
    /// class's list, leaving its slot to the caller (still holding the run).
    fn unlink<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx, p: PooledRun)
    {
        self.tree_remove(arena, idx, p);
        let pages = p.run().page_count;
        self.unlink_class(arena, idx, p, class_of(pages));
        // `p` was a filed run, so both counters include it.
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_sub(pages);
        *self.runs.get_mut() = self.runs.load(Ordering::Relaxed).saturating_sub(1);
    }

    /// Store `run` in the pooled slot `idx`, at an unchanged place in the
    /// address tree, which `run`'s base must keep in order, and file the slot
    /// at the head of `run`'s size class. The
    /// slot is unlinked and linked again whether or not its class changed,
    /// so a split costs the same steps wherever its remainder falls.
    /// Leaves the totals to the caller.
    fn refile<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx, run: FreeRun)
    {
        let Some(p) = pooled_of(arena, idx)
        else
        {
            return;
        };
        self.unlink_class(arena, idx, p, class_of(p.run().page_count));
        update(arena, idx, |q| q.set_run(run));
        self.link_class(arena, idx, class_of(run.page_count));
    }

    /// The first run of class `class`, [`NODE_NULL`] when it is empty.
    fn class_head(&self, class: usize) -> NodeIdx
    {
        self.class_heads.get(class).copied().unwrap_or(NODE_NULL)
    }

    /// The lowest non-empty class above `class`, found by the bitmaps in a
    /// fixed number of steps, or `None` when every class above it is empty.
    fn class_above(&self, class: usize) -> Option<usize>
    {
        let row = row_of(class);
        // The classes of `class`'s row above it.
        let in_row = u64::from(self.class_bits.get(row).copied().unwrap_or(0))
            & !u64::from(column_bit(class)).wrapping_shl(1).wrapping_sub(1);
        let in_row_at = (in_row | PAST_ROW).trailing_zeros() as usize;
        // The rows above `class`'s; the last row, which no page count reaches,
        // stands in for none.
        let rows = self.row_bits & !row_bit(row).wrapping_shl(1).wrapping_sub(1);
        let up_row = ((rows | row_bit(ROWS - 1)).trailing_zeros() as usize) & (ROWS - 1);
        let up_bits = u64::from(self.class_bits.get(up_row).copied().unwrap_or(0));
        let up_at = (up_bits | PAST_ROW).trailing_zeros() as usize;
        // Choose by mask, so neither outcome takes a branch of its own.
        let here = usize::from(in_row != 0).wrapping_neg();
        let found = (row_start(row).wrapping_add(in_row_at) & here)
            | (row_start(up_row).wrapping_add(up_at) & !here);
        (in_row != 0 || rows != 0).then_some(found)
    }

    /// A run covering at least `want` pages: the first run of `want`'s own
    /// class when it covers `want`, else the first run of the lowest
    /// non-empty class above it, every run of which does, even when a later
    /// run of `want`'s class covers `want` too. Neither step depends on the
    /// runs the pool holds. Only when no class above holds a run does it walk `want`'s own
    /// class for a covering run. `None` when no run covers `want`.
    #[must_use]
    pub fn covering<S: SlotStore>(&self, arena: &Arena<S>, want: u64) -> Option<NodeIdx>
    {
        let class = class_of(want);
        let head = self.class_head(class);
        if pooled_of(arena, head).is_some_and(|p| p.run().page_count >= want)
        {
            return Some(head);
        }
        if let Some(above) = self.class_above(class)
        {
            return Some(self.class_head(above));
        }
        self.class_find(arena, class, |r| r.page_count >= want)
    }

    /// The largest run: the largest of the highest non-empty class.
    #[must_use]
    pub fn largest<S: SlotStore>(&self, arena: &Arena<S>) -> Option<NodeIdx>
    {
        let row = 63u32.checked_sub(self.row_bits.leading_zeros())? as usize;
        let bits = self.class_bits.get(row).copied().unwrap_or(0);
        let column = 7u32.checked_sub(bits.leading_zeros())? as usize;
        let class = row_start(row).wrapping_add(column);
        let mut best: Option<(NodeIdx, u64)> = None;
        let mut cur = self.class_head(class);
        while let Some(p) = pooled_of(arena, cur)
        {
            if best.is_none_or(|(_, pages)| p.run().page_count > pages)
            {
                best = Some((cur, p.run().page_count));
            }
            cur = p.class_next;
        }
        best.map(|(idx, _)| idx)
    }

    /// The first run of class `class`'s list that `pick` accepts.
    fn class_find<S: SlotStore>(
        &self,
        arena: &Arena<S>,
        class: usize,
        pick: impl Fn(&FreeRun) -> bool,
    ) -> Option<NodeIdx>
    {
        let mut cur = self.class_head(class);
        while let Some(p) = pooled_of(arena, cur)
        {
            if pick(&p.run())
            {
                return Some(cur);
            }
            cur = p.class_next;
        }
        None
    }

    /// Peel exactly `want` pages off the pooled run at `idx`.
    ///
    /// A run of exactly `want` pages leaves the pool and its slot is freed. A
    /// larger run is split by `split(cap_slot, offset)` (the kernel's
    /// `memory_split`: the cap shrinks in place to the first `offset` bytes
    /// and the returned cap covers the rest), and the remainder keeps the
    /// slot, filed in its size class. Its key in the address tree moves up to
    /// the remainder's base, which keeps the tree's order with no tree step:
    /// the pool's runs are disjoint, so no other run starts in between.
    /// Returns the cap covering `want` pages and its physical base, or `None`
    /// when the run is too small or the split fails.
    pub fn take_exactly<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        idx: NodeIdx,
        want: u32,
        split: impl FnOnce(u64, u64) -> Option<u64>,
    ) -> Option<(u64, u64)>
    {
        let p = pooled_of(arena, idx)?;
        let run = p.run();
        let want_pages = u64::from(want);
        if run.page_count == want_pages
        {
            self.unlink(arena, idx, p);
            arena.free(idx);
            return Some((run.cap_slot, run.phys_base));
        }
        if run.page_count < want_pages
        {
            return None;
        }
        // `want_pages < run.page_count`, and the run's bytes are within physical address space.
        let offset = want_pages.saturating_mul(PAGE_SIZE);
        let tail = split(run.cap_slot, offset)?;
        self.refile(
            arena,
            idx,
            FreeRun {
                cap_slot: tail,
                page_count: run.page_count.saturating_sub(want_pages),
                phys_base: run.phys_base.saturating_add(offset),
            },
        );
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_sub(want_pages);
        Some((run.cap_slot, run.phys_base))
    }

    /// Select runs for a request of `want` pages.
    ///
    /// - [`Fit::Contiguous`]: a covering run ([`FreePool::covering`]), split
    ///   to size, as one entry; else [`SelectError::Contiguous`].
    /// - [`Fit::BestEffort`]: first a covering run as one entry. Failing
    ///   that, when the pool's free pages cover `want`, runs largest-first up
    ///   to [`MAX_GRANT_RUNS`]; the total MAY then fall short of `want` (a
    ///   partial grant the caller requests again for the rest). When the free
    ///   pages do not cover `want`, or no run could be taken,
    ///   [`SelectError::BestEffort`].
    /// - [`Fit::UpTo`]: a covering run, split to size, as one entry; when no
    ///   run covers `want`, the largest run whole as one entry of fewer pages,
    ///   which needs no split. [`SelectError::Contiguous`] when the pool is
    ///   empty or the covering run's split fails.
    ///
    /// On error the pool is unchanged. `split` is the kernel's
    /// `memory_split`.
    ///
    /// # Errors
    /// As listed above.
    pub fn select<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        want: u32,
        fit: Fit,
        mut split: impl FnMut(u64, u64) -> Option<u64>,
    ) -> Result<Grant, SelectError>
    {
        let mut grant = Grant {
            entries: [(0, 0, 0); MAX_GRANT_RUNS],
            count: 0,
        };
        let covering = self.covering(arena, u64::from(want));
        if let Some(c) = covering
            && let Some((cap, phys)) = self.take_exactly(arena, c, want, &mut split)
        {
            grant.entries[0] = (cap, want, phys);
            grant.count = 1;
            return Ok(grant);
        }
        match fit
        {
            Fit::Contiguous => return Err(SelectError::Contiguous),
            Fit::UpTo => return self.take_largest_whole(arena, covering, grant),
            Fit::BestEffort =>
            {}
        }
        if self.free_pages.load(Ordering::Relaxed) < u64::from(want)
        {
            return Err(SelectError::BestEffort);
        }
        let mut remaining = want;
        while remaining > 0 && grant.count < MAX_GRANT_RUNS
        {
            let Some(c) = self.largest(arena)
            else
            {
                break;
            };
            let avail = pooled_of(arena, c).map_or(0, |p| p.run().page_count);
            // `avail.min(remaining)` fits u32 because `remaining` does.
            let take = u32::try_from(avail.min(u64::from(remaining))).unwrap_or(remaining);
            let Some((cap, phys)) = self.take_exactly(arena, c, take, &mut split)
            else
            {
                break;
            };
            // The loop condition keeps `grant.count` below `MAX_GRANT_RUNS`.
            let Some(entry) = grant.entries.get_mut(grant.count)
            else
            {
                break;
            };
            *entry = (cap, take, phys);
            grant.count = grant.count.saturating_add(1);
            // `take` is at most `remaining`.
            remaining = remaining.saturating_sub(take);
        }
        if grant.count == 0
        {
            return Err(SelectError::BestEffort);
        }
        Ok(grant)
    }

    /// The [`Fit::UpTo`] fallback once no run could be split to the request:
    /// the largest run whole, as `grant`'s one entry. `covering` is the run
    /// that covers the request, if any; when there is one, its split failed,
    /// and the selection fails rather than take more pages than asked.
    fn take_largest_whole<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        covering: Option<NodeIdx>,
        mut grant: Grant,
    ) -> Result<Grant, SelectError>
    {
        if covering.is_some()
        {
            return Err(SelectError::Contiguous);
        }
        let c = self.largest(arena).ok_or(SelectError::Contiguous)?;
        // No run covers the request, so the largest is below it, a `u32`.
        let pages = pooled_of(arena, c)
            .and_then(|p| u32::try_from(p.run().page_count).ok())
            .ok_or(SelectError::Contiguous)?;
        // An exact take unlinks the run whole and never splits.
        let (cap, phys) = self
            .take_exactly(arena, c, pages, |_, _| None)
            .ok_or(SelectError::Contiguous)?;
        grant.entries[0] = (cap, pages, phys);
        grant.count = 1;
        Ok(grant)
    }

    /// Every run, in physical order, for diagnostics and tests: an in-order
    /// walk of the address tree.
    pub fn for_each<S: SlotStore>(&self, arena: &Arena<S>, mut f: impl FnMut(FreeRun))
    {
        let mut stack = Path::new();
        let mut cur = self.root;
        loop
        {
            while let Some((p, _)) = tree_node(arena, cur)
            {
                stack.push(cur, Side::Left);
                cur = p.left;
            }
            let Some((p, right)) = stack.pop().and_then(|n| tree_node(arena, n))
            else
            {
                return;
            };
            f(p.run());
            cur = right;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arena::test_store::VecStore;
    use crate::arena::{SLOTS_PER_PAGE, Slot};

    fn run(cap_slot: u64, page_count: u64, phys_base: u64) -> FreeRun
    {
        FreeRun {
            cap_slot,
            page_count,
            phys_base,
        }
    }

    fn arena() -> Arena<VecStore>
    {
        let mut a = Arena::new(VecStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { a.add_page() };
        a
    }

    fn runs(pool: &FreePool, arena: &Arena<VecStore>) -> Vec<FreeRun>
    {
        let mut v = Vec::new();
        pool.for_each(arena, |r| v.push(r));
        v
    }

    fn no_split(_: u64, _: u64) -> Option<u64>
    {
        panic!("split must not run")
    }

    /// A merge the kernel refuses.
    const fn refuse(_: u64, _: u64) -> bool
    {
        false
    }

    /// A merge the kernel accepts.
    const fn accept(_: u64, _: u64) -> bool
    {
        true
    }

    #[test]
    fn push_keeps_runs_sorted_by_phys_base_and_counts_pages()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        for r in [run(3, 1, 0x3000), run(1, 2, 0x1000), run(2, 4, 0x8000)]
        {
            pool.push(&mut a, r).unwrap();
        }
        let bases: Vec<u64> = runs(&pool, &a).iter().map(|r| r.phys_base).collect();
        assert_eq!(bases, [0x1000, 0x3000, 0x8000]);
        assert_eq!((pool.free_pages(), pool.run_count()), (7, 3));
    }

    #[test]
    fn push_returns_the_run_when_the_arena_is_full()
    {
        let mut a = Arena::new(VecStore::default());
        let mut pool = FreePool::new(refuse);
        assert_eq!(pool.push(&mut a, run(1, 1, 0)).unwrap_err().cap_slot, 1);
        assert_eq!(pool.free_pages(), 0);
    }

    #[test]
    fn page_counts_beyond_u32_are_kept_whole()
    {
        // A 32 TiB run: the old u32 page count truncated it to 16 TiB.
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        let pages = (1u64 << 33) + 5;
        pool.push(&mut a, run(1, pages, 0)).unwrap();
        assert_eq!(pool.free_pages(), pages);
        assert_eq!(pool.largest_pages(&a), pages);
    }

    /// The cap of the run [`FreePool::covering`] picks for `want`.
    fn covering_cap(pool: &FreePool, a: &Arena<impl SlotStore>, want: u64) -> Option<u64>
    {
        pool.covering(a, want)
            .and_then(|c| pooled_of(a, c))
            .map(|p| p.run().cap_slot)
    }

    #[test]
    fn covering_takes_a_run_of_the_smallest_class_that_covers()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        for r in [run(1, 8, 0x10000), run(2, 4, 0x20000), run(3, 16, 0x30000)]
        {
            pool.push(&mut a, r).unwrap();
        }
        assert_eq!(covering_cap(&pool, &a, 4), Some(2));
        assert_eq!(covering_cap(&pool, &a, 5), Some(1));
        assert_eq!(covering_cap(&pool, &a, 17), None);
    }

    #[test]
    fn size_classes_rise_with_the_count_and_are_exact_below_two_rows()
    {
        // A class never holds a count above one of a higher class, so every run
        // of a class above want's covers it; below `2 * CLASS_SPLIT` each count
        // is a class of its own, so a small request gets an exact fit.
        let mut prev = class_of(1);
        for pages in 2..(1u64 << 16)
        {
            let class = class_of(pages);
            assert!(
                class >= prev,
                "class of {pages} below that of {}",
                pages - 1
            );
            if pages < 2 * SPLIT_PAGES
            {
                assert_eq!(class, prev + 1, "{pages} shares a class below two rows");
            }
            prev = class;
        }
        for pages in [1u64 << 40, (1u64 << 52) + 5, u64::MAX]
        {
            assert!(class_of(pages) < CLASSES);
            assert!(class_of(pages) > class_of(pages >> 1));
        }
    }

    #[test]
    fn covering_walks_want_s_own_class_only_when_no_class_above_holds_a_run()
    {
        // 16 and 17 pages share a class. With the 16-page run at its head and
        // nothing above, a 17-page request still finds the 17-page run.
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 17, 0x10000)).unwrap();
        pool.push(&mut a, run(2, 16, 0x40000)).unwrap();
        assert_eq!(class_of(16), class_of(17));
        assert_eq!(covering_cap(&pool, &a, 17), Some(1));
        // With a run in a higher class, that run serves instead, by the bitmaps.
        pool.push(&mut a, run(3, 40, 0x80000)).unwrap();
        assert_eq!(covering_cap(&pool, &a, 17), Some(3));
        assert_eq!(covering_cap(&pool, &a, 16), Some(2));
    }

    /// A slot store that counts the slots read and written, the steps a pool
    /// operation takes.
    #[derive(Default)]
    struct CountingStore
    {
        inner: VecStore,
        touched: core::cell::Cell<u64>,
    }

    // SAFETY: every method forwards to `VecStore`, which meets the contract.
    unsafe impl SlotStore for CountingStore
    {
        unsafe fn read(&self, idx: NodeIdx) -> Slot
        {
            self.touched.set(self.touched.get() + 1);
            // SAFETY: the caller's contract is `VecStore::read`'s.
            unsafe { self.inner.read(idx) }
        }

        unsafe fn write(&mut self, idx: NodeIdx, slot: Slot)
        {
            self.touched.set(self.touched.get() + 1);
            // SAFETY: as in `read`.
            unsafe { self.inner.write(idx, slot) }
        }

        unsafe fn replace(&mut self, idx: NodeIdx, slot: Slot) -> Slot
        {
            self.touched.set(self.touched.get() + 1);
            // SAFETY: as in `read`.
            unsafe { self.inner.replace(idx, slot) }
        }

        unsafe fn slot_ptr(&self, idx: NodeIdx) -> *mut Slot
        {
            // SAFETY: as in `read`.
            unsafe { self.inner.slot_ptr(idx) }
        }
    }

    /// The slots one 16-page selection touches, split off a 4096-page run,
    /// after `small` runs below 16 pages and `large` runs far above the
    /// 4096-page run's class came back, in the order `stride` permutes them.
    fn select_cost(small: u64, large: u64, stride: u64) -> u64
    {
        let mut a = Arena::new(CountingStore::default());
        let total = small + large;
        for _ in 0..=total / SLOTS_PER_PAGE
        {
            // SAFETY: VecStore grows on write.
            unsafe { a.add_page() };
        }
        let mut pool = FreePool::new(refuse);
        for i in 0..total
        {
            // `stride` is odd and `total` a power of two, so this visits each once.
            let k = (i * stride) % total;
            let r = if k < small
            {
                run(k, 1 + k % 15, 0x1_0000_0000 + k * 0x10_0000)
            }
            else
            {
                run(k, 1 << 20, 0x100_0000_0000 + k * 0x1_0000_0000)
            };
            pool.push(&mut a, r).unwrap();
        }
        pool.push(&mut a, run(999, 4096, 0x8000_0000)).unwrap();
        a.store().touched.set(0);
        let g = pool
            .select(&mut a, 16, Fit::UpTo, |cap, _| Some(cap + 1))
            .unwrap();
        assert_eq!(g.entries(), [(999, 16, 0x8000_0000)]);
        a.store().touched.get()
    }

    #[test]
    fn a_selection_touches_the_same_slots_whatever_runs_came_back_before()
    {
        let alone = select_cost(0, 1, 1);
        for (small, large, stride) in [(64, 64, 1), (64, 64, 77), (512, 512, 333), (1024, 0, 5)]
        {
            assert_eq!(
                select_cost(small, large, stride),
                alone,
                "{small} small and {large} large runs, order {stride}"
            );
        }
    }

    /// The slots a 16-page selection split off a lone run of `pages` pages
    /// touches.
    fn split_cost(pages: u64) -> u64
    {
        let mut a = Arena::new(CountingStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { a.add_page() };
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, pages, 0x8000_0000)).unwrap();
        a.store().touched.set(0);
        let g = pool
            .select(&mut a, 16, Fit::Contiguous, |cap, _| Some(cap + 1))
            .unwrap();
        assert_eq!(g.entries(), [(1, 16, 0x8000_0000)]);
        a.store().touched.get()
    }

    #[test]
    fn a_split_costs_the_same_whether_its_remainder_changes_class()
    {
        // 4200 - 16 stays in 4200's class; 4096 - 16 falls to the class below.
        assert_eq!(class_of(4200 - 16), class_of(4200));
        assert_ne!(class_of(4096 - 16), class_of(4096));
        assert_eq!(split_cost(4096), split_cost(4200));
    }

    #[test]
    fn a_split_remainder_and_a_merged_run_are_found_in_their_new_classes()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 20, 0x10_0000)).unwrap();
        // 16 off 20 leaves 4, now in the 4-page class.
        let g = pool
            .select(&mut a, 16, Fit::Contiguous, |_, _| Some(7))
            .unwrap();
        assert_eq!(g.entries(), [(1, 16, 0x10_0000)]);
        assert_eq!(covering_cap(&pool, &a, 4), Some(7));
        assert_eq!(covering_cap(&pool, &a, 5), None);
        // Three adjacent one-page runs fold into one 3-page run; the freed
        // tails are gone from the one-page class.
        let mut a = arena();
        let mut pool = FreePool::new(accept);
        for r in [run(30, 1, 0x3000), run(10, 1, 0x1000), run(20, 1, 0x2000)]
        {
            pool.push(&mut a, r).unwrap();
        }
        assert_eq!(covering_cap(&pool, &a, 1), Some(10));
        assert_eq!(covering_cap(&pool, &a, 3), Some(10));
        assert_eq!(covering_cap(&pool, &a, 4), None);
    }

    #[test]
    fn largest_is_the_largest_run_of_the_top_class_whatever_its_order()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        for r in [run(1, 17, 0x10000), run(2, 16, 0x40000), run(3, 5, 0x80000)]
        {
            pool.push(&mut a, r).unwrap();
        }
        assert_eq!(pool.largest_pages(&a), 17);
        let c = pool.largest(&a).unwrap();
        assert_eq!(pooled_of(&a, c).map(|p| p.run().cap_slot), Some(1));
    }

    #[test]
    fn take_exactly_unlinks_an_exact_run_and_frees_its_slot()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 2, 0x1000)).unwrap();
        pool.push(&mut a, run(7, 4, 0x8000)).unwrap();
        let free_before = a.free_count();
        let c = pool.covering(&a, 4).unwrap();
        assert_eq!(pool.take_exactly(&mut a, c, 4, no_split), Some((7, 0x8000)));
        assert_eq!(runs(&pool, &a).len(), 1);
        assert_eq!(a.free_count(), free_before + 1);
        assert_eq!(pool.free_pages(), 2);
    }

    #[test]
    fn take_exactly_splits_a_larger_run_keeping_the_remainder_in_place()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(5, 8, 0x1000)).unwrap();
        let c = pool.largest(&a).unwrap();
        let got = pool.take_exactly(&mut a, c, 3, |cap, off| {
            assert_eq!((cap, off), (5, 3 * PAGE_SIZE));
            Some(99)
        });
        assert_eq!(got, Some((5, 0x1000)));
        let rest = runs(&pool, &a);
        assert_eq!(rest.len(), 1);
        assert_eq!((rest[0].cap_slot, rest[0].page_count), (99, 5));
        assert_eq!(rest[0].phys_base, 0x1000 + 3 * PAGE_SIZE);
        assert_eq!(pool.free_pages(), 5);
    }

    #[test]
    fn take_exactly_refuses_a_run_smaller_than_want_or_a_failed_split()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(5, 3, 0x1000)).unwrap();
        let c = pool.largest(&a).unwrap();
        assert!(pool.take_exactly(&mut a, c, 4, no_split).is_none());
        assert!(pool.take_exactly(&mut a, c, 2, |_, _| None).is_none());
        assert_eq!(pool.free_pages(), 3);
    }

    #[test]
    fn a_run_between_two_adjacent_runs_merges_both_into_the_lower_one_slot()
    {
        let mut a = arena();
        let mut pool = FreePool::new(accept);
        let free_before = a.free_count();
        for r in [run(30, 1, 0x3000), run(10, 1, 0x1000), run(20, 1, 0x2000)]
        {
            pool.push(&mut a, r).unwrap();
        }
        assert_eq!(runs(&pool, &a), [run(10, 3, 0x1000)]);
        // The two merged runs' slots are free again.
        assert_eq!(a.free_count(), free_before - 1);
        assert_eq!((pool.free_pages(), pool.run_count()), (3, 1));
    }

    /// A merge refusing every pair that holds cap 30, and failing the test
    /// when asked for cap 40, which no run is adjacent to.
    fn refuse_30(parent: u64, tail: u64) -> bool
    {
        assert!(
            parent != 40 && tail != 40,
            "a merge asked for a run with no adjacent neighbour"
        );
        parent != 30 && tail != 30
    }

    #[test]
    fn a_run_merges_only_with_adjacent_runs_the_kernel_accepts()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse_30);
        for r in [
            run(10, 1, 0x1000),
            run(20, 1, 0x2000),
            run(30, 1, 0x3000),
            run(40, 1, 0x9000),
        ]
        {
            pool.push(&mut a, r).unwrap();
        }
        let caps = |pool: &FreePool, a: &Arena<VecStore>| -> Vec<(u64, u64, u64)> {
            runs(pool, a)
                .iter()
                .map(|r| (r.cap_slot, r.page_count, r.phys_base))
                .collect()
        };
        // 20 merged into 10; 30 was refused below and had nothing above.
        assert_eq!(
            caps(&pool, &a),
            [(10, 2, 0x1000), (30, 1, 0x3000), (40, 1, 0x9000)]
        );
        // 60 is refused below by 30 and merges 70 above, taking its slot at
        // its own base.
        pool.push(&mut a, run(70, 2, 0x5000)).unwrap();
        let free = a.free_count();
        pool.push(&mut a, run(60, 1, 0x4000)).unwrap();
        assert_eq!(
            caps(&pool, &a),
            [
                (10, 2, 0x1000),
                (30, 1, 0x3000),
                (60, 3, 0x4000),
                (40, 1, 0x9000)
            ]
        );
        assert_eq!(a.free_count(), free);
        assert_eq!((pool.free_pages(), pool.run_count()), (7, 4));
    }

    #[test]
    fn select_contiguous_fails_when_no_single_run_covers()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 2, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 2, 0x8000)).unwrap();
        assert_eq!(
            pool.select(&mut a, 3, Fit::Contiguous, no_split)
                .unwrap_err(),
            SelectError::Contiguous
        );
        assert_eq!(pool.free_pages(), 4);
    }

    #[test]
    fn select_best_effort_returns_a_partial_grant_when_the_ram_exists()
    {
        // Six disjoint one-page runs: no single run and no four runs cover 6.
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        for i in 0..6u32
        {
            pool.push(&mut a, run(u64::from(i), 1, u64::from(i) * 0x10000))
                .unwrap();
        }
        let grant = pool.select(&mut a, 6, Fit::BestEffort, no_split).unwrap();
        assert_eq!(grant.count, MAX_GRANT_RUNS);
        let pages: u32 = grant.entries().iter().map(|e| e.1).sum();
        assert_eq!(pages, u32::try_from(MAX_GRANT_RUNS).unwrap());
        assert_eq!(pool.free_pages(), 6 - MAX_GRANT_RUNS as u64);
    }

    #[test]
    fn select_best_effort_fails_unchanged_when_free_pages_fall_short()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 2, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 2, 0x8000)).unwrap();
        assert_eq!(
            pool.select(&mut a, 5, Fit::BestEffort, no_split)
                .unwrap_err(),
            SelectError::BestEffort
        );
        assert_eq!((pool.free_pages(), pool.run_count()), (4, 2));
    }

    #[test]
    fn select_best_effort_covers_from_largest_runs_first()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 2, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 5, 0x10000)).unwrap();
        pool.push(&mut a, run(3, 1, 0x30000)).unwrap();
        // 6 pages: no single run; 5 from cap 2, then 1 split off cap 1.
        let grant = pool
            .select(&mut a, 6, Fit::BestEffort, |cap, _| Some(cap + 100))
            .unwrap();
        let caps: Vec<(u64, u32)> = grant.entries().iter().map(|e| (e.0, e.1)).collect();
        assert_eq!(caps, [(2, 5), (1, 1)]);
        assert_eq!(pool.free_pages(), 2);
    }

    #[test]
    fn select_takes_one_covering_run_whole_or_split_in_either_fit()
    {
        for fit in [Fit::Contiguous, Fit::BestEffort]
        {
            let mut a = arena();
            let mut pool = FreePool::new(refuse);
            pool.push(&mut a, run(1, 3, 0x1000)).unwrap();
            pool.push(&mut a, run(2, 8, 0x10000)).unwrap();
            // Exact: the 3-page run leaves whole, no split.
            let g = pool.select(&mut a, 3, fit, no_split).unwrap();
            assert_eq!(g.entries(), [(1, 3, 0x1000)]);
            // Larger: the 8-page run is split, one entry.
            let g = pool.select(&mut a, 2, fit, |_, _| Some(9)).unwrap();
            assert_eq!(g.entries(), [(2, 2, 0x10000)]);
            assert_eq!(pool.free_pages(), 6);
        }
    }

    #[test]
    fn select_contiguous_fails_unchanged_when_the_split_is_refused()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 4, 0x1000)).unwrap();
        assert_eq!(
            pool.select(&mut a, 2, Fit::Contiguous, |_, _| None)
                .unwrap_err(),
            SelectError::Contiguous
        );
        assert_eq!(pool.free_pages(), 4);
    }

    #[test]
    fn select_best_effort_fails_unchanged_when_no_run_can_be_taken()
    {
        // The free pages cover the request, but every split is refused.
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 4, 0x1000)).unwrap();
        assert_eq!(
            pool.select(&mut a, 2, Fit::BestEffort, |_, _| None)
                .unwrap_err(),
            SelectError::BestEffort
        );
        assert_eq!((pool.free_pages(), pool.run_count()), (4, 1));
    }

    #[test]
    fn select_up_to_takes_the_covering_run_split_to_the_request()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 3, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 20, 0x10000)).unwrap();
        pool.push(&mut a, run(3, 40, 0x100_000)).unwrap();
        // 16 pages: the covering run of the smallest class (20) is split, as Contiguous does.
        let g = pool.select(&mut a, 16, Fit::UpTo, |_, _| Some(9)).unwrap();
        assert_eq!(g.entries(), [(2, 16, 0x10000)]);
        assert_eq!((pool.free_pages(), pool.run_count()), (47, 3));
    }

    #[test]
    fn select_up_to_takes_the_largest_run_whole_on_a_fragmented_pool()
    {
        // No run covers 16 pages: the largest (7) leaves whole, unsplit, and
        // the free pages and run count fall by exactly that run.
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 3, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 7, 0x10000)).unwrap();
        pool.push(&mut a, run(3, 5, 0x100_000)).unwrap();
        let g = pool.select(&mut a, 16, Fit::UpTo, no_split).unwrap();
        assert_eq!(g.entries(), [(2, 7, 0x10000)]);
        assert_eq!((pool.free_pages(), pool.run_count()), (8, 2));
        assert_eq!(runs(&pool, &a), [run(1, 3, 0x1000), run(3, 5, 0x100_000)]);
        // Contiguous on the same pool still refuses.
        assert_eq!(
            pool.select(&mut a, 16, Fit::Contiguous, no_split)
                .unwrap_err(),
            SelectError::Contiguous
        );
    }

    #[test]
    fn select_up_to_falls_to_one_page_and_fails_only_on_an_empty_pool()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        for i in 0..3u64
        {
            pool.push(&mut a, run(i, 1, i * 0x10000)).unwrap();
        }
        for _ in 0..3
        {
            let g = pool.select(&mut a, 16, Fit::UpTo, no_split).unwrap();
            assert_eq!(g.count, 1);
            assert_eq!(g.entries()[0].1, 1);
        }
        assert_eq!((pool.free_pages(), pool.run_count()), (0, 0));
        assert_eq!(
            pool.select(&mut a, 16, Fit::UpTo, no_split).unwrap_err(),
            SelectError::Contiguous
        );
    }

    #[test]
    fn select_up_to_fails_unchanged_when_the_covering_split_is_refused()
    {
        // A run covers the request but cannot be split: the selection does not
        // fall back to taking it whole, which would exceed the request.
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 3, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 20, 0x10000)).unwrap();
        assert_eq!(
            pool.select(&mut a, 16, Fit::UpTo, |_, _| None).unwrap_err(),
            SelectError::Contiguous
        );
        assert_eq!((pool.free_pages(), pool.run_count()), (23, 2));
    }

    /// A merge the kernel accepts only of cap 1 and its split remainder 7.
    fn merge_1_7(parent: u64, tail: u64) -> bool
    {
        (parent, tail) == (1, 7)
    }

    #[test]
    fn a_taken_run_given_back_merges_into_its_remainder_without_a_slot()
    {
        let mut a = arena();
        let mut pool = FreePool::new(merge_1_7);
        pool.push(&mut a, run(1, 4, 0x1000)).unwrap();
        let c = pool.largest(&a).unwrap();
        let (cap, phys) = pool.take_exactly(&mut a, c, 1, |_, _| Some(7)).unwrap();
        // Every slot taken: a run that merges with no neighbour finds none.
        while a.alloc(Node::Run(run(0, 1, 0)), NODE_NULL).is_some()
        {}
        let apart = run(5, 1, 0x9000);
        assert_eq!(pool.push_reserved(&mut a, apart).unwrap_err(), apart);
        pool.push_reserved(&mut a, run(cap, 1, phys)).unwrap();
        assert_eq!(runs(&pool, &a), [run(1, 4, 0x1000)]);
        assert_eq!((pool.free_pages(), pool.run_count()), (4, 1));
    }

    #[test]
    fn push_reserved_takes_the_reserve_push_leaves()
    {
        let mut a = Arena::new(VecStore::default());
        a.set_reserve(1);
        // SAFETY: VecStore grows on write.
        unsafe { a.add_page() };
        let mut pool = FreePool::new(refuse);
        let mut i = 0u32;
        while pool
            .push(&mut a, run(u64::from(i), 1, u64::from(i) * 0x10000))
            .is_ok()
        {
            i += 1;
        }
        assert_eq!(a.free_count(), 1);
        let last = run(9999, 1, 0xFFFF_0000);
        pool.push_reserved(&mut a, last).unwrap();
        assert_eq!(pool.push_reserved(&mut a, last).unwrap_err(), last);
        assert_eq!(pool.run_count(), u64::from(i) + 1);
    }

    /// The slot of the run at `phys_base`, found down the address tree.
    fn find<S: SlotStore>(pool: &FreePool, a: &Arena<S>, phys_base: u64) -> NodeIdx
    {
        let mut cur = pool.root;
        while let Some((p, right)) = tree_node(a, cur)
        {
            if p.phys_base == phys_base
            {
                return cur;
            }
            cur = if p.phys_base < phys_base
            {
                right
            }
            else
            {
                p.left
            };
        }
        NODE_NULL
    }

    /// The subtree at `idx`'s nodes in order, appended to `out`, after
    /// checking each against the AA tree's level rules; returns its height.
    fn walk<S: SlotStore>(a: &Arena<S>, idx: NodeIdx, out: &mut Vec<(NodeIdx, PooledRun)>) -> u32
    {
        let Some((p, right)) = tree_node(a, idx)
        else
        {
            return 0;
        };
        let level = p.level();
        assert_eq!(
            level_of(a, p.left) + 1,
            level,
            "left child not one level below"
        );
        let right_level = level_of(a, right);
        assert!(
            right_level == level || right_level + 1 == level,
            "right child neither at nor one below its parent's level"
        );
        assert!(
            level_of(a, right_of(a, right)) < level,
            "two right links on one level"
        );
        let left_height = walk(a, p.left, out);
        out.push((idx, p));
        let right_height = walk(a, right, out);
        1 + left_height.max(right_height)
    }

    /// Check every invariant of the pool: the address tree's in-order bases
    /// ascend over disjoint runs, its levels keep the AA rules and its height
    /// is at most `2 * log2(n + 1)`; no two adjacent runs are a pair
    /// `merges` accepts; each run is on its size class's list once and the
    /// bitmaps mark exactly the non-empty classes; the totals match the runs.
    fn check<S: SlotStore>(pool: &FreePool, a: &Arena<S>, merges: fn(u64, u64) -> bool)
    {
        let mut nodes = Vec::new();
        let height = walk(a, pool.root, &mut nodes);
        let n = u32::try_from(nodes.len()).unwrap();
        assert!(
            height <= 2 * ((n + 1).bit_width() - 1).max(1),
            "height {height} for {n} runs"
        );
        for pair in nodes.windows(2)
        {
            let (lo, hi) = (pair[0].1.run(), pair[1].1.run());
            let end = end_of(&lo).unwrap();
            assert!(end <= hi.phys_base, "{lo:x?} overlaps or follows {hi:x?}");
            assert!(
                end != hi.phys_base || !merges(lo.cap_slot, hi.cap_slot),
                "{lo:x?} and {hi:x?} left unmerged"
            );
        }
        let mut listed = Vec::new();
        for class in 0..CLASSES
        {
            let (mut prev, mut cur) = (NODE_NULL, pool.class_head(class));
            while let Some(p) = pooled_of(a, cur)
            {
                assert_eq!(class_of(p.run().page_count), class);
                assert_eq!(p.class_prev, prev);
                listed.push(cur);
                (prev, cur) = (cur, p.class_next);
            }
            let marked = pool.class_bits[row_of(class)] & column_bit(class) != 0;
            assert_eq!(
                marked,
                pool.class_head(class) != NODE_NULL,
                "class {class}'s bit"
            );
        }
        for row in 0..ROWS
        {
            assert_eq!(pool.row_bits & row_bit(row) != 0, pool.class_bits[row] != 0);
        }
        let mut in_tree: Vec<NodeIdx> = nodes.iter().map(|(idx, _)| *idx).collect();
        in_tree.sort_unstable();
        listed.sort_unstable();
        assert_eq!(
            in_tree, listed,
            "the tree and the class lists hold other runs"
        );
        let pages: u64 = nodes.iter().map(|(_, p)| p.run().page_count).sum();
        assert_eq!(
            (pool.pooled_pages(), pool.run_count()),
            (pages, u64::from(n))
        );
    }

    /// Every order of `0..n`.
    fn orders(n: usize) -> Vec<Vec<usize>>
    {
        if n == 0
        {
            return vec![Vec::new()];
        }
        let mut all = Vec::new();
        for rest in orders(n - 1)
        {
            for at in 0..n
            {
                let mut order = rest.clone();
                order.insert(at, n - 1);
                all.push(order);
            }
        }
        all
    }

    // Defect caught: a rotation or a removal that drops, duplicates or
    // misorders a node, or leaves the tree unbalanced, for some order of
    // inserts and removals.
    #[test]
    fn every_order_of_inserts_and_removals_keeps_the_tree_ordered_and_balanced()
    {
        // Disjoint runs one page apart, so none is adjacent to another.
        let at = |i: usize| run(i as u64, 1, 0x1000 + 0x2000 * i as u64);
        for order in orders(7)
        {
            let mut a = arena();
            let mut pool = FreePool::new(refuse);
            for &i in &order
            {
                pool.push(&mut a, at(i)).unwrap();
                check(&pool, &a, refuse);
            }
            assert_eq!(runs(&pool, &a), (0..7).map(at).collect::<Vec<_>>());
        }
        for inserts in orders(5)
        {
            for removals in orders(5)
            {
                let mut a = arena();
                let mut pool = FreePool::new(refuse);
                let free = a.free_count();
                for &i in &inserts
                {
                    pool.push(&mut a, at(i)).unwrap();
                }
                let mut left: Vec<FreeRun> = (0..5).map(at).collect();
                for &i in &removals
                {
                    let idx = find(&pool, &a, at(i).phys_base);
                    assert_eq!(
                        pool.take_exactly(&mut a, idx, 1, no_split),
                        Some((at(i).cap_slot, at(i).phys_base))
                    );
                    left.retain(|r| *r != at(i));
                    check(&pool, &a, refuse);
                    assert_eq!(runs(&pool, &a), left);
                }
                assert_eq!(a.free_count(), free);
            }
        }
    }

    // Defect caught: a run that joins between neighbours it is adjacent to
    // left unmerged with one of them, or a merged run's slot leaked, for some
    // order of returns.
    #[test]
    fn adjacent_runs_merge_into_one_run_and_one_slot_whatever_their_order()
    {
        for order in orders(6)
        {
            let mut a = arena();
            let mut pool = FreePool::new(accept);
            let free = a.free_count();
            for &i in &order
            {
                pool.push(&mut a, run(10 + i as u64, 1, 0x1000 * (1 + i as u64)))
                    .unwrap();
                check(&pool, &a, accept);
            }
            assert_eq!(runs(&pool, &a), [run(10, 6, 0x1000)]);
            assert_eq!(a.free_count(), free - 1);
        }
    }

    /// A merge the kernel accepts only within a group of ten caps, as it
    /// refuses runs that are not derivation siblings.
    const fn same_group(parent: u64, tail: u64) -> bool
    {
        parent / 10 == tail / 10
    }

    // Defect caught: a refused merge that stops the run's other merge, or a
    // merge made across a refusal.
    #[test]
    fn a_refused_boundary_leaves_the_maximal_runs_on_each_side_whatever_the_order()
    {
        // Caps 10..13 at pages 1..4 and 20..23 at pages 4..7: all adjacent,
        // mergeable within each group only.
        let at = |i: usize| {
            let i = i as u64;
            let cap = if i < 3 { 10 + i } else { 17 + i };
            run(cap, 1, 0x1000 * (1 + i))
        };
        for order in orders(6)
        {
            let mut a = arena();
            let mut pool = FreePool::new(same_group);
            for &i in &order
            {
                pool.push(&mut a, at(i)).unwrap();
                check(&pool, &a, same_group);
            }
            assert_eq!(runs(&pool, &a), [run(10, 3, 0x1000), run(20, 3, 0x4000)]);
        }
    }

    /// Pages of the differential model's universe, in regions of
    /// [`REGION`] pages.
    const UNIVERSE: usize = 192;

    /// Pages of one region of the model's universe: runs of two regions never
    /// merge, as boot extents of different parents do not.
    const REGION: u64 = 64;

    /// The model's physical base of page 0.
    const MODEL_BASE: u64 = 0x1_0000_0000;

    /// `page` as an index of the model's pages.
    fn ix(page: u64) -> usize
    {
        usize::try_from(page).unwrap()
    }

    /// The model's merge: a cap is its run's first page, so two runs merge
    /// when they start in one region.
    const fn same_region(parent: u64, tail: u64) -> bool
    {
        parent / REGION == tail / REGION
    }

    /// The runs a pool holding exactly the free pages of `free` holds when
    /// every merge within a region is accepted: the maximal free stretches,
    /// cut at each region's start, each named by its first page.
    fn maximal_runs(free: &[bool]) -> Vec<FreeRun>
    {
        let mut out: Vec<FreeRun> = Vec::new();
        for (page, _) in free.iter().enumerate().filter(|(_, f)| **f)
        {
            let page = page as u64;
            let joins = !page.is_multiple_of(REGION) && free[ix(page) - 1];
            match out.last_mut()
            {
                Some(last) if joins => last.page_count += 1,
                _ => out.push(run(page, 1, MODEL_BASE + page * PAGE_SIZE)),
            }
        }
        out
    }

    // Defect caught: any divergence of the pool from the maximal runs of its
    // free pages (a merge missed or made across a refusal, a run lost or
    // duplicated, a remainder misplaced in the tree), a slot leaked by a
    // merge, or a selection that fails while the pool could serve it.
    #[test]
    fn selections_and_returns_keep_the_pool_the_maximal_runs_of_its_free_pages()
    {
        for seed in [1u64, 7, 0x9E37_79B9, 0xDEAD_BEEF]
        {
            let mut rng = seed;
            let mut next = move || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let mut a = arena();
            for _ in 0..4
            {
                // SAFETY: VecStore grows on write.
                unsafe { a.add_page() };
            }
            let slots = a.free_count();
            let mut pool = FreePool::new(same_region);
            for region in 0..UNIVERSE as u64 / REGION
            {
                let page = region * REGION;
                pool.push(&mut a, run(page, REGION, MODEL_BASE + page * PAGE_SIZE))
                    .unwrap();
            }
            let mut free = [true; UNIVERSE];
            let mut held: Vec<GrantEntry> = Vec::new();
            for _ in 0..3000
            {
                if next() % 2 == 0
                {
                    let want = 1 + u32::try_from(next() % 24).unwrap();
                    let fit = [Fit::Contiguous, Fit::BestEffort, Fit::UpTo][(next() % 3) as usize];
                    let expected = maximal_runs(&free);
                    let longest = expected.iter().map(|r| r.page_count).max().unwrap_or(0);
                    let total = free.iter().filter(|f| **f).count() as u64;
                    let grant =
                        pool.select(&mut a, want, fit, |cap, off| Some(cap + off / PAGE_SIZE));
                    if let Ok(grant) = grant
                    {
                        for &(cap, pages, phys) in grant.entries()
                        {
                            let page = (phys - MODEL_BASE) / PAGE_SIZE;
                            assert_eq!(cap, page, "a run's cap is its first page");
                            for p in page..page + u64::from(pages)
                            {
                                assert!(free[ix(p)], "page {p} granted twice");
                                free[ix(p)] = false;
                            }
                            held.push((cap, pages, phys));
                        }
                    }
                    else
                    {
                        let servable = match fit
                        {
                            Fit::Contiguous => longest >= u64::from(want),
                            Fit::BestEffort => total >= u64::from(want),
                            Fit::UpTo => total > 0,
                        };
                        assert!(!servable, "{fit:?} of {want} refused");
                    }
                }
                else if !held.is_empty()
                {
                    let (cap, pages, phys) = held.swap_remove(ix(next()) % held.len());
                    let back = run(cap, u64::from(pages), phys);
                    match next() % 3
                    {
                        0 => pool.push(&mut a, back).unwrap(),
                        1 => pool.push_reserved(&mut a, back).unwrap(),
                        _ =>
                        {
                            let idx = a.alloc(Node::Run(back), NODE_NULL).unwrap();
                            pool.push_node(&mut a, idx);
                        }
                    }
                    let page = (phys - MODEL_BASE) / PAGE_SIZE;
                    for p in page..page + u64::from(pages)
                    {
                        free[ix(p)] = true;
                    }
                }
                check(&pool, &a, same_region);
                assert_eq!(runs(&pool, &a), maximal_runs(&free));
                assert_eq!(a.free_count(), slots - pool.run_count(), "a slot leaked");
            }
        }
    }

    /// The slots one insert and one removal touch in a pool of `n` runs
    /// returned in ascending order, none adjacent to another.
    fn insert_remove_cost(n: u64) -> (u64, u64)
    {
        let mut a = Arena::new(CountingStore::default());
        for _ in 0..=(n + 1) / SLOTS_PER_PAGE
        {
            // SAFETY: VecStore grows on write.
            unsafe { a.add_page() };
        }
        let mut pool = FreePool::new(refuse);
        for i in 0..n
        {
            pool.push(&mut a, run(i, 1, i * 0x10000)).unwrap();
        }
        let mid = n / 2 * 0x10000 + 0x8000;
        a.store().touched.set(0);
        pool.push(&mut a, run(n, 1, mid)).unwrap();
        let insert = a.store().touched.get();
        let idx = find(&pool, &a, mid);
        a.store().touched.set(0);
        pool.take_exactly(&mut a, idx, 1, no_split).unwrap();
        (insert, a.store().touched.get())
    }

    // Defect caught: an insert or a removal that walks the pool.
    #[test]
    fn an_insert_and_a_removal_touch_slots_logarithmic_in_the_runs()
    {
        for k in 4..=14u64
        {
            let (insert, remove) = insert_remove_cost(1 << k);
            // A bounded number of slots for each level of a tree at most
            // `2 * (k + 1)` deep; a walk would touch `2^k`.
            let bound = 32 * 2 * (k + 1);
            assert!(
                insert <= bound && remove <= bound,
                "{insert} and {remove} slots at 2^{k} runs"
            );
        }
    }

    #[test]
    fn grant_entries_clamps_a_count_past_the_array_to_every_entry()
    {
        let grant = Grant {
            entries: [(1, 2, 3); MAX_GRANT_RUNS],
            count: MAX_GRANT_RUNS + 1,
        };
        assert_eq!(grant.entries().len(), MAX_GRANT_RUNS);
    }
}
