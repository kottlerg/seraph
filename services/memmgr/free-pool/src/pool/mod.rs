// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pool/mod.rs

//! The free pool: arena-backed free runs, ordered by physical base and by size.
//!
//! Each run is a [`Node::Pooled`] slot that is a node of two AA trees (balanced
//! binary search trees, [`crate::aa`]) at once, threaded through the runs' own
//! slots, each through its own view of the slot (`ByAddress`, `BySize`). One is
//! the address tree, ordered by `phys_base`, so a run finds its physical
//! neighbours, joins the pool and leaves it in `O(log P)` steps, P the runs,
//! with no slot beyond its own. A run that joins merges with each neighbour it
//! is adjacent to, when the kernel accepts the merge, so the pool needs no
//! coalescing pass. The others are the size trees, one for each NUMA node
//! class ([`node`]), each ordered by page count, so a selection within a
//! class finds the smallest run that covers a request (best fit) and the
//! largest run in one descent each, `O(log P)` steps however many runs share
//! a size; each class's first run at or above each of [`MARKS`] pages is also
//! kept, so a request one of them covers, every one-page and every
//! whole-chunk request among them, takes its run with no descent. A node-blind
//! selection takes the best of the classes' bests, one descent on a pool of
//! one node, which files every run in class 0. The
//! address tree holds runs of every class, and a run merges only with a
//! neighbour of its own. The run count is bounded by the arena, that is by
//! RAM, not by a constant. Grant selection ([`FreePool::select`]) lives here
//! too so its fit and partial-grant rules are host-tested. See
//! `services/memmgr/docs/memory-pool.md` § Free-Pool Data Structure and
//! § Allocation.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall_abi::{MSG_CAP_SLOTS_MAX, PAGE_SIZE};

use crate::aa::{self, AaNode, Side};
use crate::arena::{Arena, NODE_NULL, Node, NodeIdx, SlotStore};
use crate::{DEMAND_CHUNK_PAGES, FreeRun};

mod cache;
mod node;
mod reserve;

use cache::head_to_chunk_alignment;
pub use cache::{CACHE_CHUNKS_MAX, CACHE_POOL_SHARE, CacheFill, Refill, RefillRuns, cache_bound};
pub use node::{MAX_NODES, NODE_NONE, NodeOrder, node_class};
pub use reserve::window_record;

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

/// A run on the free pool, a node of the address tree and of the size tree:
/// the run's cap, base and page count; its node class ([`node_class`]), in
/// the base word's low bits ([`CLASS_MASK`]); its levels in the two trees, in the
/// page-count word's top bits ([`SIZE_LEVEL_SHIFT`], [`ADDRESS_LEVEL_SHIFT`]);
/// its left child in the address tree, its right child there being the slot's
/// `next` link; and its two children in the size tree. [`NODE_NULL`] ends
/// each link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PooledRun
{
    cap_slot: u64,
    phys_base: u64,
    pages: u64,
    left: NodeIdx,
    smaller: NodeIdx,
    larger: NodeIdx,
}

/// The page-count bits of a pooled run's page-count word. A run's bytes lie in
/// the address space, so its page count is below `2^52`.
const PAGES_MASK: u64 = (1 << 52) - 1;

/// The bits of a pooled run's base word that hold its node class: a run's base
/// is page-aligned, so its low bits are free.
const CLASS_MASK: u64 = (1 << 9) - 1;

// Every class, the none class included, fits below the page offset.
const _: () = assert!(NODE_NONE as u64 <= CLASS_MASK && CLASS_MASK < PAGE_SIZE);

/// The values the class bits of a run's base hold.
const CLASSES: usize = 512;

// The class bits hold every class value.
const _: () = assert!(CLASSES as u64 == CLASS_MASK + 1);

/// The size trees: one for each node class below [`MAX_NODES`] and one for
/// [`NODE_NONE`], the classes a run is filed under ([`FreePool::class_of`]
/// holds every class to [`NODE_NONE`] at most). [`FreePool`] keeps a word
/// for each, its root, and one for each of [`MARKS`], its first run there.
const SIZE_TREES: usize = NODE_NONE as usize + 1;

/// The page counts at which [`FreePool`] keeps each size tree's first run,
/// ascending: one page, so its smallest run, which covers every one-page
/// request; one chunk, so the best fit of a whole-chunk request; and one
/// chunk less a page past that, the least run that holds a chunk from a
/// 64 KiB-aligned physical address wherever it starts, which a whole-chunk
/// request takes when its best fit holds no such chunk
/// ([`FreePool::take_contiguous`]). A selection, a split's remainder and a
/// returned run reach these sizes in every boot
/// (services/memmgr/docs/memory-pool.md § Free-Pool Data Structure).
const MARKS: [u64; 3] = [
    1,
    DEMAND_CHUNK_PAGES as u64,
    2 * DEMAND_CHUNK_PAGES as u64 - 1,
];

/// A word for each size tree, every one [`NODE_NULL`]: an empty pool's roots,
/// and its first runs at each mark. A constant, so [`FreePool::new`] writes
/// each array into the pool it returns rather than into a frame of its own.
const NO_RUNS: [NodeIdx; SIZE_TREES] = [NODE_NULL; SIZE_TREES];

/// [`NO_RUNS`] at each mark: an empty pool's first runs.
const NO_FIRSTS: [[NodeIdx; SIZE_TREES]; MARKS.len()] = [NO_RUNS; MARKS.len()];

// Every page count a run's bytes can have fits below the levels.
const _: () = assert!(u64::MAX / PAGE_SIZE <= PAGES_MASK);

/// The bits of a node's level in one tree. An AA node of level L roots at
/// least `2^L - 1` nodes, and the arena holds fewer than `2^58` slots of 64
/// bytes in a 64-bit address space, so no level passes 58.
const LEVEL_BITS: u32 = 6;

/// A level's bits, shifted down.
const LEVEL_MASK: u64 = (1 << LEVEL_BITS) - 1;

/// The bit of a pooled run's page-count word at which its level in the size
/// tree starts: just above the page count.
const SIZE_LEVEL_SHIFT: u32 = PAGES_MASK.count_ones();

/// The bit of a pooled run's page-count word at which its level in the address
/// tree starts: just above its level in the size tree, filling the word.
const ADDRESS_LEVEL_SHIFT: u32 = SIZE_LEVEL_SHIFT + LEVEL_BITS;

// The two levels fill the word above the page count.
const _: () = assert!(ADDRESS_LEVEL_SHIFT + LEVEL_BITS == u64::BITS);
// The highest level a tree of the slots an address space holds reaches fits.
const _: () = assert!((u64::BITS - crate::arena::SLOT_SIZE.trailing_zeros()) as u64 <= LEVEL_MASK);

impl PooledRun
{
    /// `run`, of class `class`, as a node of level 1 with no children in
    /// either tree.
    const fn leaf(run: FreeRun, class: u16) -> Self
    {
        Self {
            cap_slot: run.cap_slot,
            phys_base: (run.phys_base & !CLASS_MASK) | (class as u64 & CLASS_MASK),
            pages: (run.page_count & PAGES_MASK)
                | (1 << SIZE_LEVEL_SHIFT)
                | (1 << ADDRESS_LEVEL_SHIFT),
            left: NODE_NULL,
            smaller: NODE_NULL,
            larger: NODE_NULL,
        }
    }

    /// The run.
    #[must_use]
    pub const fn run(&self) -> FreeRun
    {
        FreeRun {
            cap_slot: self.cap_slot,
            page_count: self.pages & PAGES_MASK,
            phys_base: self.base(),
        }
    }

    /// The run's physical base.
    const fn base(&self) -> u64
    {
        self.phys_base & !CLASS_MASK
    }

    /// The run's node class ([`node_class`]).
    #[must_use]
    pub const fn class(&self) -> u16
    {
        // At most `CLASS_MASK`, so it fits a `u16`.
        (self.phys_base & CLASS_MASK) as u16
    }

    /// Replace the run, keeping the node's class, levels and links.
    const fn set_run(&mut self, run: FreeRun)
    {
        self.cap_slot = run.cap_slot;
        self.phys_base = (run.phys_base & !CLASS_MASK) | (self.phys_base & CLASS_MASK);
        self.pages = (run.page_count & PAGES_MASK) | (self.pages & !PAGES_MASK);
    }

    /// The node's level in the tree whose level starts at bit `shift` of the
    /// page-count word.
    const fn level(&self, shift: u32) -> u64
    {
        self.pages.wrapping_shr(shift) & LEVEL_MASK
    }

    /// Set the node's level in the tree whose level starts at bit `shift`,
    /// leaving every other bit of its page-count word.
    const fn set_level(&mut self, shift: u32, level: u64)
    {
        self.pages = (self.pages & !LEVEL_MASK.wrapping_shl(shift))
            | (level & LEVEL_MASK).wrapping_shl(shift);
    }
}

/// The address tree's view of a pooled run: ordered by physical base, its
/// level at [`ADDRESS_LEVEL_SHIFT`], its left child in the run's `left`, its
/// right child in the slot's `next` link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ByAddress(PooledRun);

impl AaNode for ByAddress
{
    fn of(node: &Node) -> Option<Self>
    {
        pooled_in(*node).map(Self)
    }

    fn into_node(self) -> Node
    {
        Node::Pooled(self.0)
    }

    fn key(&self) -> u64
    {
        self.0.base()
    }

    fn level(&self) -> u64
    {
        self.0.level(ADDRESS_LEVEL_SHIFT)
    }

    fn set_level(&mut self, level: u64)
    {
        self.0.set_level(ADDRESS_LEVEL_SHIFT, level);
    }

    fn children(&self, next: NodeIdx) -> (NodeIdx, NodeIdx)
    {
        (self.0.left, next)
    }

    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, _next: NodeIdx) -> NodeIdx
    {
        self.0.left = left;
        right
    }
}

/// The size tree's view of a pooled run: ordered by page count within its
/// class's tree, its level at [`SIZE_LEVEL_SHIFT`], both children in the run
/// (`smaller`, `larger`), so the slot's `next` link stays the address
/// tree's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BySize(PooledRun);

impl AaNode for BySize
{
    fn of(node: &Node) -> Option<Self>
    {
        pooled_in(*node).map(Self)
    }

    fn into_node(self) -> Node
    {
        Node::Pooled(self.0)
    }

    fn key(&self) -> u64
    {
        self.0.pages & PAGES_MASK
    }

    fn level(&self) -> u64
    {
        self.0.level(SIZE_LEVEL_SHIFT)
    }

    fn set_level(&mut self, level: u64)
    {
        self.0.set_level(SIZE_LEVEL_SHIFT, level);
    }

    fn children(&self, _next: NodeIdx) -> (NodeIdx, NodeIdx)
    {
        (self.0.smaller, self.0.larger)
    }

    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, next: NodeIdx) -> NodeIdx
    {
        self.0.smaller = left;
        self.0.larger = right;
        next
    }
}

/// The free pool: the roots of the address tree and the size tree, the
/// kernel's merge, the running totals, and the receive threads' caches of
/// free demand-chunk runs (`cache`). The totals are atomics, so a holder of
/// the ledger lock shared reads them; each is written through `&mut self`,
/// but for the pages of the cached runs and the reserved ones, which a shared
/// demand fault's take of a cached or a reserved run lowers through `&self`
/// by a compare-and-swap of the listed pages that checks the room
/// ([`FreePool::reserve_listed`], [`FreePool::reserve_reserved`]).
pub struct FreePool
{
    /// The root of the address tree, [`NODE_NULL`] for an empty pool.
    root: NodeIdx,
    /// The roots of the size trees, indexed by node class ([`node_class`],
    /// [`SIZE_TREES`]), [`NODE_NULL`] for a class with no run.
    sizes: [NodeIdx; SIZE_TREES],
    /// The first run at or above each of [`MARKS`] pages in each size tree,
    /// indexed by mark, then as `sizes`: the node of least (page count,
    /// slot) among the tree's runs of at least that many pages, so at the
    /// first mark the tree's leftmost node, its smallest run; [`NODE_NULL`]
    /// for none. A selection one of them covers, every one-page and every
    /// whole-chunk selection among them, takes it with no descent
    /// ([`FreePool::covering_in`]), and a split's remainder that stays at or
    /// above its mark keeps its place with no walk ([`FreePool::refile`]), so
    /// their steps do not follow the tree's shape, which the order of every
    /// earlier link and unlink sets.
    firsts: [[NodeIdx; SIZE_TREES]; MARKS.len()],
    /// The kernel's `memory_merge`: `merge(parent, tail)` folds the run of
    /// cap `tail`, which starts where the run of cap `parent` ends, into
    /// `parent`, and returns whether it did. Every run that joins the pool is
    /// offered to each neighbour it is adjacent to through it.
    merge: fn(u64, u64) -> bool,
    /// Pages of the runs on the pool's lists.
    free_pages: AtomicU64,
    /// Runs on the pool's lists.
    runs: AtomicU64,
    /// The first cache node ([`Node::Cache`]), chained through the cache
    /// nodes' slot links; [`NODE_NULL`] while no receive thread has one.
    caches: NodeIdx,
    /// Pages of the cached runs, on a cache or in a refill in flight.
    cached: AtomicU64,
    /// Pages of the runs off the pool's lists that a selection reaches: those
    /// on a cache, and those reserved for superpage windows' chunks.
    listed: AtomicU64,
    /// Drains so far ([`FreePool::drain_caches`]): a refill that began
    /// before the last drain files no run on a cache.
    drains: u64,
    /// Pages of the reserved chunks of superpage windows, parts of their runs
    /// ([`FreePool::reserved_pages`]).
    reserved: AtomicU64,
    /// The first window record ([`Node::Reserve`]), the oldest, chained
    /// through the records' slot links; [`NODE_NULL`] while no chunk is
    /// reserved.
    windows: NodeIdx,
    /// The last window record, the newest; [`NODE_NULL`] with `windows`.
    windows_tail: NodeIdx,
    /// The records on the chain from `windows` ([`FreePool::chained_windows`]).
    windows_chained: u64,
    /// The windows reserved so far ([`FreePool::window_counts`]).
    windows_opened: u64,
    /// The windows whose last reserved chunk a fault took, each then backed
    /// whole from its one aligned run ([`FreePool::count_window_filled`]).
    windows_filled: AtomicU64,
    /// Windows a fault filled whose records are still on the chain
    /// ([`FreePool::prune_filled`]).
    filled_pending: AtomicU64,
    /// Pages of the runs that could not be filed, the arena's reserve spent
    /// too: owned, counted in the pool's total, on no list
    /// ([`FreePool::stranded_pages`]).
    stranded: u64,
    /// The kernel's `CAP_INFO_MEMORY_NODE` of a run's cap, as its class
    /// ([`node_class`]): read once for each run that joins the pool on a
    /// machine of more than one node ([`FreePool::place_by`]). `None` on one
    /// node, where every run is of class 0 and no run's node is read.
    place: Option<fn(u64) -> u16>,
    /// The highest node class a run has been filed under, [`NODE_NONE`]
    /// aside: a node-blind search looks at the size trees of the classes up to
    /// it and at [`NODE_NONE`]'s, and on one node at class 0's alone.
    top_class: u16,
    /// The classes a run has been filed under, bit `c % 64` of word
    /// `c / 64` for class `c`: the nodes with memory
    /// ([`FreePool::window_class`]).
    filed: [u64; CLASSES.div_ceil(64)],
}

/// Class `class`'s bit in its word of [`FreePool`]'s filed classes.
fn class_bit(class: u16) -> u64
{
    1u64.wrapping_shl(u32::from(class % 64))
}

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
        | Node::Badge(_)
        | Node::Owned(_)
        | Node::Holder(_)
        | Node::Reserve(_) => None,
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

/// The first byte past `run`, `None` past the address space.
fn end_of(run: &FreeRun) -> Option<u64>
{
    run.page_count
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| run.phys_base.checked_add(bytes))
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
            sizes: NO_RUNS,
            firsts: NO_FIRSTS,
            merge,
            free_pages: AtomicU64::new(0),
            runs: AtomicU64::new(0),
            caches: NODE_NULL,
            cached: AtomicU64::new(0),
            listed: AtomicU64::new(0),
            drains: 0,
            reserved: AtomicU64::new(0),
            windows: NODE_NULL,
            windows_tail: NODE_NULL,
            windows_chained: 0,
            windows_opened: 0,
            windows_filled: AtomicU64::new(0),
            filled_pending: AtomicU64::new(0),
            stranded: 0,
            place: None,
            top_class: 0,
            filed: [0; CLASSES.div_ceil(64)],
        }
    }

    /// Class each run that joins the pool from here on by `place`, the
    /// kernel's node of its cap as a class ([`node_class`]). Set before the
    /// first run joins on a machine of more than one node, and never on one,
    /// so a single-node pool reads no run's node.
    pub const fn place_by(&mut self, place: fn(u64) -> u16)
    {
        self.place = Some(place);
    }

    /// Count `run` stranded: being filed, it merged with no neighbour while
    /// the arena had no free slot, its reserve included, so it stays owned and
    /// counted in the pool's total but on no list
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows, Demotion).
    pub const fn strand(&mut self, run: &FreeRun)
    {
        self.stranded = self.stranded.saturating_add(run.page_count);
    }

    /// Pages stranded so far ([`FreePool::strand`]), which
    /// `QUERY_POOL_STATUS` reports as `data[48]`.
    #[must_use]
    pub const fn stranded_pages(&self) -> u64
    {
        self.stranded
    }

    /// Pages in free runs: owned by memmgr and lent to no process, on the
    /// pool's lists, cached ([`FreePool::cached_pages`]) or reserved for a
    /// superpage window's chunk ([`FreePool::reserved_pages`]). Falls on
    /// allocation, rises on reclamation; the observable `QUERY_POOL_STATUS`
    /// reports as `free`.
    #[must_use]
    pub fn free_pages(&self) -> u64
    {
        self.free_pages
            .load(Ordering::Relaxed)
            .saturating_add(self.cached.load(Ordering::Relaxed))
            .saturating_add(self.reserved.load(Ordering::Relaxed))
    }

    /// Pages of the runs on the pool's lists, which a selection takes from:
    /// the free pages less the cached and the reserved ones
    /// ([`FreePool::cached_pages`], [`FreePool::reserved_pages`]).
    #[must_use]
    pub fn pooled_pages(&self) -> u64
    {
        self.free_pages.load(Ordering::Relaxed)
    }

    /// Pages a selection reaches: the runs on the pool's lists, and those on
    /// a cache or reserved for a superpage window's chunk, which a failed
    /// selection drains or releases into the pool first. The run of a refill
    /// in flight ([`FreePool::begin_refill`]) is not among them, so every
    /// admission and draw reads these rather than the free pages.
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
    /// for none), in its class ([`FreePool::class_of`]). One descent of the
    /// address tree finds its neighbours. When the one below, of the same
    /// class, ends where `run` starts and the kernel merges them, it absorbs
    /// `run`, and then the one above when that is of the class too, starts
    /// where the joined run ends and merges; else when the one above, of the
    /// class, starts where `run` ends and merges, `run` absorbs it in its
    /// slot; else `run` joins the trees in `idx`. So no merge joins two
    /// nodes' memory. A merge frees `idx`. At most two merges, `O(log P)`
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
        let class = self.class_of(run.cap_slot);
        let mut path = aa::Path::new();
        let (below, above) = self.descend(arena, run.phys_base, idx, &mut path);
        if self.merge_below(arena, run, class, below, above)
            || self.merge_above(arena, run, class, below, above)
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
                node: Node::Pooled(PooledRun::leaf(run, class)),
                next: NODE_NULL,
            },
        );
        self.root = aa::insert_path::<ByAddress, S>(arena, &path, idx);
        let root = aa::insert::<BySize, S>(arena, self.sizes_of(class), idx);
        self.set_sizes(class, root);
        self.note_linked(arena, class, idx);
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_add(run.page_count);
        // Each filed run holds its own slot, so the count stays below the slot count.
        *self.runs.get_mut() = self.runs.load(Ordering::Relaxed).saturating_add(1);
        Ok(())
    }

    /// The class of a run of cap `cap_slot` joining the pool: its node as the
    /// kernel places it, read through [`FreePool::place_by`]'s function, which
    /// raises [`FreePool::top_class`] to a node class above it, or class 0 on a
    /// pool of one node, which reads nothing.
    fn class_of(&mut self, cap_slot: u64) -> u16
    {
        let class = self.place.map_or(0, |place| place(cap_slot).min(NODE_NONE));
        if class < NODE_NONE
        {
            self.top_class = self.top_class.max(class);
        }
        if let Some(word) = self.filed.get_mut(usize::from(class / 64))
        {
            *word |= class_bit(class);
        }
        class
    }

    /// Whether a run has been filed under class `class`: its node has memory.
    #[must_use]
    pub fn class_filed(&self, class: u16) -> bool
    {
        self.filed
            .get(usize::from(class / 64))
            .is_some_and(|word| word & class_bit(class) != 0)
    }

    /// The root of class `class`'s size tree, [`NODE_NULL`] when it holds no
    /// run.
    fn sizes_of(&self, class: u16) -> NodeIdx
    {
        self.sizes
            .get(usize::from(class))
            .copied()
            .unwrap_or(NODE_NULL)
    }

    /// Make `root` the root of class `class`'s size tree.
    fn set_sizes(&mut self, class: u16, root: NodeIdx)
    {
        if let Some(r) = self.sizes.get_mut(usize::from(class))
        {
            *r = root;
        }
    }

    /// The first run at or above mark `mark` ([`MARKS`]) of class `class`'s
    /// size tree, [`NODE_NULL`] when it holds no run of that many pages.
    fn first_of(&self, mark: usize, class: u16) -> NodeIdx
    {
        self.firsts
            .get(mark)
            .and_then(|firsts| firsts.get(usize::from(class)))
            .copied()
            .unwrap_or(NODE_NULL)
    }

    /// Make `idx` the first run at or above mark `mark` of class `class`'s
    /// size tree.
    fn set_first(&mut self, mark: usize, class: u16, idx: NodeIdx)
    {
        if let Some(first) = self
            .firsts
            .get_mut(mark)
            .and_then(|firsts| firsts.get_mut(usize::from(class)))
        {
            *first = idx;
        }
    }

    /// Note `idx`, just linked into class `class`'s size tree or grown in
    /// place there, as the first run at or above each mark its page count
    /// reaches when it orders (page count, then slot) before the one noted
    /// there, or none is: no step of the tree.
    fn note_linked<S: SlotStore>(&mut self, arena: &Arena<S>, class: u16, idx: NodeIdx)
    {
        let key = |at: NodeIdx| aa::read::<BySize, S>(arena, at).map(|(n, _, _)| (n.key(), at));
        let Some(new) = key(idx)
        else
        {
            return;
        };
        for (mark, &least) in MARKS.iter().enumerate()
        {
            // The marks ascend, so a run below one is below every later one.
            if new.0 < least
            {
                break;
            }
            if key(self.first_of(mark, class)).is_none_or(|noted| new < noted)
            {
                self.set_first(mark, class, idx);
            }
        }
    }

    /// Read the first run at or above mark `mark` of class `class`'s size
    /// tree again, after the one noted left the tree, moved in it, or fell
    /// below the mark: one descent.
    fn reread_first<S: SlotStore>(&mut self, arena: &Arena<S>, mark: usize, class: u16)
    {
        let least = MARKS.get(mark).copied().unwrap_or(u64::MAX);
        let first =
            aa::at_or_above::<BySize, S>(arena, self.sizes_of(class), least).unwrap_or(NODE_NULL);
        self.set_first(mark, class, first);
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
        path: &mut aa::Path,
    ) -> (NodeIdx, NodeIdx)
    {
        let (mut below, mut above) = (NODE_NULL, NODE_NULL);
        let mut cur = self.root;
        while let Some((n, left, right)) = aa::read::<ByAddress, S>(arena, cur)
        {
            if (n.key(), cur) < (phys_base, idx)
            {
                path.push(cur, Side::Right);
                below = cur;
                cur = right;
            }
            else
            {
                path.push(cur, Side::Left);
                above = cur;
                cur = left;
            }
        }
        (below, above)
    }

    /// Fold `run`, of class `class`, into `below`, its neighbour below,
    /// when `below` is of that class, ends where `run` starts, and the kernel
    /// merges them; then fold `above`, the neighbour above, into the joined
    /// run the same way, its slot leaving the pool. Returns whether `run` was
    /// folded.
    fn merge_below<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        run: FreeRun,
        class: u16,
        below: NodeIdx,
        above: NodeIdx,
    ) -> bool
    {
        let Some(b) = pooled_of(arena, below)
            .filter(|p| p.class() == class)
            .map(|p| p.run())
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
            && a.class() == class
            && end_of(&joined) == Some(a.base())
            && (self.merge)(b.cap_slot, a.cap_slot)
        {
            // `above` leaves both trees and the totals; its pages come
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

    /// Fold `above`, `run`'s neighbour above, into `run`, of class `class`,
    /// when `above` is of that class, starts where `run` ends, and the kernel
    /// merges them: `above`'s slot takes `run`'s cap and base and the joined
    /// count. Its key moves down to `run`'s base, which keeps the tree's order
    /// since `below` lies below that base. Returns whether `run` was folded.
    fn merge_above<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        run: FreeRun,
        class: u16,
        below: NodeIdx,
        above: NodeIdx,
    ) -> bool
    {
        let Some(a) = pooled_of(arena, above)
            .filter(|p| p.class() == class)
            .map(|p| p.run())
        else
        {
            return false;
        };
        let below_lower = pooled_of(arena, below).is_none_or(|p| p.base() < run.phys_base);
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

    /// Take the pooled run `p` at `idx` out of both trees, leaving its slot to
    /// the caller (still holding the run).
    fn unlink<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx, p: PooledRun)
    {
        self.root = aa::remove::<ByAddress, S>(arena, self.root, idx);
        let root = aa::remove::<BySize, S>(arena, self.sizes_of(p.class()), idx);
        self.set_sizes(p.class(), root);
        for mark in 0..MARKS.len()
        {
            if idx == self.first_of(mark, p.class())
            {
                self.reread_first(arena, mark, p.class());
            }
        }
        let pages = p.run().page_count;
        // `p` was a filed run, so both counters include it.
        *self.free_pages.get_mut() = self
            .free_pages
            .load(Ordering::Relaxed)
            .saturating_sub(pages);
        *self.runs.get_mut() = self.runs.load(Ordering::Relaxed).saturating_sub(1);
    }

    /// Store `run` in the pooled slot `idx`, at an unchanged place in the
    /// address tree, which `run`'s base must keep in order, and in the slot's
    /// class: a split's remainder and a merged run hold the memory of the run
    /// they came from. In the size tree the node keeps its place when its new
    /// key still lies between its in-order neighbours' (a split's remainder
    /// still above every smaller run of its class, the usual case), and is
    /// taken out and linked again otherwise. A remainder of the first run at
    /// or above a mark ([`MARKS`]) that stays at or above it keeps its place
    /// with no walk, since every run below it holds fewer pages than the mark.
    /// Leaves the totals to the caller.
    fn refile<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx, run: FreeRun)
    {
        let Some(p) = pooled_of(arena, idx)
        else
        {
            return;
        };
        let key = (run.page_count, idx);
        let class = p.class();
        let grew = run.page_count > p.run().page_count;
        let stays = match run.page_count.cmp(&p.run().page_count)
        {
            core::cmp::Ordering::Equal => true,
            core::cmp::Ordering::Less =>
            {
                MARKS.iter().enumerate().any(|(mark, &least)| {
                    run.page_count >= least && idx == self.first_of(mark, class)
                }) || self
                    .size_neighbour(arena, class, idx, Side::Left)
                    .is_none_or(|below| below < key)
            }
            core::cmp::Ordering::Greater => self
                .size_neighbour(arena, class, idx, Side::Right)
                .is_none_or(|above| key < above),
        };
        if stays
        {
            update(arena, idx, |q| q.set_run(run));
        }
        else
        {
            let root = aa::remove::<BySize, S>(arena, self.sizes_of(class), idx);
            update(arena, idx, |q| q.set_run(run));
            let root = aa::insert::<BySize, S>(arena, root, idx);
            self.set_sizes(class, root);
        }
        // A first run that moved, or fell below its mark, may no longer be
        // the first there. Any other run becomes the first at a mark only by
        // moving or growing to order before the one noted: one that shrank in
        // place still orders after the first at every mark it reaches.
        for (mark, &least) in MARKS.iter().enumerate()
        {
            if idx == self.first_of(mark, class) && (!stays || run.page_count < least)
            {
                self.reread_first(arena, mark, class);
            }
        }
        if !stays || grew
        {
            self.note_linked(arena, class, idx);
        }
    }

    /// The key (page count, slot) of the run next to the one at `idx` in its
    /// class `class`'s size tree on `side`: the one below for
    /// [`Side::Left`], above for [`Side::Right`]; `None` when there is none.
    /// The nearest node of `idx`'s own subtree on that side when it has one,
    /// else the nearest ancestor on that side; `O(log P)` slots either way.
    fn size_neighbour<S: SlotStore>(
        &self,
        arena: &Arena<S>,
        class: u16,
        idx: NodeIdx,
        side: Side,
    ) -> Option<(u64, NodeIdx)>
    {
        let (n, left, right) = aa::read::<BySize, S>(arena, idx)?;
        let mut at = match side
        {
            Side::Left => left,
            Side::Right => right,
        };
        // The child's subtree, if any, holds the neighbour at its edge
        // nearest `idx`.
        while let Some((c, l, r)) = aa::read::<BySize, S>(arena, at)
        {
            let on = match side
            {
                Side::Left => r,
                Side::Right => l,
            };
            if on == NODE_NULL
            {
                return Some((c.key(), at));
            }
            at = on;
        }
        // Else the last node the descent to `idx` leaves toward it from that
        // side.
        let key = (n.key(), idx);
        let mut nearest = None;
        let mut cur = self.sizes_of(class);
        while cur != idx
        {
            let (c, l, r) = aa::read::<BySize, S>(arena, cur)?;
            let here = (c.key(), cur);
            if here < key
            {
                if side == Side::Left
                {
                    nearest = Some(here);
                }
                cur = r;
            }
            else
            {
                if side == Side::Right
                {
                    nearest = Some(here);
                }
                cur = l;
            }
        }
        nearest
    }

    /// The smallest run covering at least `want` pages (best fit), whatever
    /// its node, the one in the lowest slot among runs of one size: one
    /// descent of class 0's size tree on a pool of one node, and on a pool of
    /// more one descent of each class's up to [`FreePool::top_class`] and of
    /// [`NODE_NONE`]'s, at most [`MAX_NODES`] and one, each `O(log P)` slots
    /// however many runs share a size, and one slot where the class's first
    /// run at the mark at or below `want` covers it ([`FreePool::covering_in`]),
    /// as it does every one-page and every whole-chunk request. The run is the one a
    /// size tree of every run would give. `None` when no run covers `want`.
    #[must_use]
    // `select` calls it on every selection, a demand fault's included, and
    // `take_contiguous` again for a whole-chunk request; inlined at both, so
    // the second caller does not put a call on the first's path.
    #[expect(
        clippy::inline_always,
        reason = "a demand fault's selection keeps the search inline though a second caller exists"
    )]
    #[inline(always)]
    pub fn covering<S: SlotStore>(&self, arena: &Arena<S>, want: u64) -> Option<NodeIdx>
    {
        if self.place.is_none()
        {
            return self.covering_in(arena, 0, want);
        }
        self.best_of(
            arena,
            |class| self.covering_in(arena, class, want),
            |fit, best| fit < best,
        )
    }

    /// The smallest run of class `class` covering at least `want` pages
    /// (best fit within one node), the one in the lowest slot among runs of
    /// one size: the class's first run at the highest of [`MARKS`] at or below
    /// `want`, read with no descent, when it covers `want`, as the smallest
    /// run does every one-page request and the first run at a chunk every
    /// whole-chunk one; else one descent of the class's size tree. `None` when
    /// no run of the class covers `want`.
    #[must_use]
    pub fn covering_in<S: SlotStore>(
        &self,
        arena: &Arena<S>,
        class: u16,
        want: u64,
    ) -> Option<NodeIdx>
    {
        // Every run of at least `want` pages is at or above the mark, so the
        // first run there is the best fit whenever it covers `want`: one slot
        // read, whatever the tree's shape.
        let mark = MARKS.iter().rposition(|&least| least <= want).unwrap_or(0);
        let first = self.first_of(mark, class);
        if aa::read::<BySize, S>(arena, first).is_some_and(|(n, _, _)| n.key() >= want)
        {
            return Some(first);
        }
        aa::at_or_above::<BySize, S>(arena, self.sizes_of(class), want)
    }

    /// The largest run, whatever its node, the one in the highest slot among
    /// runs of its size: one descent of class 0's size tree on a pool of one
    /// node, and on a pool of more one descent of each class's up to
    /// [`FreePool::top_class`] and of [`NODE_NONE`]'s, each `O(log P)`
    /// slots.
    #[must_use]
    pub fn largest<S: SlotStore>(&self, arena: &Arena<S>) -> Option<NodeIdx>
    {
        if self.place.is_none()
        {
            return self.largest_in(arena, 0);
        }
        self.best_of(
            arena,
            |class| self.largest_in(arena, class),
            |run, best| run > best,
        )
    }

    /// The largest run of class `class`, the one in the highest slot among
    /// runs of its size: one descent of the class's size tree. `None` when
    /// the class holds no run.
    #[must_use]
    pub fn largest_in<S: SlotStore>(&self, arena: &Arena<S>, class: u16) -> Option<NodeIdx>
    {
        aa::at_or_below::<BySize, S>(arena, self.sizes_of(class), PAGES_MASK)
    }

    /// The best of the runs `pick` finds in each class up to
    /// [`FreePool::top_class`] and in [`NODE_NONE`], by (page count, slot):
    /// the one `better` prefers to every other.
    fn best_of<S: SlotStore>(
        &self,
        arena: &Arena<S>,
        pick: impl Fn(u16) -> Option<NodeIdx>,
        better: impl Fn((u64, NodeIdx), (u64, NodeIdx)) -> bool,
    ) -> Option<NodeIdx>
    {
        let mut best: Option<(u64, NodeIdx)> = None;
        for class in (0..=self.top_class).chain(core::iter::once(NODE_NONE))
        {
            let Some(p) = pick(class).and_then(|idx| Some((pooled_of(arena, idx)?, idx)))
            else
            {
                continue;
            };
            let run = (p.0.run().page_count, p.1);
            if best.is_none_or(|b| better(run, b))
            {
                best = Some(run);
            }
        }
        best.map(|(_, idx)| idx)
    }

    /// Peel exactly `want` pages off the pooled run at `idx`.
    ///
    /// A run of exactly `want` pages leaves the pool and its slot is freed. A
    /// larger run is split by `split(cap_slot, offset)` (the kernel's
    /// `memory_split`: the cap shrinks in place to the first `offset` bytes
    /// and the returned cap covers the rest), and the remainder keeps the
    /// slot. Its key in the address tree moves up to the remainder's base,
    /// which keeps the tree's order with no tree step: the pool's runs are
    /// disjoint, so no other run starts in between. In the size tree it keeps
    /// its place unless a smaller run now exceeds it ([`FreePool::refile`]).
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

    /// Take `want` pages of a contiguous selection off the pool from the
    /// run `first` that covers them ([`FreePool::covering`] or
    /// [`FreePool::covering_in`]), at a [`crate::CHUNK_BYTES`]-aligned
    /// physical address when `want` is a whole number of chunks: from
    /// `first` when it holds such a stretch, else from the run `wider`
    /// finds for `want` and one chunk less a page, which always holds one:
    /// for a one-chunk request the pool's first run at that mark ([`MARKS`]),
    /// with no descent, and at most one more descent for a larger one. The kernel maps an aligned chunk as one
    /// translation where the architecture has one (a riscv64 Svnapot group),
    /// and every such grant then takes that one path, whatever the pool's
    /// layout (services/memmgr/docs/memory-pool.md § Free-Pool Data Structure). The pages
    /// below the aligned address are split off by `split` and go back to the
    /// pool. A request of no whole number of chunks, an arena with no free
    /// slot for those pages, or a pool where `wider` finds no run takes
    /// `want` pages at `first`'s base, as [`FreePool::take_exactly`]
    /// does. Returns the cap and its physical base; `None` when a split is
    /// refused, the pool then holding the pages it held.
    // Out of line, so a selection of no whole number of chunks, which
    // `select` gives `take_exactly` itself, keeps the code it had.
    #[inline(never)]
    fn take_contiguous<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        first: NodeIdx,
        wider: impl FnOnce(&Self, &Arena<S>, u64) -> Option<NodeIdx>,
        want: u32,
        split: &mut impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<(u64, u64)>
    {
        let want_pages = u64::from(want);
        let chunk = u64::from(DEMAND_CHUNK_PAGES);
        let aligned_in = |arena: &Arena<S>, idx: NodeIdx| {
            let run = pooled_of(arena, idx)?.run();
            let head = head_to_chunk_alignment(run.phys_base);
            (run.page_count >= want_pages.saturating_add(head)).then_some((idx, head))
        };
        let aligned = if want_pages.is_multiple_of(chunk) && arena.available() > 0
        {
            aligned_in(arena, first).or_else(|| {
                let idx = wider(
                    self,
                    arena,
                    want_pages.saturating_add(chunk.saturating_sub(1)),
                )?;
                aligned_in(arena, idx)
            })
        }
        else
        {
            None
        };
        let (idx, head) = aligned.unwrap_or((first, 0));
        if head == 0
        {
            return self.take_exactly(arena, idx, want, &mut *split);
        }
        // `head` is below a chunk, and a run of `want` and `head` pages
        // lies in the pool, so the sum fits a `u32` unless the run is past
        // any request, when the plain take serves it.
        let Ok(take) = u32::try_from(want_pages.saturating_add(head))
        else
        {
            return self.take_exactly(arena, first, want, &mut *split);
        };
        let (cap_slot, phys_base) = self.take_exactly(arena, idx, take, &mut *split)?;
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
        Some((tail, phys_base.saturating_add(head_bytes)))
    }

    /// Select runs for a request of `want` pages.
    ///
    /// - [`Fit::Contiguous`]: a covering run ([`FreePool::covering`]), split
    ///   to size, chunk-aligned for a whole number of chunks
    ///   ([`FreePool::take_contiguous`]), as one entry; else
    ///   [`SelectError::Contiguous`].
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
        // A selection of no whole number of chunks takes the plain split,
        // and so pays nothing for the chunk alignment.
        if let Some(c) = covering
            && let Some((cap, phys)) = if u64::from(want)
                .is_multiple_of(u64::from(DEMAND_CHUNK_PAGES))
            {
                self.take_contiguous(arena, c, FreePool::covering, want, &mut split)
            }
            else
            {
                self.take_exactly(arena, c, want, &mut split)
            }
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

    /// A demand fault's run, in the receiving thread's node order: on a pool
    /// of more than one node, the smallest run covering `want` of class
    /// `home`, else of each class of `order_of(home)` in turn (one descent of
    /// each size tree), split to size, as one entry. `None` on a pool of one
    /// node or when no class has such a run, and the caller selects
    /// node-blind ([`FreePool::select`]; services/memmgr/docs/memory-pool.md
    /// § Per-CPU caches). `order_of` is called only when class `home` has no
    /// such run.
    pub fn select_near<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        want: u32,
        (home, order_of): (u16, impl FnOnce(u16) -> NodeOrder),
        mut split: impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<Grant>
    {
        self.place?;
        if let Some(grant) = self.take_covering_in(arena, home, want, &mut split)
        {
            return Some(grant);
        }
        order_of(home)
            .classes()
            .filter(|&class| class != home)
            .find_map(|class| self.take_covering_in(arena, class, want, &mut split))
    }

    /// The smallest run of class `class` covering `want`, split to size and
    /// chunk-aligned for a whole number of chunks
    /// ([`FreePool::take_contiguous`]), as a grant's one entry; `None` when the class has none or its split was
    /// refused.
    fn take_covering_in<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        class: u16,
        want: u32,
        split: &mut impl FnMut(u64, u64) -> Option<u64>,
    ) -> Option<Grant>
    {
        let c = self.covering_in(arena, class, u64::from(want))?;
        let (cap, phys) = self.take_contiguous(
            arena,
            c,
            |pool, arena, pages| pool.covering_in(arena, class, pages),
            want,
            split,
        )?;
        let mut grant = Grant {
            entries: [(0, 0, 0); MAX_GRANT_RUNS],
            count: 1,
        };
        grant.entries[0] = (cap, want, phys);
        Some(grant)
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

    /// Every run, in physical order, for diagnostics and tests: the address
    /// tree from its first node on, `O(P log P)` slots.
    pub fn for_each<S: SlotStore>(&self, arena: &Arena<S>, mut f: impl FnMut(FreeRun))
    {
        let mut cur = aa::first::<ByAddress, S>(arena, self.root);
        while let Some(idx) = cur
        {
            if let Some((n, ..)) = aa::read::<ByAddress, S>(arena, idx)
            {
                f(n.0.run());
            }
            cur = aa::after::<ByAddress, S>(arena, self.root, idx);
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
    fn covering_takes_the_smallest_run_that_covers()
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

    // Defect caught: a fit that splits a larger run while a run of the
    // requested size, or a smaller covering one, is pooled (the anchor reuse
    // memory-pool.md § Allocation states), whatever order the runs came in.
    #[test]
    fn covering_prefers_the_closest_run_over_any_larger_one()
    {
        for order in orders(4)
        {
            let all = [
                run(1, 17, 0x10_0000),
                run(2, 16, 0x40_0000),
                run(3, 40, 0x80_0000),
                run(4, 1000, 0x100_0000),
            ];
            let mut a = arena();
            let mut pool = FreePool::new(refuse);
            for &i in &order
            {
                pool.push(&mut a, all[i]).unwrap();
            }
            assert_eq!(covering_cap(&pool, &a, 16), Some(2));
            assert_eq!(covering_cap(&pool, &a, 17), Some(1));
            assert_eq!(covering_cap(&pool, &a, 18), Some(3));
            assert_eq!(covering_cap(&pool, &a, 41), Some(4));
            // The run of the requested size leaves whole, with no split.
            let g = pool.select(&mut a, 16, Fit::Contiguous, no_split).unwrap();
            assert_eq!(g.entries(), [(2, 16, 0x40_0000)]);
        }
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

    #[test]
    fn a_split_remainder_and_a_merged_run_are_found_at_their_new_sizes()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 20, 0x10_0000)).unwrap();
        // 16 off 20 leaves 4.
        let g = pool
            .select(&mut a, 16, Fit::Contiguous, |_, _| Some(7))
            .unwrap();
        assert_eq!(g.entries(), [(1, 16, 0x10_0000)]);
        assert_eq!(covering_cap(&pool, &a, 4), Some(7));
        assert_eq!(covering_cap(&pool, &a, 5), None);
        // Three adjacent one-page runs fold into one 3-page run; the freed
        // tails are gone from the size tree.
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
    fn largest_is_the_largest_run_whatever_its_order()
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

    /// A split the kernel accepts, recording each `(cap, offset in pages)`
    /// and returning caps from 100 up.
    fn recording(calls: &mut Vec<(u64, u64)>) -> impl FnMut(u64, u64) -> Option<u64> + '_
    {
        move |cap, off| {
            calls.push((cap, off / PAGE_SIZE));
            Some(100 + calls.len() as u64)
        }
    }

    /// The pool's runs as `(phys_base, page_count)`.
    fn spans(pool: &FreePool, a: &Arena<VecStore>) -> Vec<(u64, u64)>
    {
        runs(pool, a)
            .iter()
            .map(|r| (r.phys_base, r.page_count))
            .collect()
    }

    #[test]
    fn a_whole_chunk_is_carved_at_the_best_fits_first_aligned_address()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        // 40 pages from page 1: 15 below the first 64 KiB boundary.
        pool.push(&mut a, run(1, 40, 0x1000)).unwrap();
        let mut calls = Vec::new();
        let grant = pool
            .select(&mut a, 16, Fit::Contiguous, recording(&mut calls))
            .unwrap();
        // The take of the head and the chunk splits off the tail, then the
        // head is split off the chunk.
        assert_eq!(calls, [(1, 31), (1, 15)]);
        assert_eq!((grant.count, grant.entries[0]), (1, (102, 16, 0x1_0000)));
        assert_eq!(spans(&pool, &a), [(0x1000, 15), (0x2_0000, 9)]);
        assert_eq!(pool.free_pages(), 24);
        // A best fit that starts aligned needs no head.
        let mut calls = Vec::new();
        pool.push(&mut a, run(3, 32, 0x10_0000)).unwrap();
        let grant = pool
            .select(&mut a, 16, Fit::Contiguous, recording(&mut calls))
            .unwrap();
        assert_eq!(calls, [(3, 16)]);
        assert_eq!(grant.entries[0], (3, 16, 0x10_0000));
    }

    #[test]
    fn a_best_fit_with_no_aligned_chunk_gives_way_to_a_wider_run()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        // The best fit, 20 pages from page 1, holds no aligned chunk; the
        // run for 31 pages does.
        pool.push(&mut a, run(1, 20, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 40, 0x10_1000)).unwrap();
        let mut calls = Vec::new();
        let grant = pool
            .select(&mut a, 16, Fit::BestEffort, recording(&mut calls))
            .unwrap();
        assert_eq!(calls, [(2, 31), (2, 15)]);
        assert_eq!(grant.entries[0], (102, 16, 0x11_0000));
        assert_eq!(
            spans(&pool, &a),
            [(0x1000, 20), (0x10_1000, 15), (0x12_0000, 9)]
        );
        assert_eq!(pool.free_pages(), 44);
    }

    #[test]
    fn with_no_aligned_chunk_in_the_pool_a_chunk_is_taken_at_the_base()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 20, 0x1000)).unwrap();
        let mut calls = Vec::new();
        let grant = pool
            .select(&mut a, 16, Fit::Contiguous, recording(&mut calls))
            .unwrap();
        assert_eq!(calls, [(1, 16)]);
        assert_eq!(grant.entries[0], (1, 16, 0x1000));
        assert_eq!(spans(&pool, &a), [(0x1_1000, 4)]);
        // A request of no whole number of chunks is taken at the base too.
        pool.push(&mut a, run(2, 40, 0x10_1000)).unwrap();
        let grant = pool
            .select(&mut a, 8, Fit::Contiguous, |_, _| Some(9))
            .unwrap();
        assert_eq!(grant.entries[0], (2, 8, 0x10_1000));
    }

    #[test]
    fn a_refused_head_split_fails_the_chunk_and_keeps_the_pages()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 40, 0x1000)).unwrap();
        let mut n = 0;
        let split = |_: u64, _: u64| {
            n += 1;
            (n == 1).then_some(7)
        };
        assert!(matches!(
            pool.select(&mut a, 16, Fit::Contiguous, split),
            Err(SelectError::Contiguous)
        ));
        assert_eq!(spans(&pool, &a), [(0x1000, 31), (0x2_0000, 9)]);
        assert_eq!(pool.free_pages(), 40);
    }

    #[test]
    fn a_near_selection_carves_a_whole_chunk_aligned_in_its_class()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.place_by(two_nodes);
        pool.push(&mut a, run(1, 20, 0x1000)).unwrap();
        pool.push(&mut a, run(2, 40, 0x10_1000)).unwrap();
        pool.push(&mut a, run(11, 16, 0x80_0000)).unwrap();
        let mut calls = Vec::new();
        let grant = pool
            .select_near(&mut a, 16, (0, unasked), recording(&mut calls))
            .unwrap();
        // Node 0's wider run, not node 1's aligned exact fit.
        assert_eq!(calls, [(2, 31), (2, 15)]);
        assert_eq!(grant.entries[0], (102, 16, 0x11_0000));
    }

    /// Two nodes: caps below 10 on node 0, the rest on node 1.
    fn two_nodes(cap: u64) -> u16
    {
        u16::from(cap >= 10)
    }

    /// The order from `home` of two nodes 20 apart.
    fn of_two(home: u16) -> NodeOrder
    {
        NodeOrder::by_distance(u32::from(home), 2, |_, _| 20)
    }

    /// An order the selection must not ask for: its home has a run.
    fn unasked(_: u16) -> NodeOrder
    {
        panic!("the order was asked for though the home class had a run")
    }

    #[test]
    fn a_near_selection_takes_its_homes_run_over_a_better_fit_elsewhere()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.place_by(two_nodes);
        pool.push(&mut a, run(1, 8, 0x10000)).unwrap();
        pool.push(&mut a, run(11, 4, 0x80000)).unwrap();
        let grant = pool
            .select_near(&mut a, 4, (0, unasked), |_, _| Some(99))
            .unwrap();
        assert_eq!((grant.count, grant.entries[0]), (1, (1, 4, 0x10000)));
        // From node 1, its own run, which is also the best fit.
        let grant = pool.select_near(&mut a, 4, (1, unasked), no_split).unwrap();
        assert_eq!(grant.entries[0], (11, 4, 0x80000));
    }

    #[test]
    fn a_near_selection_with_no_run_at_home_takes_the_next_nodes_or_none()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.place_by(two_nodes);
        pool.push(&mut a, run(1, 2, 0x10000)).unwrap();
        pool.push(&mut a, run(11, 8, 0x80000)).unwrap();
        pool.push(&mut a, run(12, 4, 0xC0000)).unwrap();
        let grant = pool.select_near(&mut a, 4, (0, of_two), no_split).unwrap();
        assert_eq!(grant.entries[0], (12, 4, 0xC0000));
        // No run covers 16 pages: the selection is the caller's node-blind
        // one, and the pool is unchanged.
        assert!(
            pool.select_near(&mut a, 16, (0, of_two), no_split)
                .is_none()
        );
        let grant = pool.select(&mut a, 16, Fit::UpTo, no_split).unwrap();
        assert_eq!(grant.entries[0], (11, 8, 0x80000));
    }

    #[test]
    fn a_near_selection_on_one_node_leaves_the_node_blind_selection_to_the_caller()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        pool.push(&mut a, run(1, 8, 0x10000)).unwrap();
        pool.push(&mut a, run(2, 4, 0x80000)).unwrap();
        assert!(
            pool.select_near(&mut a, 4, (1, unasked), no_split)
                .is_none()
        );
        let grant = pool.select(&mut a, 4, Fit::Contiguous, no_split).unwrap();
        assert_eq!(grant.entries[0], (2, 4, 0x80000));
    }

    // Defect caught: a selection that, its home node empty, takes the best
    // fit anywhere, so a fault is backed from the farthest node while the
    // same thread's cache refill takes the nearest.
    #[test]
    fn a_near_selection_with_an_empty_home_takes_the_nearest_nodes_run_not_the_best_fit()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        // Caps 1 to 9 are node 0's, 10 to 19 node 1's, 20 to 29 node 2's.
        pool.place_by(|cap| u16::try_from(cap / 10).unwrap());
        pool.push(&mut a, run(1, 2, 0x10000)).unwrap();
        pool.push(&mut a, run(11, 4, 0x80000)).unwrap();
        pool.push(&mut a, run(21, 8, 0xC0000)).unwrap();
        // From node 0, node 2 is 15 away and node 1 30: node 2's 8-page run,
        // split, though node 1's 4 pages fit exactly.
        let near = |home: u16| {
            NodeOrder::by_distance(u32::from(home), 3, |_, to| if to == 2 { 15 } else { 30 })
        };
        let grant = pool
            .select_near(&mut a, 4, (0, near), |_, _| Some(99))
            .unwrap();
        assert_eq!((grant.count, grant.entries[0]), (1, (21, 4, 0xC0000)));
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
        aa::find::<ByAddress, S>(a, pool.root, phys_base).unwrap_or(NODE_NULL)
    }

    /// The level of the node at `idx` in tree `N`, 0 for none.
    fn level_in<N: AaNode, S: SlotStore>(a: &Arena<S>, idx: NodeIdx) -> u64
    {
        aa::read::<N, S>(a, idx).map_or(0, |(n, ..)| n.level())
    }

    /// The subtree at `idx` of tree `N`'s nodes in order, appended to `out`
    /// with their keys, after checking each against the AA tree's level rules;
    /// returns its height.
    fn walk<N: AaNode, S: SlotStore>(
        a: &Arena<S>,
        idx: NodeIdx,
        out: &mut Vec<(NodeIdx, u64, PooledRun)>,
    ) -> u32
    {
        let Some((n, left, right)) = aa::read::<N, S>(a, idx)
        else
        {
            return 0;
        };
        let level = n.level();
        assert_eq!(
            level_in::<N, S>(a, left) + 1,
            level,
            "left child not one level below"
        );
        let right_level = level_in::<N, S>(a, right);
        assert!(
            right_level == level || right_level + 1 == level,
            "right child neither at nor one below its parent's level"
        );
        let right_right = aa::read::<N, S>(a, right).map_or(NODE_NULL, |(_, _, r)| r);
        assert!(
            level_in::<N, S>(a, right_right) < level,
            "two right links on one level"
        );
        let left_height = walk::<N, S>(a, left, out);
        out.push((idx, n.key(), pooled_of(a, idx).unwrap()));
        let right_height = walk::<N, S>(a, right, out);
        1 + left_height.max(right_height)
    }

    /// The nodes of tree `N` rooted at `root` in order, after checking its
    /// level rules, its height (at most `2 * log2(n + 1)`), and that its keys,
    /// then slots, strictly ascend.
    fn tree<N: AaNode, S: SlotStore>(a: &Arena<S>, root: NodeIdx) -> Vec<(NodeIdx, PooledRun)>
    {
        let mut keyed = Vec::new();
        let height = walk::<N, S>(a, root, &mut keyed);
        let n = u32::try_from(keyed.len()).unwrap();
        assert!(
            height <= 2 * ((n + 1).bit_width() - 1).max(1),
            "height {height} for {n} runs"
        );
        for pair in keyed.windows(2)
        {
            assert!(
                (pair[0].1, pair[0].0) < (pair[1].1, pair[1].0),
                "{pair:x?} out of order"
            );
        }
        keyed.into_iter().map(|(idx, _, p)| (idx, p)).collect()
    }

    /// Check every invariant of the pool: each tree keeps the AA rules, its
    /// order and its height bound; the address tree's runs are disjoint, and
    /// no two adjacent runs of one node class are a pair `merges` accepts;
    /// the two trees hold the same runs; each class's first run at each mark
    /// is its size tree's first of that many pages; the totals match the runs.
    fn check<S: SlotStore>(pool: &FreePool, a: &Arena<S>, merges: fn(u64, u64) -> bool)
    {
        let nodes = tree::<ByAddress, S>(a, pool.root);
        for pair in nodes.windows(2)
        {
            let (lo, hi) = (pair[0].1.run(), pair[1].1.run());
            let end = end_of(&lo).unwrap();
            assert!(end <= hi.phys_base, "{lo:x?} overlaps or follows {hi:x?}");
            assert!(
                end != hi.phys_base
                    || pair[0].1.class() != pair[1].1.class()
                    || !merges(lo.cap_slot, hi.cap_slot),
                "{lo:x?} and {hi:x?} left unmerged"
            );
        }
        let mut sized = Vec::new();
        for (class, &root) in pool.sizes.iter().enumerate()
        {
            let runs = tree::<BySize, S>(a, root);
            assert!(
                runs.iter().all(|(_, p)| usize::from(p.class()) == class),
                "class {class}'s size tree holds a run of another class"
            );
            for (mark, &least) in MARKS.iter().enumerate()
            {
                let first = runs.iter().find(|(_, p)| p.run().page_count >= least);
                assert_eq!(
                    pool.firsts[mark][class],
                    first.map_or(NODE_NULL, |(idx, _)| *idx),
                    "class {class}'s first run at {least} pages is not its size tree's"
                );
                // The first run's shortcut gives what the descent gives, at
                // the sizes on each side of the mark and of the run.
                let pages = first.map_or(least, |(_, p)| p.run().page_count);
                for want in [least - 1, least, least + 1, pages, pages + 1]
                {
                    assert_eq!(
                        pool.covering_in(a, u16::try_from(class).unwrap(), want),
                        aa::at_or_above::<BySize, S>(a, root, want),
                        "class {class}'s best fit for {want} is not the descent's"
                    );
                }
            }
            sized.extend(runs);
        }
        let mut in_tree: Vec<NodeIdx> = nodes.iter().map(|(idx, _)| *idx).collect();
        let mut by_size: Vec<NodeIdx> = sized.iter().map(|(idx, _)| *idx).collect();
        in_tree.sort_unstable();
        by_size.sort_unstable();
        assert_eq!(in_tree, by_size, "the two trees hold other runs");
        let pages: u64 = nodes.iter().map(|(_, p)| p.run().page_count).sum();
        assert_eq!(
            (pool.pooled_pages(), pool.run_count()),
            (pages, nodes.len() as u64)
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
        // Disjoint runs of 1 to 4 pages, some of one size, 256 pages apart, so
        // none is adjacent to another; each tree sees every order.
        let at = |i: usize| run(i as u64, 1 + (i as u64 * 3) % 4, 0x10_0000 * (1 + i as u64));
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
                    let pages = u32::try_from(at(i).page_count).unwrap();
                    assert_eq!(
                        pool.take_exactly(&mut a, idx, pages, no_split),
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
        model(same_region, None);
    }

    // Defect caught: two nodes' runs merged where the kernel would merge them,
    // so a refill from one node takes the other's memory; a node-blind search
    // (a selection's best fit, its largest run) that misses a node's run or
    // picks other than one size tree of every run would; a search within one
    // node that returns another node's run or misses its own.
    #[test]
    fn runs_of_different_nodes_never_merge_and_node_blind_searches_see_every_node()
    {
        model(accept, Some(region_node));
    }

    /// The model's node class of the run of cap `cap`, its first page: each
    /// region on a node of its own, the first two numbered against their
    /// addresses, the third on none.
    fn region_node(cap: u64) -> u16
    {
        match cap / REGION
        {
            0 => 1,
            1 => 0,
            _ => NODE_NONE,
        }
    }

    /// Check that each class's searches find the model's: the best fit for
    /// `want` pages and the largest run among `expected`'s runs that `place`
    /// puts in it.
    fn check_classes(
        pool: &FreePool,
        a: &Arena<impl SlotStore>,
        expected: &[FreeRun],
        want: u32,
        place: fn(u64) -> u16,
    )
    {
        let pages =
            |c: Option<NodeIdx>| c.and_then(|c| pooled_of(a, c)).map(|p| p.run().page_count);
        for class in [0, 1, NODE_NONE]
        {
            let in_class = || {
                expected
                    .iter()
                    .filter(|r| place(r.cap_slot) == class)
                    .map(|r| r.page_count)
            };
            assert_eq!(
                pages(pool.covering_in(a, class, u64::from(want))),
                in_class().filter(|&p| p >= u64::from(want)).min(),
                "covering {want} in class {class} is not its best fit"
            );
            assert_eq!(pages(pool.largest_in(a, class)), in_class().max());
        }
    }

    /// A pool of the model's regions, every page free, its runs merged by
    /// `merges` and filed by `place` when given.
    fn model_pool(
        a: &mut Arena<VecStore>,
        merges: fn(u64, u64) -> bool,
        place: Option<fn(u64) -> u16>,
    ) -> FreePool
    {
        let mut pool = FreePool::new(merges);
        if let Some(place) = place
        {
            pool.place_by(place);
        }
        for region in 0..UNIVERSE as u64 / REGION
        {
            let page = region * REGION;
            pool.push(a, run(page, REGION, MODEL_BASE + page * PAGE_SIZE))
                .unwrap();
        }
        pool
    }

    /// Drive a pool of the model's regions through random selections and
    /// returns, comparing it after each with the maximal runs of its free
    /// pages: runs merged by `merges`, and filed by `place` when given, each
    /// region then a node's whose searches within it are compared too.
    fn model(merges: fn(u64, u64) -> bool, place: Option<fn(u64) -> u16>)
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
            let mut pool = model_pool(&mut a, merges, place);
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
                    let best = expected
                        .iter()
                        .map(|r| r.page_count)
                        .filter(|&pages| pages >= u64::from(want))
                        .min();
                    let found = pool
                        .covering(&a, u64::from(want))
                        .and_then(|c| pooled_of(&a, c))
                        .map(|p| p.run().page_count);
                    assert_eq!(found, best, "covering {want} is not the best fit");
                    if let Some(place) = place
                    {
                        check_classes(&pool, &a, &expected, want, place);
                    }
                    assert_eq!(pool.largest_pages(&a), longest);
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
                check(&pool, &a, merges);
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

    /// The slots a covering lookup, a largest-run lookup and a one-page
    /// selection touch in a pool of `n` runs of 2 pages each, none adjacent
    /// to another: every run of one size, which a walk of one size's runs
    /// would visit whole.
    fn selection_cost(n: u64) -> (u64, u64, u64)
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
            pool.push(&mut a, run(i, 2, i * 0x10000)).unwrap();
        }
        a.store().touched.set(0);
        assert!(pool.covering(&a, 2).is_some());
        let covering = a.store().touched.get();
        a.store().touched.set(0);
        assert_eq!(pool.largest_pages(&a), 2);
        let largest = a.store().touched.get();
        a.store().touched.set(0);
        // A one-page remainder falls below every other run and moves in the
        // size tree.
        let g = pool
            .select(&mut a, 1, Fit::Contiguous, |cap, _| Some(cap + n))
            .unwrap();
        assert_eq!(g.count, 1);
        let select = a.store().touched.get();
        check(&pool, &a, refuse);
        (covering, largest, select)
    }

    // Defect caught: a selection that walks the runs of one size (the class
    // walks of `covering` and `largest` this pool's size tree replaced).
    #[test]
    fn a_selection_touches_slots_logarithmic_in_the_runs_of_one_size()
    {
        for k in 4..=14u64
        {
            let (covering, largest, select) = selection_cost(1 << k);
            let bound = 32 * 2 * (k + 1);
            assert!(
                covering <= bound && largest <= bound && select <= bound,
                "{covering}, {largest} and {select} slots at 2^{k} runs"
            );
        }
    }

    /// The order a test returns its runs in.
    #[derive(Clone, Copy, Debug)]
    enum Order
    {
        Ascending,
        Descending,
    }

    /// The slots a one-page selection touches in a pool of `n` runs of 2
    /// pages each, none adjacent to another, returned in `order` of base:
    /// the two orders leave the size tree in different shapes.
    fn one_page_cost(n: u64, order: Order) -> u64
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
            let i = match order
            {
                Order::Ascending => i,
                Order::Descending => n - 1 - i,
            };
            pool.push(&mut a, run(i, 2, i * 0x10000)).unwrap();
        }
        a.store().touched.set(0);
        let g = pool
            .select(&mut a, 1, Fit::Contiguous, |cap, _| Some(cap + n))
            .unwrap();
        assert_eq!(g.count, 1);
        let touched = a.store().touched.get();
        check(&pool, &a, refuse);
        touched
    }

    // Defect caught: a one-page selection whose steps follow the size tree's
    // depth (its best-fit descent and its remainder's neighbour walk), which
    // the order of every earlier link and unlink sets, so the cost of a
    // one-page demand fault differs between two pools of one content.
    #[test]
    fn a_one_page_selection_touches_the_same_slots_whatever_the_tree()
    {
        let base = one_page_cost(4, Order::Ascending);
        for k in 2..=12u64
        {
            for order in [Order::Ascending, Order::Descending]
            {
                assert_eq!(one_page_cost(1 << k, order), base, "2^{k} runs, {order:?}");
            }
        }
    }

    /// The slots a whole-chunk selection touches in a pool of `n` runs of 2
    /// pages and `n` of 64 pages at 64 KiB-aligned bases, none adjacent to
    /// another, returned in `order` of base, and with `unaligned` a run of
    /// 20 pages whose first 64 KiB-aligned address lies 15 pages in: the best
    /// fit, which holds no aligned chunk, so the chunk comes from a 64-page
    /// run. The two orders leave the size tree in different shapes.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`unaligned` is data: whether the pool holds the unaligned best fit"
    )]
    fn whole_chunk_cost(n: u64, order: Order, unaligned: bool) -> u64
    {
        let mut a = Arena::new(CountingStore::default());
        for _ in 0..=(2 * n + 2) / SLOTS_PER_PAGE
        {
            // SAFETY: VecStore grows on write.
            unsafe { a.add_page() };
        }
        let mut pool = FreePool::new(refuse);
        for i in 0..n
        {
            let i = match order
            {
                Order::Ascending => i,
                Order::Descending => n - 1 - i,
            };
            pool.push(&mut a, run(2 * i, 2, i * 0x20_0000)).unwrap();
            pool.push(&mut a, run(2 * i + 1, 64, i * 0x20_0000 + 0x10_0000))
                .unwrap();
        }
        if unaligned
        {
            pool.push(&mut a, run(2 * n, 20, n * 0x20_0000 + 0x1000))
                .unwrap();
        }
        a.store().touched.set(0);
        let g = pool
            .select(&mut a, 16, Fit::Contiguous, |cap, _| Some(cap + 4 * n))
            .unwrap();
        let touched = a.store().touched.get();
        assert_eq!(g.count, 1);
        assert!(g.entries[0].2.is_multiple_of(crate::CHUNK_BYTES));
        check(&pool, &a, refuse);
        touched
    }

    // Defect caught: a whole-chunk selection whose steps follow the size
    // tree's depth (its best-fit descent, the wider descent when the best fit
    // holds no aligned chunk, and its remainder's neighbour walk), which the
    // order of every earlier link and unlink sets, so the cost of a one-chunk
    // grant differs between two pools of one content.
    #[test]
    fn a_whole_chunk_selection_touches_the_same_slots_whatever_the_tree()
    {
        for unaligned in [false, true]
        {
            let base = whole_chunk_cost(4, Order::Ascending, unaligned);
            for k in 2..=11u64
            {
                for order in [Order::Ascending, Order::Descending]
                {
                    assert_eq!(
                        whole_chunk_cost(1 << k, order, unaligned),
                        base,
                        "2^{k} runs, {order:?}, unaligned {unaligned}"
                    );
                }
            }
        }
    }

    // Defect caught: a first run at a mark left stale by a link, an unlink or
    // a refile (a run leaving whole, a split remainder or a merged run that
    // moves in its size tree or crosses a mark, a tie of page counts broken
    // by slot, a class emptied and filled again), for some order of the
    // steps; `check` holds each noted run to the tree's first of that many
    // pages after each.
    #[test]
    fn every_order_of_links_takes_and_merges_keeps_each_class_s_first_runs()
    {
        // Caps below 10 on node 0, the rest on node 1. Runs 0 and 1 are
        // adjacent and of one cap group, so they merge, reaching a chunk;
        // every other run lies apart; sizes repeat across and within classes
        // and lie on each side of each mark. Run 2's first 64 KiB-aligned
        // address lies 8 pages in, so a chunk taken from it splits those off.
        let at = |i: usize| match i
        {
            0 => run(1, 15, 0x1000),
            1 => run(2, 1, 0x10000),
            2 => run(3, 31, 0x10_8000),
            3 => run(14, 16, 0x20_0000),
            4 => run(15, 1, 0x30_0000),
            _ => run(16, 32, 0x40_0000),
        };
        for order in orders(6)
        {
            let mut a = arena();
            let mut pool = FreePool::new(same_group);
            pool.place_by(two_nodes);
            for &i in &order
            {
                pool.push(&mut a, at(i)).unwrap();
                check(&pool, &a, same_group);
            }
            // Take one page off whatever is smallest, then a chunk, in turn,
            // until the pool is empty: splits whose remainders move or cross
            // a mark, chunks carved past an unaligned head, runs leaving
            // whole, and each class emptied in turn.
            let mut next_cap = 100;
            let mut want = 1;
            while pool.run_count() > 0
            {
                pool.select(&mut a, want, Fit::UpTo, |_, _| {
                    next_cap += 1;
                    Some(next_cap)
                })
                .unwrap();
                check(&pool, &a, same_group);
                want = 17 - want;
            }
            // Filled again, in the reverse order.
            for &i in order.iter().rev()
            {
                pool.push(&mut a, at(i)).unwrap();
                check(&pool, &a, same_group);
            }
        }
    }

    // Defect caught: a write through one tree's view that clobbers the other
    // tree's links or level in the slot (the address tree's right child is
    // the slot's `next` link, the size tree's children the run's own words).
    #[test]
    fn a_write_through_one_tree_keeps_the_other_tree_s_links_and_level()
    {
        let mut a = arena();
        let mut pool = FreePool::new(refuse);
        for i in 0..7u64
        {
            pool.push(&mut a, run(i, 1 + i % 3, 0x10_0000 * (1 + i)))
                .unwrap();
        }
        check(&pool, &a, refuse);
        let idx = pool.root;
        let (by_address, al, ar) = aa::read::<ByAddress, _>(&a, idx).unwrap();
        let (by_size, sl, sr) = aa::read::<BySize, _>(&a, idx).unwrap();
        let (a_level, s_level) = (by_address.level(), by_size.level());
        let run_before = by_address.0.run();
        // Through the address view: new children and level.
        let mut addr = by_address;
        addr.set_level(a_level + 1);
        aa::write::<ByAddress, _>(&mut a, idx, addr, 7, 9);
        let (addr, addr_left, addr_right) = aa::read::<ByAddress, _>(&a, idx).unwrap();
        assert_eq!((addr_left, addr_right, addr.level()), (7, 9, a_level + 1));
        let (size, size_left, size_right) = aa::read::<BySize, _>(&a, idx).unwrap();
        assert_eq!((size_left, size_right, size.level()), (sl, sr, s_level));
        assert_eq!(size.0.run(), run_before);
        // Through the size view: the slot's link, the address tree's, stays.
        let mut size = size;
        size.set_level(s_level + 1);
        aa::write::<BySize, _>(&mut a, idx, size, 11, 13);
        let (size, size_left, size_right) = aa::read::<BySize, _>(&a, idx).unwrap();
        assert_eq!((size_left, size_right, size.level()), (11, 13, s_level + 1));
        let (addr, addr_left, addr_right) = aa::read::<ByAddress, _>(&a, idx).unwrap();
        assert_eq!((addr_left, addr_right, addr.level()), (7, 9, a_level + 1));
        assert_eq!(addr.0.run(), run_before);
        // Both views, put back, leave the pool whole.
        let mut size = size;
        size.set_level(s_level);
        aa::write::<BySize, _>(&mut a, idx, size, sl, sr);
        let (mut addr, ..) = aa::read::<ByAddress, _>(&a, idx).unwrap();
        addr.set_level(a_level);
        aa::write::<ByAddress, _>(&mut a, idx, addr, al, ar);
        check(&pool, &a, refuse);
    }

    // Defect caught: a level that spills into the page count or the other
    // tree's level at the highest level a tree of the arena reaches.
    #[test]
    fn the_levels_and_the_page_count_share_the_word_without_overlap()
    {
        let mut by_address = ByAddress(PooledRun::leaf(run(1, PAGES_MASK, 0), 0));
        let top = u64::from(u64::BITS - crate::arena::SLOT_SIZE.trailing_zeros());
        by_address.set_level(top);
        let mut by_size = BySize(by_address.0);
        by_size.set_level(top - 1);
        let mut p = by_size.0;
        assert_eq!(p.run().page_count, PAGES_MASK);
        let levels = |p: PooledRun| (ByAddress(p).level(), BySize(p).level());
        assert_eq!(levels(p), (top, top - 1));
        p.set_run(run(2, 5, 0x1000));
        assert_eq!(levels(p), (top, top - 1));
        assert_eq!(p.run(), run(2, 5, 0x1000));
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
