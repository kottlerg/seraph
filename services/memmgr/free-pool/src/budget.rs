// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/budget.rs

//! Budget nodes: the tree memmgr charges every page it lends to a process to,
//! with an optional max per node and the system reserve.
//!
//! A [`BudgetNode`] is an arena slot separate from the process record that
//! points at it. It carries a parent link, its depth in the tree (at most
//! [`MAX_NODE_DEPTH`], so every walk of a chain is bounded) and an optional
//! max in pages; its
//! counters, in a slot of their own ([`BudgetCells`]), hold the pages charged
//! to it directly (`own`) and those charged to it and every node below it
//! (`subtree`). A charge is admitted ([`admit`]) against the max of
//! the node and of every ancestor, and against the system reserve and the
//! restore headroom ([`growth_floor`]) for a node outside it, before memmgr selects the run; it is then recorded
//! ([`charge`]) where the run is accounted to the process, and released
//! ([`uncharge`]) where the run rejoins the free pool. A node lives while a
//! record or a child node refers to it or a page is charged to it, so a node
//! whose process died stays, charged to its parent, while a run of it waits on
//! the deferred list. See `services/memmgr/docs/memory-pool.md`
//! § Distribution policy.
//!
//! Beside each node, in a slot of its own, is its reclaim state
//! ([`Reclaim`]): a floor of evictable resident pages that eviction never
//! takes its subtree below, the hard guarantee, and a weight that sets how
//! fast the eviction clock reclaims from it beside other nodes, the soft
//! preference ([`rate`], [`visit`]). Neither moves admission: a floor
//! reserves no free page.
//!
//! The arena slots some requests keep (a region's, and those of a sub-node
//! made under a node) are charged too, as metadata ([`charge_meta`]): counted
//! in slots on the node ([`BudgetCells::meta`]) and charged as the whole
//! pages they fill ([`meta_pages`]), inside `own` and `subtree`, so the max
//! and the reserve bound them as they bound frames. The pages are a claim on
//! headroom, never a frame of any account: the arena page that holds the slots
//! left the pool as memmgr's own (§ Metadata Arena).

use core::mem::offset_of;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arena::{Arena, NODE_NULL, Node, NodeIdx, SLOTS_PER_PAGE, SlotStore};
use crate::ledger::{Commit, SUB_NODE_SLOTS};

/// The slots one node takes: the node, its reclaim state ([`Reclaim`]) and
/// its counters ([`BudgetCells`]), made and freed together ([`create`]).
pub const NODE_SLOTS: u64 = 3;

/// The max of a node with none: only its ancestors and the reserve limit it.
pub const NO_MAX: u64 = u64::MAX;

/// The most nodes a chain holds, from a node to the top, both included: a
/// top-level node is 1 deep, and [`create`] refuses a node under one this
/// deep ([`NodeError::Depth`]). Every walk of a chain (a charge, its
/// admission and reservation, a resident count, a rate, a floor, a limit
/// event, the free of a chain) visits at most this many nodes, so each
/// stretch under the ledger lock that walks chains is bounded by the walks it
/// makes times this (`services/memmgr/docs/memory-pool.md` § Concurrency, Run
/// limit). procmgr registers each child under its creator's node or the node
/// a `CREATE_CHARGE_NODE` handle names, so it bounds nested sub-nodes, and a
/// spawn chain only while each child is charged to its creator's node. A
/// tuning value: a nesting depth does not grow with the machine, and the deepest chain the
/// default image makes is about 7 (docs/limits.md § memmgr).
pub const MAX_NODE_DEPTH: u32 = 256;

/// The system reserve is `pool_total / SYSTEM_RESERVE_DIVISOR` free pages,
/// which only a charge to a reserve node may take ([`reserve_pages`]). A
/// tuning value proportional to RAM, so it bounds no capacity: a floor for the
/// core's allocations under pressure (docs/limits.md § memmgr).
pub const SYSTEM_RESERVE_DIVISOR: u64 = 64;

/// [`BudgetNode::flags`] bit: the node is in the system reserve.
const FLAG_RESERVE: u32 = 1 << 0;

/// [`BudgetNode::flags`] bit: the node keeps a finite max ([`set_bounded`]).
const FLAG_BOUNDED: u32 = 1 << 1;

/// [`BudgetNode::flags`] bit: the node's [`SUB_NODE_SLOTS`] are charged to
/// its parent as metadata until the node is freed ([`charge_sub_node`]).
const FLAG_SUB: u32 = 1 << 2;

/// The least weight a node takes ([`set_reclaim`]): the eviction clock
/// reclaims from it fastest.
pub const WEIGHT_MIN: u32 = 1;

/// The weight of a node none was set on.
pub const WEIGHT_DEFAULT: u32 = 100;

/// The greatest weight a node takes: the eviction clock reclaims from it
/// `WEIGHT_MAX` times slower than from a node of [`WEIGHT_MIN`] holding as
/// much above its floor.
pub const WEIGHT_MAX: u32 = 10_000;

/// A reclaim rate of one in the fixed point of [`rate`]: a node of weight 1
/// with no floor. Every rate is at most this.
pub const RATE_ONE: u64 = 1 << 32;

/// A whole sweep in the fixed point of [`Reclaim::credit`].
const CREDIT_ONE: u32 = 1 << 16;

/// The resident pages eviction may take ([`evictable_resident`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictScope
{
    /// Those of uncommitted regions: no swap service has registered slots, so
    /// a committed chunk is not evicted (`crate::Ledger::evictable`).
    Uncommitted,
    /// Those of committed regions too.
    All,
}

/// The reclaim state of one budget node (`services/memmgr/docs/memory-pool.md`
/// § Distribution policy, Floors and weights): its floor and weight, the
/// eviction clock's credit, and the node's handle state. The evictable
/// resident pages the floor is held against are counters of the node
/// ([`BudgetCells`]). A slot of its own,
/// made and freed with the node and named by the node's slot `next` link,
/// since the node fills its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reclaim
{
    /// The node's handle state ([`crate::NodeHandle`]), or [`NODE_NULL`]
    /// for none.
    pub handle: NodeIdx,
    /// The evictable resident pages of the subtree ([`evictable_resident`])
    /// that eviction leaves: no chunk is evicted that would take them below
    /// it ([`above_floor`]). 0 for none.
    pub floor: u64,
    /// [`WEIGHT_MIN`] to [`WEIGHT_MAX`]: the clock reclaims from the node in
    /// inverse proportion to it ([`rate`]).
    pub weight: u32,
    /// The clock's credit toward the node's next sweep, in `1 / 65536` of a
    /// sweep ([`visit`]).
    pub credit: u32,
    /// The clock pass [`Reclaim::swept`] was decided for.
    pub pass: u32,
    /// Whether that pass sweeps the records of the node.
    pub swept: bool,
}

impl Reclaim
{
    /// The state of a new node: no floor, the default weight, no credit, and
    /// no pass decided.
    pub const NEW: Self = Self {
        handle: NODE_NULL,
        floor: 0,
        weight: WEIGHT_DEFAULT,
        credit: 0,
        pass: u32::MAX,
        swept: false,
    };
}

/// The counters of one budget node, in a [`Node::Cells`] slot of their own
/// named by [`BudgetNode::cells`], made and freed with the node. They are
/// reached in place as atomics ([`Arena::count`]), never through a read of the
/// slot whole, so that a holder of the ledger lock shared may move one while
/// others read the node's other slots
/// (`services/memmgr/docs/memory-pool.md` § Concurrency). `repr(C)`, so each
/// counter lies at a fixed offset ([`Count::offset`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct BudgetCells
{
    /// Pages charged to this node directly.
    pub own: u64,
    /// Pages charged to this node and to every node below it.
    pub subtree: u64,
    /// Pages of the resident chunks of the subtree's uncommitted regions
    /// that eviction may take: regions not registered no-evict, of records
    /// whose node is outside the system reserve.
    pub resident: u64,
    /// The same of the subtree's committed regions that are no attachment,
    /// which eviction takes only while a swap service has registered slots.
    pub resident_committed: u64,
    /// Arena slots charged to this node as metadata ([`charge_meta`]): its
    /// records' regions and the sub-nodes made under it. Their
    /// [`meta_pages`] are part of `own`.
    pub meta: u64,
}

impl BudgetCells
{
    /// A new node's: nothing charged and nothing resident.
    pub const ZERO: Self = Self {
        own: 0,
        subtree: 0,
        resident: 0,
        resident_committed: 0,
        meta: 0,
    };
}

/// One counter of a [`BudgetCells`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count
{
    /// [`BudgetCells::own`].
    Own,
    /// [`BudgetCells::subtree`].
    Subtree,
    /// [`BudgetCells::resident`].
    Resident,
    /// [`BudgetCells::resident_committed`].
    ResidentCommitted,
    /// [`BudgetCells::meta`]. Changed only through `&mut` [`Arena`].
    Meta,
}

impl Count
{
    /// The counter's offset in a [`BudgetCells`].
    #[must_use]
    pub(crate) const fn offset(self) -> usize
    {
        match self
        {
            Self::Own => offset_of!(BudgetCells, own),
            Self::Subtree => offset_of!(BudgetCells, subtree),
            Self::Resident => offset_of!(BudgetCells, resident),
            Self::ResidentCommitted => offset_of!(BudgetCells, resident_committed),
            Self::Meta => offset_of!(BudgetCells, meta),
        }
    }
}

/// One budget node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetNode
{
    /// The parent node, or [`NODE_NULL`] for a top-level node.
    pub parent: NodeIdx,
    /// The most pages the subtree may hold, or [`NO_MAX`].
    pub max: u64,
    /// The [`Node::Cells`] slot of the node's counters ([`BudgetCells`]).
    pub cells: NodeIdx,
    /// Process records, child nodes and the node's handle state
    /// ([`crate::NodeHandle`]) that point at this node. Each holds an arena
    /// slot, and a [`NodeIdx`] is a `u64`, so the count cannot pass
    /// `u64::MAX`.
    pub refs: u64,
    /// [`FLAG_RESERVE`], [`FLAG_BOUNDED`] and [`FLAG_SUB`].
    pub flags: u32,
    /// The nodes of the chain from this node to the top, itself included: 1
    /// for a top-level node, at most [`MAX_NODE_DEPTH`]. Set at [`create`];
    /// a node's parent never changes, so neither does its depth.
    pub depth: u32,
}

impl BudgetNode
{
    /// Whether the node is in the system reserve.
    #[must_use]
    pub const fn reserve(&self) -> bool
    {
        self.flags & FLAG_RESERVE != 0
    }

    /// Whether the node keeps a finite max ([`set_bounded`]).
    #[must_use]
    pub const fn bounded(&self) -> bool
    {
        self.flags & FLAG_BOUNDED != 0
    }

    /// Whether the node's slots are charged to its parent
    /// ([`charge_sub_node`]).
    #[must_use]
    pub const fn sub(&self) -> bool
    {
        self.flags & FLAG_SUB != 0
    }
}

/// What a new node asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeSpec
{
    /// The parent node, or [`NODE_NULL`] for a top-level node.
    pub parent: NodeIdx,
    /// The max asked for, or [`NO_MAX`]. [`create`] clamps it to the parent
    /// chain's headroom.
    pub max: u64,
    /// Whether the node is in the system reserve.
    pub reserve: bool,
}

impl NodeSpec
{
    /// A top-level node outside the reserve, with no max.
    pub const TOP: Self = Self {
        parent: NODE_NULL,
        max: NO_MAX,
        reserve: false,
    };

    /// A top-level reserve node with no max: the boot records'.
    pub const TOP_RESERVE: Self = Self {
        parent: NODE_NULL,
        max: NO_MAX,
        reserve: true,
    };
}

/// Why [`create`] made no node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeError
{
    /// The parent is not a budget node, or a reserve node was asked for under
    /// a parent outside the reserve.
    Parent,
    /// The arena has no free slot outside its reserve.
    NoSlot,
    /// The parent is already [`MAX_NODE_DEPTH`] deep: the new node would
    /// make a chain longer than every walk of one is bounded to.
    Depth,
}

/// Why [`admit`] refused a charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChargeError
{
    /// The charge would take the subtree of the node or of an ancestor over
    /// its max: `LIMIT`, or a fault declined with code 10.
    Limit,
    /// The charge would take more free pages than the pool holds outside
    /// `promised`, or, for a node outside the reserve, leave fewer of them
    /// than the reserve: system exhaustion, an out-of-memory code or a fault
    /// declined with code 7.
    Reserve,
}

/// Free pages of the system reserve for a pool of `pool_total` pages.
#[must_use]
pub const fn reserve_pages(pool_total: u64) -> u64
{
    pool_total / SYSTEM_RESERVE_DIVISOR
}

/// Free pages above the system reserve that a charge to a node outside the
/// reserve leaves for restores while `swapped` pages of a pool of
/// `pool_total` pages are swapped: the swapped pages, and at most the
/// reserve. A restore is admitted against the reserve alone, so the chunks a
/// process draining the pool made eviction take find their frames there
/// (`services/memmgr/docs/memory-pool.md` § Eviction, Restore headroom).
#[must_use]
pub const fn restore_headroom(pool_total: u64, swapped: u64) -> u64
{
    let reserve = reserve_pages(pool_total);
    if swapped < reserve { swapped } else { reserve }
}

/// The free pages a charge to a node outside the system reserve must leave in
/// a pool of `pool_total` pages while `swapped` of them are swapped: the
/// reserve and the [`restore_headroom`]. With nothing swapped it is the
/// reserve.
#[must_use]
pub const fn growth_floor(pool_total: u64, swapped: u64) -> u64
{
    reserve_pages(pool_total).saturating_add(restore_headroom(pool_total, swapped))
}

/// The budget node in slot `idx`.
#[must_use]
pub fn node<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<BudgetNode>
{
    match arena.get(idx).node
    {
        Node::Budget(b) => Some(b),
        Node::Free
        | Node::Run(_)
        | Node::Pooled(_)
        | Node::Deferred(_)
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

/// The counters of the node `idx` ([`BudgetCells`]); all 0 when `idx` is not
/// a node.
#[must_use]
pub fn counts<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> BudgetCells
{
    node(arena, idx).map_or(BudgetCells::ZERO, |b| arena.counts(b.cells))
}

/// Pages the node `idx` may still be charged: the least, over it and every
/// ancestor, of its max less its subtree. [`NO_MAX`] when no node of the chain
/// has a max.
#[must_use]
pub fn headroom<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> u64
{
    let mut left = NO_MAX;
    let mut cur = idx;
    while let Some(b) = node(arena, cur)
    {
        if b.max != NO_MAX
        {
            left = left.min(b.max.saturating_sub(arena.count(b.cells, Count::Subtree)));
        }
        cur = b.parent;
    }
    left
}

/// Make a node for `spec`, with its reclaim state ([`Reclaim::NEW`]), its counters at
/// [`BudgetCells::ZERO`], and one reference (the record or handle state
/// that will point at it), counted as a reference of its parent. A max is clamped to the
/// parent chain's [`headroom`]; [`NO_MAX`] stays unbounded, limited by the
/// chain at each charge.
///
/// # Errors
/// [`NodeError::Parent`] for a parent that is not a node, or a reserve node
/// under a parent outside the reserve; [`NodeError::Depth`] for a parent
/// already [`MAX_NODE_DEPTH`] deep; [`NodeError::NoSlot`] when the arena has fewer than the
/// three free slots the node, its reclaim state and its counters take. Nothing changes then.
pub fn create<S: SlotStore>(arena: &mut Arena<S>, spec: NodeSpec) -> Result<NodeIdx, NodeError>
{
    let mut max = spec.max;
    let parent = if spec.parent == NODE_NULL
    {
        None
    }
    else
    {
        let p = node(arena, spec.parent).ok_or(NodeError::Parent)?;
        if spec.reserve && !p.reserve()
        {
            return Err(NodeError::Parent);
        }
        if p.depth >= MAX_NODE_DEPTH
        {
            return Err(NodeError::Depth);
        }
        if max != NO_MAX
        {
            max = max.min(headroom(arena, spec.parent));
        }
        Some(BudgetNode {
            refs: p.refs.saturating_add(1),
            ..p
        })
    };
    let reclaim = arena
        .alloc(Node::Reclaim(Reclaim::NEW), NODE_NULL)
        .ok_or(NodeError::NoSlot)?;
    let Some(cells) = arena.alloc(Node::Cells(BudgetCells::ZERO), NODE_NULL)
    else
    {
        arena.free(reclaim);
        return Err(NodeError::NoSlot);
    };
    let Some(idx) = arena.alloc(
        Node::Budget(BudgetNode {
            parent: spec.parent,
            max,
            cells,
            refs: 1,
            flags: if spec.reserve { FLAG_RESERVE } else { 0 },
            depth: parent.map_or(1, |p| p.depth.saturating_add(1)),
        }),
        reclaim,
    )
    else
    {
        arena.free(cells);
        arena.free(reclaim);
        return Err(NodeError::NoSlot);
    };
    if let Some(p) = parent
    {
        arena.set_node(spec.parent, Node::Budget(p));
    }
    Ok(idx)
}

/// Whether `pages` more may be charged to the node `idx`, with `free` pages in
/// the free pool outside `promised`, of which a charge to a node outside the
/// system reserve must leave `reserve` (the reserve, and the restore
/// headroom while pages are swapped: [`growth_floor`]): `free - R >= pages`,
/// R being `reserve` for a node outside the reserve and 0 for a reserve node. `pending` pages already left the pool
/// for the node and are not yet charged to it (a demand run whose map needs
/// page-table funding first): they count against the max, and are already out
/// of `free`.
///
/// # Errors
/// [`ChargeError::Limit`] when `pages` and `pending` together exceed the
/// [`headroom`] of the node; [`ChargeError::Reserve`] when the charge would
/// leave fewer than R of the `free` pages.
pub fn admit<S: SlotStore>(
    arena: &Arena<S>,
    idx: NodeIdx,
    pages: u64,
    pending: u64,
    free: u64,
    reserve: u64,
) -> Result<(), ChargeError>
{
    if pages.saturating_add(pending) > headroom(arena, idx)
    {
        return Err(ChargeError::Limit);
    }
    if free < pages.saturating_add(floor(arena, idx, reserve))
    {
        return Err(ChargeError::Reserve);
    }
    Ok(())
}

/// The most pages, up to `want`, that may be charged to the node `idx`, with
/// `free` pages in the free pool outside `promised`, of which a charge to a
/// node outside the system reserve must leave `reserve` ([`growth_floor`]):
/// `want`, clamped to the node's [`headroom`] and to the
/// `free` pages above R, which is `reserve` for a node outside the reserve and
/// 0 for a reserve node. A demand fault backs that much of its span.
///
/// # Errors
/// [`ChargeError::Limit`] when the headroom admits no page;
/// [`ChargeError::Reserve`] when no `free` page lies above R. A `want` of 0
/// admits 0.
pub fn admissible<S: SlotStore>(
    arena: &Arena<S>,
    idx: NodeIdx,
    want: u64,
    free: u64,
    reserve: u64,
) -> Result<u64, ChargeError>
{
    if want == 0
    {
        return Ok(0);
    }
    let mut pages = want.min(headroom(arena, idx));
    if pages == 0
    {
        return Err(ChargeError::Limit);
    }
    pages = pages.min(free.saturating_sub(floor(arena, idx, reserve)));
    if pages == 0
    {
        return Err(ChargeError::Reserve);
    }
    Ok(pages)
}

/// The free pages a charge to the node `idx` must leave, with `reserve` the
/// ones a charge outside the system reserve must leave: `reserve` for a node
/// outside it, 0 for a reserve node.
pub(crate) fn floor<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx, reserve: u64) -> u64
{
    if node(arena, idx).is_some_and(|b| b.reserve())
    {
        0
    }
    else
    {
        reserve
    }
}

/// Charge `pages` to the node `idx`: its own count, and the subtree count of
/// it and every ancestor. Admission is the caller's ([`admit`]); a charge
/// made without it (a bootstrap arena, a run whose return failed) is
/// recorded all the same, so the counts stay equal to what the node holds.
pub fn charge<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, pages: u64)
{
    if let Some(b) = node(arena, idx)
    {
        arena.update_count(b.cells, Count::Own, |own| own.saturating_add(pages));
    }
    walk(arena, idx, Count::Subtree, |subtree| {
        subtree.saturating_add(pages)
    });
}

/// Charge `pages` to the node `idx` as [`charge`] does, through a shared
/// reference to the arena, only when the subtree of the node and of every
/// ancestor stays at or below its max: the admission and the charge in one,
/// for a demand fault served under the ledger lock held shared
/// (`services/memmgr/docs/memory-pool.md` § Concurrency). Each subtree is
/// raised by a compare-and-swap that checks the node's own max, so
/// reservations made at once never pass a max together; at the first node
/// with no room, every node already raised is lowered again. The node's own
/// count is raised last, once the whole chain has room. A reservation never
/// checks the free pages (the caller's, [`crate::FreePool`]) and never frees
/// a node.
///
/// # Safety
/// While it runs, no thread reads or writes a counters slot of the chain
/// whole ([`Arena::get`], [`Arena::set`]), and none changes a node's max,
/// parent or cells: in memmgr, the caller holds the ledger lock, shared or
/// exclusive, and every such access is made only under an exclusive hold.
///
/// # Errors
/// [`ChargeError::Limit`] when the subtree of a node of the chain would pass
/// its max; nothing then changes.
pub unsafe fn reserve<S: SlotStore>(
    arena: &Arena<S>,
    idx: NodeIdx,
    pages: u64,
) -> Result<(), ChargeError>
{
    // SAFETY: the caller's contract.
    unsafe { reserve_in(arena, idx, pages) }
}

/// A budget chain whose counters a reservation reaches through a shared
/// reference ([`reserve`]): the arena's, or a proof's.
trait Chain
{
    /// The node `idx`: its counter `count` as an atomic, `None` when it
    /// has no counters slot; its max; and its parent. `None` past the top of
    /// the chain.
    ///
    /// # Safety
    /// As [`reserve`]'s.
    unsafe fn step(&self, idx: NodeIdx, count: Count)
    -> Option<(Option<&AtomicU64>, u64, NodeIdx)>;
}

impl<S: SlotStore> Chain for Arena<S>
{
    unsafe fn step(&self, idx: NodeIdx, count: Count)
    -> Option<(Option<&AtomicU64>, u64, NodeIdx)>
    {
        let b = node(self, idx)?;
        // SAFETY: the caller's contract: no access of the slot whole overlaps.
        Some((unsafe { self.cell(b.cells, count) }, b.max, b.parent))
    }
}

/// [`reserve`] over the chain `chain`.
///
/// # Safety
/// As [`reserve`]'s.
unsafe fn reserve_in<C: Chain>(chain: &C, idx: NodeIdx, pages: u64) -> Result<(), ChargeError>
{
    let mut cur = idx;
    // SAFETY: the caller's contract.
    while let Some((cell, max, parent)) = unsafe { chain.step(cur, Count::Subtree) }
    {
        let raised = cell.is_none_or(|cell| {
            crate::cas_update(cell, |subtree| {
                subtree
                    .checked_add(pages)
                    .filter(|&s| max == NO_MAX || s <= max)
            })
            .is_ok()
        });
        if !raised
        {
            // SAFETY: as above.
            unsafe { lower_subtrees(chain, idx, cur, pages) };
            return Err(ChargeError::Limit);
        }
        cur = parent;
    }
    // SAFETY: as above.
    if let Some((Some(own), _, _)) = unsafe { chain.step(idx, Count::Own) }
    {
        own.fetch_add(pages, Ordering::Relaxed);
    }
    Ok(())
}

/// Take back a whole [`reserve`] of `pages` for the node `idx`: its own
/// count, and the subtree of it and of every ancestor, as [`uncharge`] does,
/// through a shared reference to the arena. It frees no node: the record that
/// reserved still refers to it.
///
/// # Safety
/// As [`reserve`]'s; and the `pages` were reserved for `idx` by
/// [`reserve`] and are charged to it still.
pub unsafe fn unreserve<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx, pages: u64)
{
    // SAFETY: the caller's contract.
    if let Some((Some(own), _, _)) = unsafe { arena.step(idx, Count::Own) }
    {
        own.fetch_sub(pages, Ordering::Relaxed);
    }
    // SAFETY: as above; NODE_NULL ends the walk past the top of the chain.
    unsafe { lower_subtrees(arena, idx, NODE_NULL, pages) };
}

/// Lower by `pages` the subtree of the node `idx` and of each ancestor below
/// `stop` (the whole chain for [`NODE_NULL`]), each raised by `pages` by a
/// [`reserve`].
///
/// # Safety
/// As [`reserve`]'s.
unsafe fn lower_subtrees<C: Chain>(chain: &C, idx: NodeIdx, stop: NodeIdx, pages: u64)
{
    let mut cur = idx;
    while cur != stop
        // SAFETY: the caller's contract.
        && let Some((cell, _, parent)) = unsafe { chain.step(cur, Count::Subtree) }
    {
        if let Some(cell) = cell
        {
            cell.fetch_sub(pages, Ordering::Relaxed);
        }
        cur = parent;
    }
}

/// Release `pages` charged to the node `idx` ([`charge`]), and free the node
/// when nothing refers to it and nothing is charged to it any more.
pub fn uncharge<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, pages: u64)
{
    lower(arena, idx, pages);
    release_unused(arena, idx);
}

/// The pages `slots` arena slots of metadata are charged as: the whole pages
/// they fill, `ceil(slots / SLOTS_PER_PAGE)`. A node's charge for its
/// [`BudgetCells::meta`] slots is this, so it covers them and exceeds what
/// they fill by less than one page.
#[must_use]
pub const fn meta_pages(slots: u64) -> u64
{
    slots.div_ceil(SLOTS_PER_PAGE)
}

/// The pages a [`charge_meta`] of `slots` more slots charges the node
/// `idx`: its [`meta_pages`] with them less those without; 0 when they fit
/// the pages already charged, and 0 when `idx` is not a node. A request
/// admits this ([`admit`]) before it takes a slot.
#[must_use]
pub fn meta_cost<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx, slots: u64) -> u64
{
    match node(arena, idx)
    {
        Some(b) =>
        {
            let meta = arena.count(b.cells, Count::Meta);
            meta_pages(meta.saturating_add(slots)).saturating_sub(meta_pages(meta))
        }
        None => 0,
    }
}

/// Charge `slots` arena slots to the node `idx` as metadata: its
/// [`BudgetCells::meta`] count, and the pages [`meta_cost`] names as a
/// [`charge`]. Admission is the caller's ([`admit`] of [`meta_cost`]).
pub fn charge_meta<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, slots: u64)
{
    let pages = meta_cost(arena, idx, slots);
    if let Some(b) = node(arena, idx)
    {
        arena.update_count(b.cells, Count::Meta, |meta| meta.saturating_add(slots));
    }
    charge(arena, idx, pages);
}

/// Release `slots` slots charged to the node `idx` by [`charge_meta`], with
/// the pages they no longer fill, and free the node when nothing refers to it
/// and nothing is charged to it any more.
pub fn uncharge_meta<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, slots: u64)
{
    lower_meta(arena, idx, slots);
    release_unused(arena, idx);
}

/// Charge the [`SUB_NODE_SLOTS`] of the node `idx` (it, its reclaim state,
/// its counters, and its handle state's two) to its parent as metadata
/// ([`charge_meta`]), and flag the node so that freeing it returns them
/// ([`release_unused`]). The charge stays while the node lives, past its
/// handle state, so it covers every slot the sub-node holds at each moment.
/// Admission is the caller's ([`admit`] of [`meta_cost`] of the parent);
/// nothing for a top-level node or a node already flagged.
pub fn charge_sub_node<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx)
{
    if let Some(mut b) = node(arena, idx)
        && b.parent != NODE_NULL
        && !b.sub()
    {
        b.flags |= FLAG_SUB;
        arena.set_node(idx, Node::Budget(b));
        charge_meta(arena, b.parent, SUB_NODE_SLOTS);
    }
}

/// [`uncharge_meta`] without freeing the node.
fn lower_meta<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, slots: u64)
{
    let pages = drop_meta(arena, idx, slots);
    walk(arena, idx, Count::Subtree, |subtree| {
        subtree.saturating_sub(pages)
    });
}

/// Take `slots` slots off the metadata count of the node `idx`
/// ([`charge_meta`]), and the pages they no longer fill off its own count,
/// and return those pages, which the caller takes off the subtree of `idx`
/// and of each ancestor. 0 when `idx` is not a node.
fn drop_meta<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, slots: u64) -> u64
{
    let Some(b) = node(arena, idx)
    else
    {
        return 0;
    };
    let meta = arena.count(b.cells, Count::Meta);
    debug_assert!(
        meta >= slots,
        "uncharge_meta: {slots} slots over the node's {meta}"
    );
    let left = meta.saturating_sub(slots);
    arena.set_count(b.cells, Count::Meta, left);
    let pages = meta_pages(meta).saturating_sub(meta_pages(left));
    arena.update_count(b.cells, Count::Own, |own| {
        debug_assert!(own >= pages, "uncharge: {pages} pages over the node's own");
        own.saturating_sub(pages)
    });
    pages
}

/// [`uncharge`] without freeing the node.
fn lower<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, pages: u64)
{
    if let Some(b) = node(arena, idx)
    {
        arena.update_count(b.cells, Count::Own, |own| {
            debug_assert!(own >= pages, "uncharge: {pages} pages over the node's own");
            own.saturating_sub(pages)
        });
    }
    walk(arena, idx, Count::Subtree, |subtree| {
        subtree.saturating_sub(pages)
    });
}

/// Drop one reference to the node `idx` (a record that pointed at it is
/// gone), and free it when nothing refers to it and nothing is charged to it.
pub fn unref<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx)
{
    if let Some(mut b) = node(arena, idx)
    {
        b.refs = b.refs.saturating_sub(1);
        arena.set_node(idx, Node::Budget(b));
        release_unused(arena, idx);
    }
}

/// The max the node `idx` takes when `max` is asked of it while it lives:
/// `max` clamped to its subtree's usage plus what its parent chain has left
/// ([`headroom`] of the parent), so a node grows only into room its
/// ancestors still have, as [`create`] clamps a new node's; [`NO_MAX`] stays
/// unbounded, limited by the chain at each charge. A max below the usage is
/// kept: it reclaims nothing ([`set_max`]).
#[must_use]
pub fn clamp_max<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx, max: u64) -> u64
{
    match node(arena, idx)
    {
        Some(b) if max != NO_MAX => max.min(
            arena
                .count(b.cells, Count::Subtree)
                .saturating_add(headroom(arena, b.parent)),
        ),
        Some(_) | None => max,
    }
}

/// Whether the node `b` of `arena` is at its limit: its subtree holds its max
/// or more, or a charge of `refused` pages it was just asked for would take
/// the subtree over the max. A node with no max never is.
#[must_use]
pub fn at_limit<S: SlotStore>(arena: &Arena<S>, b: &BudgetNode, refused: u64) -> bool
{
    if b.max == NO_MAX
    {
        return false;
    }
    let subtree = arena.count(b.cells, Count::Subtree);
    subtree >= b.max || subtree.saturating_add(refused) > b.max
}

/// Mark the node `idx` as one that keeps a finite max: a reserve sub-node,
/// whose max bounds what its subtree can take of the reserve
/// ([`crate::Ledger::create_sub_node`]), so no later max lifts the bound
/// ([`crate::Ledger::set_node_max`]).
pub fn set_bounded<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx)
{
    if let Some(mut b) = node(arena, idx)
    {
        b.flags |= FLAG_BOUNDED;
        arena.set_node(idx, Node::Budget(b));
    }
}

/// Set the max of the node `idx`. A max below the subtree's usage reclaims
/// nothing: it refuses every later charge until the usage falls below it.
pub fn set_max<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, max: u64)
{
    if let Some(mut b) = node(arena, idx)
    {
        b.max = max;
        arena.set_node(idx, Node::Budget(b));
    }
}

/// The slot of the reclaim state of the node `idx`, named by the node's
/// slot `next` link; [`NODE_NULL`] when `idx` is not a node.
#[must_use]
pub fn reclaim_slot<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> NodeIdx
{
    if node(arena, idx).is_none()
    {
        return NODE_NULL;
    }
    let slot = arena.get(idx).next;
    if let Node::Reclaim(_) = arena.get(slot).node
    {
        slot
    }
    else
    {
        NODE_NULL
    }
}

/// The reclaim state of the node `idx`.
#[must_use]
pub fn reclaim<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<Reclaim>
{
    if let Node::Reclaim(r) = arena.get(reclaim_slot(arena, idx)).node
    {
        Some(r)
    }
    else
    {
        None
    }
}

/// Apply `f` to the reclaim state of the node `idx`; nothing when `idx` is
/// not a node.
fn update_reclaim<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, f: impl FnOnce(&mut Reclaim))
{
    let slot = reclaim_slot(arena, idx);
    if let Node::Reclaim(mut r) = arena.get(slot).node
    {
        f(&mut r);
        arena.set_node(slot, Node::Reclaim(r));
    }
}

/// Name `handle` as the handle state of the node `idx` ([`Reclaim::handle`]),
/// [`NODE_NULL`] for none.
pub fn set_handle<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx, handle: NodeIdx)
{
    update_reclaim(arena, idx, |r| r.handle = handle);
}

/// Set the floor of the node `idx` to `floor` pages and its weight to
/// `weight`, clamped to [`WEIGHT_MIN`]..=[`WEIGHT_MAX`]. Neither is bound by
/// the node's ancestors: a floor protects the subtree's own pages, which its
/// processes may exempt from eviction whole by registering their regions
/// no-evict, and the node's max bounds them all the same. Returns the weight
/// it took; `None` when `idx` is not a node.
pub fn set_reclaim<S: SlotStore>(
    arena: &mut Arena<S>,
    idx: NodeIdx,
    floor: u64,
    weight: u32,
) -> Option<u32>
{
    reclaim(arena, idx)?;
    let weight = weight.clamp(WEIGHT_MIN, WEIGHT_MAX);
    update_reclaim(arena, idx, |r| {
        r.floor = floor;
        r.weight = weight;
    });
    Some(weight)
}

/// Count `gained` pages more and `lost` fewer in the evictable resident
/// pages of the node `idx` and of every ancestor: in
/// [`BudgetCells::resident_committed`] for the chunks of a committed region, in
/// [`BudgetCells::resident`] for the others.
pub fn count_resident<S: SlotStore>(
    arena: &mut Arena<S>,
    idx: NodeIdx,
    commit: Commit,
    gained: u64,
    lost: u64,
)
{
    let count = if commit == Commit::Committed
    {
        Count::ResidentCommitted
    }
    else
    {
        Count::Resident
    };
    walk(arena, idx, count, |held| {
        debug_assert!(
            held.saturating_add(gained) >= lost,
            "count_resident: {lost} pages over the node's resident"
        );
        held.saturating_add(gained).saturating_sub(lost)
    });
}

/// [`count_resident`] through a shared reference to the arena, each counter
/// moved by one read-modify-write, for a demand fault served under the ledger
/// lock held shared.
///
/// # Safety
/// As [`reserve`]'s.
pub unsafe fn count_resident_shared<S: SlotStore>(
    arena: &Arena<S>,
    idx: NodeIdx,
    commit: Commit,
    gained: u64,
    lost: u64,
)
{
    let count = if commit == Commit::Committed
    {
        Count::ResidentCommitted
    }
    else
    {
        Count::Resident
    };
    let mut cur = idx;
    while let Some(b) = node(arena, cur)
    {
        // SAFETY: the caller's contract.
        if let Some(cell) = unsafe { arena.cell(b.cells, count) }
        {
            let _ = crate::cas_update(cell, |held| {
                debug_assert!(
                    held.saturating_add(gained) >= lost,
                    "count_resident_shared: {lost} pages over the node's resident"
                );
                Some(held.saturating_add(gained).saturating_sub(lost))
            });
        }
        cur = b.parent;
    }
}

/// The evictable resident pages of the subtree whose counters are `c`: its
/// uncommitted ones, and, for [`EvictScope::All`], its committed ones too.
#[must_use]
pub const fn evictable_resident(c: &BudgetCells, scope: EvictScope) -> u64
{
    match scope
    {
        EvictScope::All => c.resident.saturating_add(c.resident_committed),
        EvictScope::Uncommitted => c.resident,
    }
}

/// The reclaim rate of one node, of reclaim state `r` and counters `c`, in the
/// fixed point of [`RATE_ONE`]: with no
/// floor `1 / weight`; with one, 0 while its evictable resident pages R are
/// at the floor or below, else `(R - floor) / (R * weight)`, at least the
/// least step of the fixed point, so a node above its floor is swept in
/// time. A node holding twice as much above its floor, or of half the weight,
/// is reclaimed from twice as fast.
#[must_use]
pub fn node_rate(r: &Reclaim, c: &BudgetCells, scope: EvictScope) -> u64
{
    let weight = r.weight.max(WEIGHT_MIN);
    if r.floor == 0
    {
        return RATE_ONE.checked_div(u64::from(weight)).unwrap_or(0);
    }
    let held = evictable_resident(c, scope);
    if held <= r.floor
    {
        return 0;
    }
    let above = u128::from(held.saturating_sub(r.floor)).saturating_mul(u128::from(RATE_ONE));
    let rate = above
        .checked_div(u128::from(held).saturating_mul(u128::from(weight)))
        .unwrap_or(0);
    u64::try_from(rate).unwrap_or(RATE_ONE).max(1)
}

/// The reclaim rate of the node `idx` ([`node_rate`]): the least over it and
/// every ancestor, so a node's floor and weight cover its whole subtree and
/// the most protective of a chain holds. 0 when a node of the chain is at its
/// floor or below, or `idx` is not a node.
#[must_use]
pub fn rate<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx, scope: EvictScope) -> u64
{
    let mut least = None;
    let mut cur = idx;
    while let Some(b) = node(arena, cur)
    {
        let own = reclaim(arena, cur).map_or(0, |r| node_rate(&r, &arena.counts(b.cells), scope));
        least = Some(least.map_or(own, |l: u64| l.min(own)));
        cur = b.parent;
    }
    least.unwrap_or(0)
}

/// Whether evicting `pages` evictable resident pages charged to the node
/// `idx` leaves the evictable resident pages of it and of every ancestor at
/// its floor or above ([`Reclaim::floor`]).
#[must_use]
pub fn above_floor<S: SlotStore>(
    arena: &Arena<S>,
    idx: NodeIdx,
    pages: u64,
    scope: EvictScope,
) -> bool
{
    let mut cur = idx;
    while let Some(b) = node(arena, cur)
    {
        if let Some(r) = reclaim(arena, cur)
            && r.floor != 0
            && evictable_resident(&arena.counts(b.cells), scope) < r.floor.saturating_add(pages)
        {
            return false;
        }
        cur = b.parent;
    }
    true
}

/// Whether the eviction clock sweeps the records of the node `idx` in its
/// pass `pass`, at the node's rate `rate` ([`rate`]), when the greatest
/// rate of a node the previous pass found a chunk of with no page accessed
/// since its sweep before was `q_max` (0 when it found none). The first visit in a pass decides for the pass: the
/// node's credit grows by `rate / q_max`, at most one sweep and, for a rate
/// above 0, at least the least step, and a whole sweep of credit is spent on a
/// sweep. A node of rate 0 is never swept; with `q_max` 0, every other node
/// is. Over many passes a node is swept in proportion to its rate, and, a
/// sweep taking each cold chunk it finds ([`crate::Ledger::sweep_finding`]),
/// the clock reclaims from it in proportion to its idle pages times its rate,
/// `(R - floor) / weight` when every page is idle. `false` when `idx` is
/// not a node.
pub fn visit<S: SlotStore>(
    arena: &mut Arena<S>,
    idx: NodeIdx,
    pass: u32,
    rate: u64,
    q_max: u64,
) -> bool
{
    let Some(mut r) = reclaim(arena, idx)
    else
    {
        return false;
    };
    if r.pass == pass
    {
        return r.swept;
    }
    let step = if rate == 0
    {
        0
    }
    else if q_max == 0 || rate >= q_max
    {
        CREDIT_ONE
    }
    else
    {
        // Rounded up, so a rate a whole fraction of `q_max` sweeps on time.
        let q = u128::from(q_max);
        let share = u128::from(rate)
            .saturating_mul(u128::from(CREDIT_ONE))
            .saturating_add(q.saturating_sub(1))
            .checked_div(q)
            .unwrap_or(0);
        u32::try_from(share).unwrap_or(CREDIT_ONE).max(1)
    };
    let credit = r.credit.saturating_add(step);
    r.swept = credit >= CREDIT_ONE;
    r.credit = if r.swept
    {
        credit.saturating_sub(CREDIT_ONE)
    }
    else
    {
        credit
    };
    r.pass = pass;
    let swept = r.swept;
    update_reclaim(arena, idx, |s| *s = r);
    swept
}

/// Replace the counter `count` of the node `idx` and of each ancestor by `f`
/// of it.
fn walk<S: SlotStore>(
    arena: &mut Arena<S>,
    idx: NodeIdx,
    count: Count,
    mut f: impl FnMut(u64) -> u64,
)
{
    let mut cur = idx;
    while let Some(b) = node(arena, cur)
    {
        arena.update_count(b.cells, count, &mut f);
        cur = b.parent;
    }
}

/// Free the node `idx`, with its reclaim state and its counters, if nothing refers to it and nothing is charged to it,
/// then return its slots to its parent when they were charged there
/// ([`charge_sub_node`]) and drop its reference on the parent, which can free
/// the parent in turn.
/// A node with no reference has no child, so its subtree is its own count.
/// The pages the returned slots free come off each parent's own count as the
/// chain is freed, and off the subtree of the first node left and of its
/// ancestors in one walk at the end, so freeing a chain reads each node of it
/// and each ancestor a bounded number of times, which holds the stretch under
/// G to the chain's length, at most [`MAX_NODE_DEPTH`]
/// (`services/memmgr/docs/memory-pool.md` § Concurrency, Run limit).
fn release_unused<S: SlotStore>(arena: &mut Arena<S>, idx: NodeIdx)
{
    let mut cur = idx;
    // Pages taken off the own count of a node the walk reached, and not yet
    // off the subtree of the node and of its ancestors.
    let mut lowered = 0u64;
    while let Some(b) = node(arena, cur)
    {
        if b.refs != 0 || arena.count(b.cells, Count::Own) != 0
        {
            break;
        }
        let reclaim = reclaim_slot(arena, cur);
        arena.free(b.cells);
        arena.free(cur);
        if reclaim != NODE_NULL
        {
            arena.free(reclaim);
        }
        cur = b.parent;
        if b.sub()
        {
            lowered = lowered.saturating_add(drop_meta(arena, cur, SUB_NODE_SLOTS));
        }
        if let Some(mut p) = node(arena, cur)
        {
            p.refs = p.refs.saturating_sub(1);
            arena.set_node(cur, Node::Budget(p));
        }
    }
    if lowered != 0
    {
        walk(arena, cur, Count::Subtree, |subtree| {
            subtree.saturating_sub(lowered)
        });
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

    fn under(parent: NodeIdx, max: u64) -> NodeSpec
    {
        NodeSpec {
            parent,
            max,
            reserve: false,
        }
    }

    #[test]
    fn a_charge_counts_on_the_node_and_in_every_ancestors_subtree()
    {
        let mut a = arena();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        let mid = create(&mut a, under(top, NO_MAX)).unwrap();
        let leaf = create(&mut a, under(mid, NO_MAX)).unwrap();
        charge(&mut a, leaf, 5);
        charge(&mut a, mid, 2);
        let n = |i| counts(&a, i);
        assert_eq!((n(leaf).own, n(leaf).subtree), (5, 5));
        assert_eq!((n(mid).own, n(mid).subtree), (2, 7));
        assert_eq!((n(top).own, n(top).subtree), (0, 7));
        uncharge(&mut a, leaf, 5);
        let n = |i| counts(&a, i);
        assert_eq!((n(leaf).own, n(mid).subtree, n(top).subtree), (0, 2, 2));
    }

    #[test]
    fn a_reservation_charges_the_whole_chain_or_changes_nothing()
    {
        let mut a = arena();
        let top = create(&mut a, under(NODE_NULL, 40)).unwrap();
        let mid = create(&mut a, under(top, NO_MAX)).unwrap();
        let leaf = create(&mut a, under(mid, 30)).unwrap();
        charge(&mut a, mid, 4);
        let all = |a: &Arena<VecStore>| [leaf, mid, top].map(|i| counts(a, i));
        // SAFETY: one thread reaches the arena.
        unsafe { reserve(&a, leaf, 16) }.unwrap();
        let n = all(&a);
        assert_eq!((n[0].own, n[0].subtree), (16, 16));
        assert_eq!((n[1].own, n[1].subtree), (4, 20));
        assert_eq!((n[2].own, n[2].subtree), (0, 20));
        // The leaf's max refuses first: nothing changes.
        let before = all(&a);
        // SAFETY: as above.
        assert_eq!(unsafe { reserve(&a, leaf, 15) }, Err(ChargeError::Limit));
        assert_eq!(all(&a), before);
        // The top's max refuses after the leaf and the middle node were
        // raised: both are lowered again.
        charge(&mut a, mid, 10);
        let before = all(&a);
        // SAFETY: as above.
        assert_eq!(unsafe { reserve(&a, leaf, 11) }, Err(ChargeError::Limit));
        assert_eq!(all(&a), before);
        // SAFETY: as above.
        unsafe { reserve(&a, leaf, 10) }.unwrap();
        assert_eq!(counts(&a, top).subtree, 40);
        // An unreservation is the exact reverse.
        // SAFETY: as above; the 10 pages were reserved for the leaf.
        unsafe { unreserve(&a, leaf, 10) };
        assert_eq!(all(&a), before);
        // A reservation is what a charge the admission allowed records.
        let mut b = arena();
        let top_b = create(&mut b, under(NODE_NULL, 40)).unwrap();
        let mid_b = create(&mut b, under(top_b, NO_MAX)).unwrap();
        let leaf_b = create(&mut b, under(mid_b, 30)).unwrap();
        charge(&mut b, mid_b, 14);
        charge(&mut b, leaf_b, 16);
        assert_eq!(all(&a), [leaf_b, mid_b, top_b].map(|i| counts(&b, i)));
    }

    #[test]
    fn a_shared_resident_count_moves_as_the_exclusive_one_does()
    {
        let mut a = arena();
        let mut b = arena();
        let chain = |a: &mut Arena<VecStore>| {
            let top = create(a, NodeSpec::TOP).unwrap();
            (top, create(a, under(top, NO_MAX)).unwrap())
        };
        let (top_a, leaf_a) = chain(&mut a);
        let (top_b, leaf_b) = chain(&mut b);
        for (commit, gained, lost) in [
            (Commit::Uncommitted, 16, 0),
            (Commit::Committed, 8, 0),
            (Commit::Uncommitted, 3, 9),
        ]
        {
            // SAFETY: one thread reaches the arena.
            unsafe { count_resident_shared(&a, leaf_a, commit, gained, lost) };
            count_resident(&mut b, leaf_b, commit, gained, lost);
        }
        assert_eq!(counts(&a, leaf_a), counts(&b, leaf_b));
        assert_eq!(counts(&a, top_a), counts(&b, top_b));
        assert_eq!(counts(&a, top_a).resident, 10);
    }

    #[test]
    fn a_charge_over_the_max_of_the_node_or_an_ancestor_is_a_limit()
    {
        let mut a = arena();
        let top = create(&mut a, under(NODE_NULL, 10)).unwrap();
        let other = create(&mut a, NodeSpec::TOP).unwrap();
        let leaf = create(&mut a, under(top, NO_MAX)).unwrap();
        assert_eq!(admit(&a, leaf, 10, 0, 100, 0), Ok(()));
        assert_eq!(admit(&a, leaf, 11, 0, 100, 0), Err(ChargeError::Limit));
        charge(&mut a, leaf, 8);
        assert_eq!(admit(&a, leaf, 2, 0, 100, 0), Ok(()));
        assert_eq!(admit(&a, leaf, 3, 0, 100, 0), Err(ChargeError::Limit));
        // A sibling top-level node is not limited by another's max.
        assert_eq!(admit(&a, other, 50, 0, 100, 0), Ok(()));
    }

    #[test]
    fn lowering_a_max_below_usage_refuses_charges_and_keeps_the_usage()
    {
        let mut a = arena();
        let n = create(&mut a, NodeSpec::TOP).unwrap();
        charge(&mut a, n, 8);
        set_max(&mut a, n, 4);
        assert_eq!(
            node(&a, n).map(|_| (counts(&a, n).own, counts(&a, n).subtree)),
            Some((8, 8))
        );
        assert_eq!(headroom(&a, n), 0);
        assert_eq!(admit(&a, n, 1, 0, 100, 0), Err(ChargeError::Limit));
        uncharge(&mut a, n, 5);
        assert_eq!(admit(&a, n, 1, 0, 100, 0), Ok(()));
    }

    #[test]
    fn only_a_reserve_node_may_take_the_reserve()
    {
        let mut a = arena();
        let core = create(&mut a, NodeSpec::TOP_RESERVE).unwrap();
        let client = create(&mut a, NodeSpec::TOP).unwrap();
        // 20 free, 4 reserved: an ordinary client may leave 4 free, no fewer.
        assert_eq!(admit(&a, client, 16, 0, 20, 4), Ok(()));
        assert_eq!(admit(&a, client, 17, 0, 20, 4), Err(ChargeError::Reserve));
        assert_eq!(admit(&a, core, 20, 0, 20, 4), Ok(()));
        // A reserve node takes the reserve but no page outside the free ones:
        // the pages `promised` to committed regions are already out of `free`.
        assert_eq!(admit(&a, core, 21, 0, 20, 4), Err(ChargeError::Reserve));
        assert_eq!(admissible(&a, core, 16, 10, 4), Ok(10));
        assert_eq!(admissible(&a, core, 16, 0, 4), Err(ChargeError::Reserve));
        // A child created as a reserve node under a reserve parent.
        let child = create(
            &mut a,
            NodeSpec {
                parent: core,
                max: NO_MAX,
                reserve: true,
            },
        )
        .unwrap();
        assert_eq!(admit(&a, child, 20, 0, 20, 4), Ok(()));
        assert_eq!(reserve_pages(6400), 100);
    }

    #[test]
    fn the_restore_headroom_is_the_swapped_pages_up_to_the_reserve()
    {
        // A pool of 6400 pages: reserve 100.
        assert_eq!(restore_headroom(6400, 0), 0);
        assert_eq!(growth_floor(6400, 0), 100);
        assert_eq!(restore_headroom(6400, 37), 37);
        assert_eq!(growth_floor(6400, 37), 137);
        assert_eq!(restore_headroom(6400, 100), 100);
        assert_eq!(restore_headroom(6400, 5000), 100);
        assert_eq!(growth_floor(6400, u64::MAX), 200);
        // A pool too small for a reserve leaves no headroom either.
        assert_eq!(growth_floor(63, 16), 0);
    }

    #[test]
    fn pending_pages_count_against_the_max_but_not_against_the_free_pool()
    {
        let mut a = arena();
        let n = create(&mut a, under(NODE_NULL, 20)).unwrap();
        // A 16-page run left the pool uncharged: four more fit under the max,
        // five do not.
        assert_eq!(admit(&a, n, 4, 16, 100, 0), Ok(()));
        assert_eq!(admit(&a, n, 5, 16, 100, 0), Err(ChargeError::Limit));
        // `free` already excludes the pending run: 10 free and 6 reserved
        // leave room for 4.
        let client = create(&mut a, NodeSpec::TOP).unwrap();
        assert_eq!(admit(&a, client, 4, 16, 10, 6), Ok(()));
        assert_eq!(admit(&a, client, 5, 16, 10, 6), Err(ChargeError::Reserve));
    }

    #[test]
    fn admissible_clamps_to_the_headroom_and_the_free_pages_above_the_reserve()
    {
        let mut a = arena();
        let n = create(&mut a, under(NODE_NULL, 20)).unwrap();
        charge(&mut a, n, 15);
        // Five pages of headroom: a 16-page want backs five.
        assert_eq!(admissible(&a, n, 16, 100, 0), Ok(5));
        assert_eq!(admissible(&a, n, 3, 100, 0), Ok(3));
        charge(&mut a, n, 5);
        assert_eq!(admissible(&a, n, 1, 100, 0), Err(ChargeError::Limit));
        // Outside the reserve, the free pages above it bound the want.
        let client = create(&mut a, NodeSpec::TOP).unwrap();
        assert_eq!(admissible(&a, client, 16, 25, 20), Ok(5));
        assert_eq!(
            admissible(&a, client, 16, 20, 20),
            Err(ChargeError::Reserve)
        );
        // A reserve node may take the reserve.
        let core = create(&mut a, NodeSpec::TOP_RESERVE).unwrap();
        assert_eq!(admissible(&a, core, 16, 20, 20), Ok(16));
        assert_eq!(admissible(&a, core, 0, 0, 20), Ok(0));
    }

    #[test]
    fn a_reserve_node_under_a_parent_outside_the_reserve_is_refused()
    {
        let mut a = arena();
        let client = create(&mut a, NodeSpec::TOP).unwrap();
        let free = a.free_count();
        let spec = NodeSpec {
            parent: client,
            max: NO_MAX,
            reserve: true,
        };
        assert_eq!(create(&mut a, spec), Err(NodeError::Parent));
        assert_eq!(node(&a, client).map(|b| b.refs), Some(1));
        assert_eq!(a.free_count(), free);
        // Nor is a parent that is not a budget node.
        let not_a_node = a.alloc(Node::Free, NODE_NULL).unwrap();
        assert_eq!(
            create(&mut a, under(not_a_node, NO_MAX)),
            Err(NodeError::Parent)
        );
    }

    #[test]
    fn a_max_is_clamped_to_what_the_parent_chain_has_left()
    {
        let mut a = arena();
        let top = create(&mut a, under(NODE_NULL, 100)).unwrap();
        let mid = create(&mut a, under(top, 60)).unwrap();
        charge(&mut a, top, 30);
        charge(&mut a, mid, 20);
        // top has 50 left, mid 40: a child asking 1000 gets 40.
        let leaf = create(&mut a, under(mid, 1000)).unwrap();
        assert_eq!(node(&a, leaf).map(|b| b.max), Some(40));
        // A smaller ask is kept, and no max stays none.
        let small = create(&mut a, under(mid, 7)).unwrap();
        assert_eq!(node(&a, small).map(|b| b.max), Some(7));
        let open = create(&mut a, under(mid, NO_MAX)).unwrap();
        assert_eq!(node(&a, open).map(|b| b.max), Some(NO_MAX));
        assert_eq!(headroom(&a, open), 40);
    }

    #[test]
    fn a_metadata_charge_takes_whole_pages_and_returns_them_with_its_slots()
    {
        let mut a = arena();
        let free = a.free_count();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        let n = create(&mut a, under(top, NO_MAX)).unwrap();
        let c = |a: &Arena<VecStore>, i| {
            let c = counts(a, i);
            (c.meta, c.own, c.subtree)
        };
        // The first slot charges a page, the 64th none more, the 65th the
        // second; the parent's subtree counts them.
        assert_eq!(meta_cost(&a, n, 1), 1);
        charge_meta(&mut a, n, 1);
        assert_eq!(meta_cost(&a, n, SLOTS_PER_PAGE - 1), 0);
        charge_meta(&mut a, n, SLOTS_PER_PAGE - 1);
        assert_eq!(c(&a, n), (SLOTS_PER_PAGE, 1, 1));
        assert_eq!(meta_cost(&a, n, 1), 1);
        charge_meta(&mut a, n, 1);
        charge(&mut a, n, 3);
        assert_eq!(c(&a, n), (SLOTS_PER_PAGE + 1, 5, 5));
        assert_eq!(c(&a, top), (0, 0, 5));
        // Freeing the slot past the page returns the second page; freeing the
        // rest, the first.
        uncharge_meta(&mut a, n, 1);
        assert_eq!(c(&a, n), (SLOTS_PER_PAGE, 4, 4));
        uncharge_meta(&mut a, n, SLOTS_PER_PAGE - 1);
        assert_eq!(c(&a, n), (1, 4, 4));
        uncharge_meta(&mut a, n, 1);
        uncharge(&mut a, n, 3);
        assert_eq!((c(&a, n), c(&a, top)), ((0, 0, 0), (0, 0, 0)));
        // A charge keeps a node its record no longer refers to, and its
        // return frees it.
        charge_meta(&mut a, n, 2);
        unref(&mut a, n);
        unref(&mut a, top);
        assert!(node(&a, n).is_some());
        uncharge_meta(&mut a, n, 2);
        assert!(node(&a, n).is_none() && node(&a, top).is_none());
        assert_eq!(a.free_count(), free);
        // A node that is no node is charged nothing.
        assert_eq!(meta_cost(&a, n, 5), 0);
    }

    /// A chain of sub-nodes in a fresh arena, each charged to its parent and
    /// held by its child alone, from a top-level node down to one
    /// [`MAX_NODE_DEPTH`] deep: the arena, the top node, the deepest, and the
    /// free slots before the chain.
    fn deepest_chain() -> (Arena<VecStore>, NodeIdx, NodeIdx, u64)
    {
        let mut a = arena();
        // A node takes `NODE_SLOTS` slots: carve them all up front.
        for _ in 0..=u64::from(MAX_NODE_DEPTH) * NODE_SLOTS / SLOTS_PER_PAGE
        {
            // SAFETY: VecStore grows on write.
            unsafe { a.add_page() };
        }
        let free = a.free_count();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        let mut last = top;
        for _ in 1..MAX_NODE_DEPTH
        {
            let n = create(&mut a, under(last, NO_MAX)).unwrap();
            charge_sub_node(&mut a, n);
            // The handle to the node above goes; its child keeps it.
            unref(&mut a, last);
            last = n;
        }
        (a, top, last, free)
    }

    /// The slots `f` reads whole from `a`.
    fn reads<S>(a: &mut Arena<VecStore>, f: impl FnOnce(&mut Arena<VecStore>) -> S) -> u64
    {
        let before = a.store().1.load(Ordering::Relaxed);
        f(a);
        a.store().1.load(Ordering::Relaxed) - before
    }

    // Defect caught: a node made under a chain already `MAX_NODE_DEPTH` deep,
    // so a chain grows with no bound but the charge and every walk of it
    // under G with it, past the run limit (services/memmgr/docs/memory-pool.md
    // § Concurrency, Run limit).
    #[test]
    fn a_node_under_a_chain_at_the_depth_bound_is_refused_and_changes_nothing()
    {
        let (mut a, _, deepest, _) = deepest_chain();
        assert_eq!(node(&a, deepest).map(|b| b.depth), Some(MAX_NODE_DEPTH));
        let free = a.free_count();
        let held = node(&a, deepest);
        assert_eq!(
            create(&mut a, under(deepest, NO_MAX)),
            Err(NodeError::Depth)
        );
        assert_eq!(a.free_count(), free);
        assert_eq!(node(&a, deepest), held);
        // One level up there is room for one more.
        let above = node(&a, deepest).unwrap().parent;
        let sibling = create(&mut a, under(above, NO_MAX)).unwrap();
        assert_eq!(node(&a, sibling).map(|b| b.depth), Some(MAX_NODE_DEPTH));
    }

    // Defect caught: a walk of a chain that reads a node more than a bounded
    // number of times (as the free of a chain once read every ancestor for
    // each node it freed), so a stretch under G at the depth bound grows past
    // a few reads a node.
    #[test]
    fn every_walk_of_a_chain_at_the_depth_bound_reads_each_node_a_bounded_number_of_times()
    {
        let (mut a, top, deepest, free) = deepest_chain();
        // Each node above the deepest holds the page of its child's slots.
        let t = counts(&a, top);
        assert_eq!(
            (t.meta, t.own, t.subtree),
            (SUB_NODE_SLOTS, 1, u64::from(MAX_NODE_DEPTH) - 1)
        );
        // A counter walk reads each node once, a rate or a floor walk five
        // times (the node, its reclaim link and state), the free of a chain
        // seven: 8 a node bounds them all.
        let bound = 8 * u64::from(MAX_NODE_DEPTH);
        let walks = [
            ("charge", reads(&mut a, |a| charge(a, deepest, 5))),
            ("uncharge", reads(&mut a, |a| lower(a, deepest, 5))),
            ("headroom", reads(&mut a, |a| headroom(a, deepest))),
            ("admit", reads(&mut a, |a| admit(a, deepest, 1, 0, 100, 0))),
            ("clamp_max", reads(&mut a, |a| clamp_max(a, deepest, 1))),
            (
                "reserve",
                reads(&mut a, |a| {
                    // SAFETY: one thread reaches the arena.
                    unsafe { reserve(a, deepest, 3) }
                }),
            ),
            (
                "unreserve",
                reads(&mut a, |a| {
                    // SAFETY: as above; the 3 pages were reserved for the node.
                    unsafe { unreserve(a, deepest, 3) };
                }),
            ),
            (
                "count_resident",
                reads(&mut a, |a| {
                    count_resident(a, deepest, Commit::Uncommitted, 2, 0);
                }),
            ),
            (
                "count_resident_shared",
                reads(&mut a, |a| {
                    // SAFETY: one thread reaches the arena.
                    unsafe { count_resident_shared(a, deepest, Commit::Uncommitted, 0, 2) };
                }),
            ),
            ("rate", reads(&mut a, |a| rate(a, deepest, EvictScope::All))),
            (
                "above_floor",
                reads(&mut a, |a| above_floor(a, deepest, 1, EvictScope::All)),
            ),
            // The last reference goes: the whole chain is freed.
            ("free of the chain", reads(&mut a, |a| unref(a, deepest))),
        ];
        let over: Vec<_> = walks.iter().filter(|(_, read)| *read > bound).collect();
        assert!(
            over.is_empty(),
            "at depth {MAX_NODE_DEPTH} walks read more than {bound} slots: {over:?}"
        );
        assert!(node(&a, top).is_none());
        assert_eq!(a.free_count(), free);
    }

    #[test]
    fn a_sub_node_charges_its_slots_to_its_parent_until_it_is_freed()
    {
        let mut a = arena();
        let free = a.free_count();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        charge_sub_node(&mut a, top);
        assert!(!node(&a, top).unwrap().sub());
        let sub = create(&mut a, under(top, NO_MAX)).unwrap();
        assert_eq!(meta_cost(&a, top, SUB_NODE_SLOTS), 1);
        charge_sub_node(&mut a, sub);
        // Flagging twice charges once.
        charge_sub_node(&mut a, sub);
        assert!(node(&a, sub).unwrap().sub());
        let t = counts(&a, top);
        assert_eq!((t.meta, t.own, t.subtree), (SUB_NODE_SLOTS, 1, 1));
        assert_eq!(counts(&a, sub), BudgetCells::ZERO);
        // The creator's record goes: the charge stays while the sub-node
        // lives, and keeps the parent.
        unref(&mut a, top);
        charge(&mut a, sub, 2);
        unref(&mut a, sub);
        assert_eq!(counts(&a, top).subtree, 3);
        // The sub-node's last charge goes: it is freed, its slots return to
        // the parent, which is freed in turn.
        uncharge(&mut a, sub, 2);
        assert!(node(&a, sub).is_none() && node(&a, top).is_none());
        assert_eq!(a.free_count(), free);
    }

    /// One node of [`the_metadata_charge_matches_its_slots_through_a_random_history`]'s
    /// shadow.
    struct Shadow
    {
        idx: NodeIdx,
        parent: Option<usize>,
        /// Made under a node and charged to it.
        sub: bool,
        /// A record or handle state still refers to it.
        held: bool,
        /// Region slots charged to it.
        regions: u64,
        /// Frames charged to it.
        frames: u64,
        freed: bool,
    }

    /// A random history of [`the_metadata_charge_matches_its_slots_through_a_random_history`]:
    /// the arena, its shadow, and a xorshift64 generator.
    struct History
    {
        arena: Arena<VecStore>,
        shadow: Vec<Shadow>,
        rng: u64,
    }

    impl History
    {
        /// A next random value.
        fn next(&mut self) -> u64
        {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            self.rng
        }

        /// A random one of `nodes`, which is not empty.
        fn pick(&mut self, nodes: &[usize]) -> usize
        {
            let at = self.next() % nodes.len() as u64;
            nodes[usize::try_from(at).unwrap()]
        }

        /// Make a node under `parent` (top-level for `None`), a sub-node
        /// charged to it, with its record's reference.
        fn make(&mut self, parent: Option<usize>)
        {
            let spec = parent.map_or(NodeSpec::TOP, |p| under(self.shadow[p].idx, NO_MAX));
            let idx = create(&mut self.arena, spec).unwrap();
            if parent.is_some()
            {
                charge_sub_node(&mut self.arena, idx);
            }
            self.shadow.push(Shadow {
                idx,
                parent,
                sub: parent.is_some(),
                held: true,
                regions: 0,
                frames: 0,
                freed: false,
            });
        }

        /// One random step: make a top-level node or a sub-node, register or
        /// unregister region slots, charge or release frames, or drop a
        /// record's reference.
        fn step(&mut self)
        {
            let live: Vec<usize> = (0..self.shadow.len())
                .filter(|&i| !self.shadow[i].freed)
                .collect();
            let held: Vec<usize> = live
                .iter()
                .copied()
                .filter(|&i| self.shadow[i].held)
                .collect();
            let room = live.len() < 40;
            match self.next() % 8
            {
                0 if room => self.make(None),
                1 | 2 if room && !held.is_empty() =>
                {
                    let parent = self.pick(&held);
                    self.make(Some(parent));
                }
                3 | 4 if !held.is_empty() =>
                {
                    let n = self.pick(&held);
                    let slots = 1 + self.next() % 2;
                    charge_meta(&mut self.arena, self.shadow[n].idx, slots);
                    self.shadow[n].regions += slots;
                }
                5 if !live.is_empty() =>
                {
                    let n = self.pick(&live);
                    let (regions, frames) = (self.shadow[n].regions, self.shadow[n].frames);
                    if regions > 0
                    {
                        let slots = 1 + self.next() % regions.min(2);
                        uncharge_meta(&mut self.arena, self.shadow[n].idx, slots);
                        self.shadow[n].regions -= slots;
                    }
                    else if frames > 0
                    {
                        uncharge(&mut self.arena, self.shadow[n].idx, frames);
                        self.shadow[n].frames = 0;
                    }
                }
                6 if !held.is_empty() =>
                {
                    let n = self.pick(&held);
                    charge(&mut self.arena, self.shadow[n].idx, 1);
                    self.shadow[n].frames += 1;
                }
                7 if !held.is_empty() =>
                {
                    let n = self.pick(&held);
                    unref(&mut self.arena, self.shadow[n].idx);
                    self.shadow[n].held = false;
                }
                _ =>
                {}
            }
        }

        /// Return every charge of the node `n` and drop its record's
        /// reference.
        fn drain(&mut self, n: usize)
        {
            let idx = self.shadow[n].idx;
            uncharge_meta(&mut self.arena, idx, self.shadow[n].regions);
            uncharge(&mut self.arena, idx, self.shadow[n].frames);
            (self.shadow[n].regions, self.shadow[n].frames) = (0, 0);
            if self.shadow[n].held
            {
                unref(&mut self.arena, idx);
                self.shadow[n].held = false;
            }
        }
    }

    #[test]
    fn the_metadata_charge_matches_its_slots_through_a_random_history()
    {
        for seed in 1..=40u64
        {
            let mut arena = arena();
            for _ in 0..3
            {
                // SAFETY: VecStore grows on write.
                unsafe { arena.add_page() };
            }
            let free = arena.free_count();
            let mut h = History {
                arena,
                shadow: Vec::new(),
                rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15),
            };
            for step in 0..400
            {
                h.step();
                settle(&mut h.shadow);
                check(&h.arena, &h.shadow, seed, step);
            }
            // Every record goes and every charge is returned: every slot
            // comes back.
            for n in 0..h.shadow.len()
            {
                if !h.shadow[n].freed
                {
                    h.drain(n);
                    settle(&mut h.shadow);
                    check(&h.arena, &h.shadow, seed, 400 + n);
                }
            }
            assert!(h.shadow.iter().all(|n| n.freed));
            assert_eq!(h.arena.free_count(), free, "seed {seed}: slots lost");
        }
    }

    /// The live sub-nodes made under the shadow node `p`.
    fn subs(s: &[Shadow], p: usize) -> u64
    {
        s.iter()
            .filter(|n| !n.freed && n.sub && n.parent == Some(p))
            .count() as u64
    }

    /// The metadata slots the shadow node `n` is charged: its regions', and
    /// [`SUB_NODE_SLOTS`] for each live sub-node under it.
    fn meta_of(s: &[Shadow], n: usize) -> u64
    {
        s[n].regions + SUB_NODE_SLOTS * subs(s, n)
    }

    /// Free, in the shadow, each node nothing refers to and nothing is
    /// charged to, until none is left.
    fn settle(s: &mut [Shadow])
    {
        loop
        {
            let gone = (0..s.len()).find(|&n| {
                !s[n].freed
                    && !s[n].held
                    && !s.iter().any(|c| !c.freed && c.parent == Some(n))
                    && s[n].frames + meta_pages(meta_of(s, n)) == 0
            });
            match gone
            {
                Some(n) => s[n].freed = true,
                None => return,
            }
        }
    }

    /// Check the arena against the shadow: I1, each node's metadata count is
    /// its regions' and its sub-nodes' slots; I2, its own count is its frames
    /// and the pages of that count, its subtree its own and its children's;
    /// liveness; and I5, the pages charged for metadata exceed the pages the
    /// slots fill by less than one per node charged any.
    fn check(a: &Arena<VecStore>, s: &[Shadow], seed: u64, step: usize)
    {
        fn subtree(s: &[Shadow], n: usize) -> u64
        {
            let own = s[n].frames + meta_pages(meta_of(s, n));
            own + (0..s.len())
                .filter(|&c| !s[c].freed && s[c].parent == Some(n))
                .map(|c| subtree(s, c))
                .sum::<u64>()
        }
        let (mut pages, mut slots, mut charging) = (0, 0, 0);
        for n in 0..s.len()
        {
            if s[n].freed
            {
                continue;
            }
            let meta = meta_of(s, n);
            let c = counts(a, s[n].idx);
            assert!(
                node(a, s[n].idx).is_some(),
                "seed {seed} step {step}: node {n} freed"
            );
            assert_eq!(
                (c.meta, c.own, c.subtree),
                (meta, s[n].frames + meta_pages(meta), subtree(s, n)),
                "seed {seed} step {step}: node {n}"
            );
            pages += meta_pages(meta);
            slots += meta;
            charging += u64::from(meta > 0);
        }
        assert!(pages >= meta_pages(slots));
        assert!(
            pages - meta_pages(slots) < charging.max(1),
            "seed {seed} step {step}: {pages} metadata pages for {slots} slots on {charging} nodes"
        );
    }

    #[test]
    fn a_node_lives_while_referred_to_or_charged_then_frees_up_the_chain()
    {
        let mut a = arena();
        let free = a.free_count();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        let child = create(&mut a, under(top, NO_MAX)).unwrap();
        charge(&mut a, child, 3);
        // The parent's record goes: a live child keeps it.
        unref(&mut a, top);
        assert!(node(&a, top).is_some());
        // The child's record goes: its charge keeps it, and its parent,
        // whose subtree still counts the charge.
        unref(&mut a, child);
        assert_eq!(
            node(&a, child).map(|b| (b.refs, counts(&a, child).own)),
            Some((0, 3))
        );
        assert_eq!(
            node(&a, top).map(|b| (b.refs, counts(&a, top).subtree)),
            Some((1, 3))
        );
        // The last charge goes: both nodes are freed.
        uncharge(&mut a, child, 3);
        assert!(node(&a, child).is_none());
        assert!(node(&a, top).is_none());
        assert_eq!(a.free_count(), free);
    }

    #[test]
    fn a_node_its_reclaim_state_and_its_counters_are_made_and_freed_together()
    {
        let mut a = arena();
        let free = a.free_count();
        let n = create(&mut a, NodeSpec::TOP).unwrap();
        assert_eq!(a.free_count(), free - NODE_SLOTS);
        assert_eq!(reclaim(&a, n), Some(Reclaim::NEW));
        let cells = node(&a, n).unwrap().cells;
        assert_eq!(a.get(cells).node, Node::Cells(BudgetCells::ZERO));
        set_handle(&mut a, n, 7);
        assert_eq!(reclaim(&a, n).map(|r| r.handle), Some(7));
        set_handle(&mut a, n, NODE_NULL);
        unref(&mut a, n);
        assert_eq!(a.free_count(), free);
        assert_eq!(reclaim(&a, n), None);
        // With one or two free slots, what was taken is given back.
        for short in (1..NODE_SLOTS).rev()
        {
            while a.available() > short
            {
                a.alloc(Node::Free, NODE_NULL).unwrap();
            }
            let left = a.free_count();
            assert_eq!(create(&mut a, NodeSpec::TOP), Err(NodeError::NoSlot));
            assert_eq!(a.free_count(), left);
        }
    }

    #[test]
    fn a_rate_falls_with_the_weight_and_to_nothing_at_the_floor()
    {
        let mut a = arena();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        let leaf = create(&mut a, under(top, NO_MAX)).unwrap();
        count_resident(&mut a, leaf, Commit::Uncommitted, 100, 0);
        count_resident(&mut a, leaf, Commit::Committed, 28, 0);
        let counts = |a: &Arena<VecStore>, i| {
            node(a, i).map(|_| (counts(a, i).resident, counts(a, i).resident_committed))
        };
        assert_eq!(counts(&a, leaf), Some((100, 28)));
        assert_eq!(counts(&a, top), Some((100, 28)));
        // With no floor, the rate is one over the weight.
        assert_eq!(rate(&a, leaf, EvictScope::Uncommitted), RATE_ONE / 100);
        assert_eq!(set_reclaim(&mut a, leaf, 0, 400), Some(400));
        assert_eq!(rate(&a, leaf, EvictScope::Uncommitted), RATE_ONE / 400);
        // With one, (R - floor) / (R * weight), the committed pages counting
        // in R only while eviction may take them.
        set_reclaim(&mut a, leaf, 50, 100);
        assert_eq!(rate(&a, leaf, EvictScope::Uncommitted), RATE_ONE / 200);
        assert_eq!(rate(&a, leaf, EvictScope::All), 78 * RATE_ONE / (128 * 100));
        assert!(above_floor(&a, leaf, 50, EvictScope::Uncommitted));
        assert!(!above_floor(&a, leaf, 51, EvictScope::Uncommitted));
        // At the floor, nothing.
        set_reclaim(&mut a, leaf, 100, 100);
        assert_eq!(rate(&a, leaf, EvictScope::Uncommitted), 0);
        assert!(!above_floor(&a, leaf, 1, EvictScope::Uncommitted));
        assert!(above_floor(&a, leaf, 28, EvictScope::All));
        // The least over the chain holds: a floor on the parent covers the
        // leaf, and so does a weight.
        set_reclaim(&mut a, leaf, 0, 100);
        set_reclaim(&mut a, top, 128, 100);
        assert_eq!(rate(&a, leaf, EvictScope::All), 0);
        assert!(!above_floor(&a, leaf, 1, EvictScope::All));
        // A weight out of range is clamped to it.
        assert_eq!(set_reclaim(&mut a, top, 0, 0), Some(WEIGHT_MIN));
        assert_eq!(rate(&a, leaf, EvictScope::All), RATE_ONE / 100);
        assert_eq!(set_reclaim(&mut a, top, 0, u32::MAX), Some(WEIGHT_MAX));
        assert_eq!(rate(&a, leaf, EvictScope::All), RATE_ONE / 10_000);
        assert_eq!(set_reclaim(&mut a, NODE_NULL, 0, 100), None);
        // The counts fall up the chain as they rose.
        count_resident(&mut a, leaf, Commit::Uncommitted, 0, 100);
        count_resident(&mut a, leaf, Commit::Committed, 0, 28);
        assert_eq!(counts(&a, top), Some((0, 0)));
    }

    #[test]
    fn a_visit_spends_a_whole_sweep_of_credit_on_each_sweep()
    {
        let mut a = arena();
        let n = create(&mut a, NodeSpec::TOP).unwrap();
        let q = RATE_ONE / 100;
        // With no idle chunk found the pass before, or at the greatest rate,
        // every pass sweeps.
        assert!(visit(&mut a, n, 0, q / 4, 0));
        assert!(visit(&mut a, n, 1, q, q));
        // The first visit in a pass decides for the pass.
        assert!(visit(&mut a, n, 1, 0, q));
        // A quarter of the greatest rate sweeps one pass in four.
        let swept: Vec<bool> = (2..10).map(|p| visit(&mut a, n, p, q / 4, q)).collect();
        assert_eq!(
            swept,
            [false, false, false, true, false, false, false, true]
        );
        // A rate of 0 never sweeps.
        assert!((10..20).all(|p| !visit(&mut a, n, p, 0, q)));
        // A rate far below the greatest still gains credit.
        let before = reclaim(&a, n).map(|r| r.credit);
        assert!(!visit(&mut a, n, 20, 1, RATE_ONE));
        assert_eq!(reclaim(&a, n).map(|r| r.credit), before.map(|c| c + 1));
        assert!(!visit(&mut a, NODE_NULL, 21, q, q));
    }

    #[test]
    fn create_without_a_slot_changes_nothing()
    {
        let mut a = arena();
        let top = create(&mut a, NodeSpec::TOP).unwrap();
        let b = node(&a, top).unwrap();
        while a.alloc(Node::Free, NODE_NULL).is_some()
        {}
        assert_eq!(create(&mut a, under(top, NO_MAX)), Err(NodeError::NoSlot));
        assert_eq!(node(&a, top), Some(b));
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// The most pages a count or a reservation holds in the proof: far above
    /// any pool, and low enough that no sum of two overflows.
    const PAGES_BOUND: u64 = 1 << 40;

    /// The nodes of the proof's chain.
    const NODES: usize = 3;

    /// Any max, [`NO_MAX`] among them.
    fn any_max() -> u64
    {
        let max: u64 = kani::any();
        kani::assume(max == NO_MAX || max < PAGES_BOUND);
        max
    }

    /// Any count below [`PAGES_BOUND`].
    fn any_count() -> u64
    {
        let count: u64 = kani::any();
        kani::assume(count < PAGES_BOUND);
        count
    }

    /// A chain of [`NODES`] nodes with their counters, as a proof's
    /// [`Chain`]: node `k`'s parent is `k + 1`, the top's [`NODE_NULL`].
    struct Cells
    {
        subtree: [AtomicU64; NODES],
        own: [AtomicU64; NODES],
        max: [u64; NODES],
    }

    impl Chain for Cells
    {
        unsafe fn step(
            &self,
            idx: NodeIdx,
            count: Count,
        ) -> Option<(Option<&AtomicU64>, u64, NodeIdx)>
        {
            let k = usize::try_from(idx).ok().filter(|&k| k < NODES)?;
            let parent = if k + 1 == NODES { NODE_NULL } else { idx + 1 };
            let cell = match count
            {
                Count::Subtree => Some(&self.subtree[k]),
                Count::Own => Some(&self.own[k]),
                _ => None,
            };
            Some((cell, self.max[k], parent))
        }
    }

    // Bounds: any slot counts below [`PAGES_BOUND`]; no loop. The cost of
    // a charge of slots added to a node's count, in pages, adds up over two
    // charges to the cost of both at once, so a node's pages are a function
    // of its count alone, whatever order its slots were charged and returned
    // in; and the pages cover the slots by less than one page.
    #[kani::proof]
    fn a_metadata_charge_adds_up_and_covers_its_slots_within_a_page()
    {
        let (held, more, then) = (any_count(), any_count(), any_count());
        let cost = |held: u64, more: u64| meta_pages(held + more) - meta_pages(held);
        assert_eq!(
            cost(held, more) + cost(held + more, then),
            cost(held, more + then)
        );
        let covered = meta_pages(held) * SLOTS_PER_PAGE;
        assert!(covered >= held && covered < held + SLOTS_PER_PAGE);
    }

    // Bounds: a chain of three nodes, each of any max and any subtree and own
    // count, and the reservation made at any of them, so a chain of one, two
    // or three nodes; any page count of at least 1, as a fault's. Each walk
    // of the chain runs at most 3 times and each compare-and-swap loop once
    // (`crate::cas_update`), so an unwind of 4 bounds every loop. Every chain
    // a reservation walks is one of these: the property is per node, and a
    // longer chain repeats a node's step. The arena's step (`Chain` for
    // `Arena`) is the host tests'.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_reservation_raises_the_whole_chain_within_each_max_or_changes_nothing()
    {
        let max = [any_max(), any_max(), any_max()];
        let c = Cells {
            subtree: [(); NODES].map(|()| AtomicU64::new(any_count())),
            own: [(); NODES].map(|()| AtomicU64::new(any_count())),
            max,
        };
        let from: usize = kani::any();
        kani::assume(from < NODES);
        let pages = any_count();
        kani::assume(pages >= 1);
        let load = |a: &[AtomicU64; NODES]| a.each_ref().map(|v| v.load(Ordering::Relaxed));
        let (subtree, own) = (load(&c.subtree), load(&c.own));
        // The exclusive admission's test (`headroom`): every node from the
        // record's up keeps its subtree at or below its max.
        let admitted = (from..NODES).all(|k| max[k] == NO_MAX || subtree[k] + pages <= max[k]);
        // SAFETY: one thread reaches the chain.
        let got = unsafe { reserve_in(&c, from as NodeIdx, pages) };
        assert_eq!(
            got.is_ok(),
            admitted,
            "a reservation and the admission differ"
        );
        let (after_subtree, after_own) = (load(&c.subtree), load(&c.own));
        for k in 0..NODES
        {
            let raised = got.is_ok() && k >= from;
            assert_eq!(
                after_subtree[k],
                subtree[k] + if raised { pages } else { 0 }
            );
            let charged = got.is_ok() && k == from;
            assert_eq!(after_own[k], own[k] + if charged { pages } else { 0 });
            if raised
            {
                assert!(max[k] == NO_MAX || after_subtree[k] <= max[k]);
            }
        }
    }
}
