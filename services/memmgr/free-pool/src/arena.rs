// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/arena.rs

//! Self-hosted metadata arena: fixed-size slots threaded on a free list.
//!
//! Every piece of memmgr's bookkeeping (free and deferred runs, process
//! records, budget nodes, region and frame descriptors, and the nodes of each
//! region's chunk table) is a [`Node`]
//! in one [`Slot`] of this arena. The arena
//! only hands out indices it has carved; the storage behind them is a
//! [`SlotStore`] the caller supplies (pool-backed mapped pages in memmgr, a
//! vector in host tests), made available one page of slots at a time by
//! [`Arena::add_page`]. See `services/memmgr/docs/memory-pool.md`
//! § Metadata Arena.

use core::num::NonZeroU16;
use core::sync::atomic::{AtomicU64, Ordering};

use syscall_abi::{MAP_EXECUTABLE, MAP_READ, MAP_WRITABLE, PAGE_SIZE};

use crate::aa::AaNode;
use crate::budget::{BudgetCells, BudgetNode, Count, Reclaim};
use crate::chunk::{ChunkEntry, DIR_FANOUT};
use crate::pool::PooledRun;
use crate::pressure::PressureBits;
use crate::window::{SPARSE_SCORE, WINDOW_CHUNKS};
use crate::{DemandRegion, Evict, FreeRun};

/// Arena slot index. `u64` so the index never bounds the arena before the
/// address space does.
pub type NodeIdx = u64;

/// Sentinel index: empty list, list tail, or no slot.
pub const NODE_NULL: NodeIdx = u64::MAX;

/// One backing frame accounted to a process: a Memory cap memmgr holds,
/// covering `page_count` pages at `phys_base`. `va` is the page base memmgr
/// mapped it at (a run backing part of a demand chunk, kept on that chunk's
/// run list in the region's chunk table), or the caller-owned-mapping marker
/// the service chooses (a frame on the record's frame list, or a frame of a
/// memory object, which keeps its grant's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameDesc
{
    pub cap_slot: u64,
    pub page_count: u32,
    pub phys_base: u64,
    pub va: u64,
    /// The opaque id `REQUEST_MEMORY_CAPS` returned for this grant and
    /// `RELEASE_MEMORY_CAPS` names it by ([`crate::Ledger::push_grant`]), or
    /// [`NO_REGION_ID`] for a frame no caller can release (a demand chunk, a
    /// bootstrap arena).
    pub region_id: u64,
    /// The budget node a grant `REQUEST_MEMORY_CAPS` charged to a node
    /// handle's node is charged to (`REQUEST_CHARGE_NODE`;
    /// [`crate::Ledger::push_grant`]), or [`NODE_NULL`] for a frame charged
    /// where its holder's frames are: the budget node of its record, of its
    /// region's record or of its memory object.
    pub charge: NodeIdx,
    /// [`OWN_CAP`] for a frame whose cap covers its pages alone; else the
    /// slot of the record of its superpage window ([`Node::Reserve`]), whose
    /// run `W` the cap `cap_slot` is, the frame being one whole chunk of the
    /// window at its offset in `W` ([`FrameDesc::cap_offset`];
    /// `services/memmgr/docs/memory-pool.md` § Superpage windows).
    pub window: u32,
}

/// [`FrameDesc::window`] of a frame on a cap of its own.
pub const OWN_CAP: u32 = u32::MAX;

impl FrameDesc
{
    /// The frame of no run: no cap, no pages, no region id, no charge node.
    pub const EMPTY: Self = Self {
        cap_slot: 0,
        page_count: 0,
        phys_base: 0,
        va: 0,
        region_id: NO_REGION_ID,
        charge: NODE_NULL,
        window: OWN_CAP,
    };

    /// Whether the frame lies on its superpage window's run.
    #[must_use]
    pub const fn in_window(&self) -> bool
    {
        self.window != OWN_CAP
    }

    /// The offset in pages of the frame's first page in its cap: `0` for a
    /// frame on a cap of its own. A frame on its window's run `W` backs one
    /// whole chunk of a window at a [`crate::SUPERPAGE_BYTES`]-aligned
    /// address, and `W` lies at an aligned physical address, so its offset
    /// in `W` is its address's in the window.
    #[must_use]
    pub fn cap_offset(&self) -> u64
    {
        if self.in_window()
        {
            (self.va % crate::SUPERPAGE_BYTES) / crate::PAGE_SIZE
        }
        else
        {
            0
        }
    }

    /// The slot of the record of the superpage window whose run the frame
    /// lies on ([`FrameDesc::window`]); `None` for a frame on a cap of its
    /// own.
    #[must_use]
    pub fn window_record(&self) -> Option<NodeIdx>
    {
        self.in_window().then_some(NodeIdx::from(self.window))
    }
}

impl Default for FrameDesc
{
    fn default() -> Self
    {
        Self::EMPTY
    }
}

/// [`FrameDesc::region_id`] of a frame no release names. No grant takes it:
/// a record's ids start at 1.
pub const NO_REGION_ID: u64 = 0;

/// One tracked process: its badge, the head of its frame list, the root of its
/// region tree, the slot of the caps memmgr holds for it, and the budget node
/// its frames are charged to. The frame list holds every frame memmgr accounts to the
/// process outside its demand regions (grants, page-table donations, a
/// bootstrap arena); a run backing a demand region lives in that region's
/// chunk table. The record's own slot `next` link chains it in its
/// [`crate::ProcessIndex`] bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessRecord
{
    pub badge: u64,
    pub frame_head: NodeIdx,
    /// The root of the record's region tree ([`RegionNode`]), [`NODE_NULL`]
    /// for none.
    pub region_root: NodeIdx,
    /// The [`Node::Caps`] slot made with the record and freed with it, whose
    /// `next` link is the root of the record's grant tree ([`GrantLink`]),
    /// [`NODE_NULL`] for none, and holds nothing else.
    pub caps: NodeIdx,
    /// The region id the record's next grant takes, a per-process sequence
    /// from 1, so an id names one grant of this process for the record's
    /// life and reveals nothing the process does not already know; and the
    /// record's no-lend and dying marks ([`RegionIds`]).
    pub region_ids: RegionIds,
    /// The [`BudgetNode`] every frame of the process is charged to, which
    /// counts the record as one of its references.
    pub budget: NodeIdx,
}

/// A record's region-id sequence, its count of grants being zeroed, its
/// no-lend mark and its dying mark, in one word so the record stays within
/// the slot size: the low 48 bits hold the id the record's next grant takes;
/// bits 48 to 61 the count of its grants whose runs are out of the pool and on
/// no frame list while their zero runs ([`crate::Ledger::charge_in_flight`]),
/// which keeps the record through its teardown until each has ended
/// ([`crate::Ledger::teardown`]); bit 63 the no-lend mark, set when the
/// process declared itself undebuggable, after which no eviction lends a
/// chunk of it ([`crate::Ledger::mark_no_lend`]); and bit 62 the dying mark,
/// set when its teardown begins, after which no lookup but the teardown's
/// finds the record ([`crate::Ledger::begin_teardown`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionIds(u64);

impl RegionIds
{
    /// The no-lend mark's bit.
    const NO_LEND: u64 = 1 << 63;

    /// The dying mark's bit.
    const DYING: u64 = 1 << 62;

    /// The lowest bit of the count of grants being zeroed.
    const ZEROING_SHIFT: u32 = 48;

    /// The bits of the sequence.
    const SEQUENCE: u64 = (1 << Self::ZEROING_SHIFT) - 1;

    /// The most grants of one record whose zero runs at once: the count's 14
    /// bits, below the dying mark.
    pub const ZEROING_MAX: u64 = (Self::DYING >> Self::ZEROING_SHIFT) - 1;

    /// A new record's: its first grant takes id 1, no grant of it is being
    /// zeroed, and it is not marked.
    pub const FIRST: Self = Self(1);

    /// A spent sequence, not marked: its next grant is refused.
    pub const SPENT: Self = Self(Self::SEQUENCE);

    /// The id the record's next grant takes.
    #[must_use]
    pub const fn next(self) -> u64
    {
        self.0 & Self::SEQUENCE
    }

    /// The sequence past one grant, its count and marks kept; `None` when it
    /// is spent, the next id leaving the sequence's bits.
    #[must_use]
    pub const fn advanced(self) -> Option<Self>
    {
        match self.next().checked_add(1)
        {
            Some(id) if id <= Self::SEQUENCE => Some(Self((self.0 & !Self::SEQUENCE) | id)),
            _ => None,
        }
    }

    /// How many grants of the record are being zeroed.
    #[must_use]
    pub const fn zeroing(self) -> u64
    {
        (self.0 >> Self::ZEROING_SHIFT) & Self::ZEROING_MAX
    }

    /// The same, with one more grant being zeroed; `None` at
    /// [`Self::ZEROING_MAX`].
    #[must_use]
    pub const fn zero_begun(self) -> Option<Self>
    {
        if self.zeroing() < Self::ZEROING_MAX
        {
            // Below `ZEROING_MAX`, the count's increment stays in its bits.
            Some(Self(self.0.wrapping_add(1 << Self::ZEROING_SHIFT)))
        }
        else
        {
            None
        }
    }

    /// The same, with one grant fewer being zeroed; unchanged with none.
    #[must_use]
    pub const fn zero_ended(self) -> Self
    {
        if self.zeroing() > 0
        {
            // Above zero, the count's decrement stays in its bits.
            Self(self.0.wrapping_sub(1 << Self::ZEROING_SHIFT))
        }
        else
        {
            self
        }
    }

    /// Whether the record is marked no-lend.
    #[must_use]
    pub const fn no_lend(self) -> bool
    {
        self.0 & Self::NO_LEND != 0
    }

    /// The same sequence, marked no-lend.
    #[must_use]
    pub const fn marked(self) -> Self
    {
        Self(self.0 | Self::NO_LEND)
    }

    /// Whether the record's teardown has begun.
    #[must_use]
    pub const fn dying(self) -> bool
    {
        self.0 & Self::DYING != 0
    }

    /// The same sequence, marked dying.
    #[must_use]
    pub const fn doomed(self) -> Self
    {
        Self(self.0 | Self::DYING)
    }
}

/// The caps memmgr holds for one process, in a slot of their own beside its
/// [`ProcessRecord`], so the record stays within the slot size. A handle of
/// `0` is no cap. The slot's `next` link is the root of the record's grant
/// tree ([`GrantLink`]) and nothing else, so the slot is rewritten only
/// through [`Arena::set_node`], which keeps the link, never written whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessCaps
{
    /// Delegated child `AddressSpace` cap, or `0` when not demand-paged.
    pub aspace: u64,
    /// The Notification cap `REGISTER_PRESSURE` gave, or `0` for none.
    pub pressure: u64,
    /// The bits a change of pressure level, and an opening of the draw room,
    /// send on [`ProcessCaps::pressure`].
    pub pressure_bits: PressureBits,
    /// The first [`Node::Owned`] link of the list of the handle states the
    /// process owns, each naming a [`Node::Handle`] or a [`Node::Object`],
    /// linked both ways ([`OwnedLink`]); [`NODE_NULL`] for none. Each goes
    /// with the record ([`crate::Ledger::teardown`]).
    pub handles: NodeIdx,
    /// The first [`Node::Limit`] slot of the limit registrations the process
    /// made, and of its donation-end registration (a [`LimitReg`] on no
    /// handle state: [`crate::Ledger::set_donation_end`]), which is the
    /// list's head when the process has one, chained through
    /// [`LimitReg::by_next`] and [`LimitReg::by_prev`]; [`NODE_NULL`] for
    /// none.
    /// Each registration goes with the record
    /// ([`crate::Ledger::teardown`]).
    pub limits: NodeIdx,
    /// Pages of the process's evicted demand chunks (compressed, writing or
    /// on disk), which its budget node stays charged for
    /// ([`crate::Ledger::finish_evict`]).
    pub swapped: u64,
}

/// The handle state of one budget node: the badge its node handles carry,
/// the node it names, the process that owns it, and the limit-event
/// registration. A slot of its own, named by the handle link of the budget
/// node's reclaim state ([`crate::budget::Reclaim`]) and chained in its
/// [`crate::ProcessIndex`] bucket by its own; it holds one reference on its node, so a node with handle state is freed only
/// once that state is dropped ([`crate::Ledger::drop_handle`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeHandle
{
    /// The badge every handle to the node carries, the key the index finds
    /// the state by.
    pub key: u64,
    /// The [`BudgetNode`] slot the handles name; [`NODE_NULL`] once the
    /// state is dropped and waits for its holders' donation-end sends
    /// ([`crate::Ledger::drop_handle`]).
    pub node: NodeIdx,
    /// The badge of the process whose record owns the state: the process of
    /// the node itself, or for a sub-node the owner of the node it was made
    /// under. The state goes when that record does.
    pub owner: u64,
    /// The [`Node::Limit`] slot of the limit-event registration, or
    /// [`NODE_NULL`] for none.
    pub limit: NodeIdx,
    /// While the state stands, its [`Node::Owned`] link on the owner's list
    /// ([`ProcessCaps::handles`]); once it is dropped with holders, the next
    /// dropped state waiting for its holders' sends
    /// ([`crate::Ledger::retire_released`]).
    pub owned: NodeIdx,
    /// The root [`Node::Holder`] slot of the tree of the processes holding
    /// grants charged to the node, by badge ([`HolderLink`]); [`NODE_NULL`]
    /// for none. The links go with the state, each once its holder is sent
    /// its donation-end Notification ([`crate::Ledger::retire_released`]).
    pub holders: NodeIdx,
}

/// One node handle state or memory object on its owner's list of handle
/// states ([`ProcessCaps::handles`]): a slot of its own, made with the state
/// and freed when the state leaves the list, naming the state and the link
/// before it, the link after it being the slot's `next` link, so a state
/// leaves the list without a walk of it ([`NodeHandle::owned`],
/// [`MemObject::owned`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedLink
{
    /// The [`Node::Handle`] or [`Node::Object`] slot the link names.
    pub state: NodeIdx,
    /// The link before this one, [`NODE_NULL`] at the head of the list.
    pub prev: NodeIdx,
}

/// One process holding grants charged to a node through its handle state
/// ([`crate::Ledger::push_grant`]): a slot of its own, a node of the state's
/// holder tree ([`NodeHandle::holders`]), an AA tree keyed by the holder's
/// badge ([`crate::aa`]) whose left child and level are here and whose right
/// child is the slot's `next` link, so a grant and a release find their
/// holder's link in O(log h) of the state's h holders. Made with the
/// process's first such grant and freed with its last, or after the state is
/// dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolderLink
{
    /// The memmgr badge of the holding process, the tree's key.
    pub badge: u64,
    /// The frames charged to the node the process holds.
    pub frames: u64,
    /// The left child, [`NODE_NULL`] for none.
    left: NodeIdx,
    /// The node's level in the tree.
    level: u64,
}

impl HolderLink
{
    /// A link for the process `badge` holding `frames` frames, in no tree
    /// yet.
    #[must_use]
    pub const fn new(badge: u64, frames: u64) -> Self
    {
        Self {
            badge,
            frames,
            left: NODE_NULL,
            level: 0,
        }
    }

    /// The same link, in the same place in its tree, holding `frames`.
    #[must_use]
    pub const fn with_frames(self, frames: u64) -> Self
    {
        Self { frames, ..self }
    }
}

impl AaNode for HolderLink
{
    fn of(node: &Node) -> Option<Self>
    {
        if let Node::Holder(h) = node
        {
            Some(*h)
        }
        else
        {
            None
        }
    }

    fn into_node(self) -> Node
    {
        Node::Holder(self)
    }

    fn key(&self) -> u64
    {
        self.badge
    }

    fn level(&self) -> u64
    {
        self.level
    }

    fn set_level(&mut self, level: u64)
    {
        self.level = level;
    }

    fn children(&self, next: NodeIdx) -> (NodeIdx, NodeIdx)
    {
        (self.left, next)
    }

    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, _next: NodeIdx) -> NodeIdx
    {
        self.left = left;
        right
    }
}

/// One process's node of the record tree, the ledger's index of its records
/// in badge order (`services/memmgr/docs/memory-pool.md` § Per-Process
/// Tracking): a slot of its own, made with the record and freed when its
/// teardown begins, holding the record's badge, the record's slot, and its left child and level
/// in the tree ([`crate::aa`]), its right child being the slot's `next` link.
/// The clock and the pressure pass walk the tree from a badge, so a record
/// that goes between two of their steps leaves no cursor dangling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadgeLink
{
    /// The badge of the process, the tree's key.
    badge: u64,
    /// The [`Node::Process`] slot of its record.
    record: NodeIdx,
    /// The left child, [`NODE_NULL`] for none.
    left: NodeIdx,
    /// The node's level in the tree.
    level: u64,
}

impl BadgeLink
{
    /// A link to the record in slot `record` of the process `badge`, in no
    /// tree yet.
    #[must_use]
    pub const fn new(badge: u64, record: NodeIdx) -> Self
    {
        Self {
            badge,
            record,
            left: NODE_NULL,
            level: 0,
        }
    }

    /// The badge of the process.
    #[must_use]
    pub const fn badge(&self) -> u64
    {
        self.badge
    }

    /// The slot of the process's record.
    #[must_use]
    pub const fn record(&self) -> NodeIdx
    {
        self.record
    }
}

impl AaNode for BadgeLink
{
    fn of(node: &Node) -> Option<Self>
    {
        if let Node::Badge(b) = node
        {
            Some(*b)
        }
        else
        {
            None
        }
    }

    fn into_node(self) -> Node
    {
        Node::Badge(self)
    }

    fn key(&self) -> u64
    {
        self.badge
    }

    fn level(&self) -> u64
    {
        self.level
    }

    fn set_level(&mut self, level: u64)
    {
        self.level = level;
    }

    fn children(&self, next: NodeIdx) -> (NodeIdx, NodeIdx)
    {
        (self.left, next)
    }

    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, _next: NodeIdx) -> NodeIdx
    {
        self.left = left;
        right
    }
}

/// One grant of a process: a slot of its own beside the grant's frame, a node
/// of the record's grant tree, an AA tree keyed by region id ([`crate::aa`])
/// whose root is the link of the record's [`Node::Caps`] slot, whose left child
/// and level are here and whose right child is the slot's `next` link, so
/// `RELEASE_MEMORY_CAPS` and `SEAL_OBJECT` find the frame in O(log g) of the
/// record's g grants, whatever other processes hold
/// (`services/memmgr/docs/memory-pool.md` § Per-Process Tracking). Made with
/// the grant and freed with it; a grant sealed into a memory object keeps its
/// link in the sealer's tree, marked, until the object retires or the sealer's
/// teardown frees it ([`crate::Ledger::seal_object`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantLink
{
    /// The grant's region id ([`FrameDesc::region_id`]), never
    /// [`NO_REGION_ID`], the tree's key: a record gives each id once.
    pub region_id: u64,
    /// The [`Node::Frame`] slot that holds the grant: on the owner's frame
    /// list, or, while `sealed`, on the runs of the memory object the owner
    /// sealed it into ([`MemObject::runs`]).
    pub frame: NodeIdx,
    /// Whether the grant is sealed into a memory object: no lookup of a grant
    /// finds it, and an undone seal clears the mark
    /// ([`crate::Ledger::unseal_object`]).
    pub sealed: bool,
    /// The revoke the grant owes at its holder's death ([`Revoke`]).
    pub revoke: Revoke,
    /// The left child, [`NODE_NULL`] for none.
    left: NodeIdx,
    /// The node's level in the tree.
    level: u64,
}

impl GrantLink
{
    /// An unsealed link to the grant `region_id` in the frame slot `frame`,
    /// owing `revoke` at its holder's death, in no tree yet.
    #[must_use]
    pub const fn new(region_id: u64, frame: NodeIdx, revoke: Revoke) -> Self
    {
        Self {
            region_id,
            frame,
            sealed: false,
            revoke,
            left: NODE_NULL,
            level: 0,
        }
    }
}

/// The revoke a grant owes at its holder's death ([`GrantLink::revoke`];
/// `services/memmgr/docs/memory-pool.md` § Reclamation). A grant charged
/// through a charge-only node handle is a page its holder took on the node
/// owner's behalf and may have lent on: the derivations of its cap, every copy
/// the holder handed out, are revoked before its holder's teardown takes it
/// back ([`crate::Ledger::begin_revokes`]), and the teardown takes back no
/// frame whose grant still owes one or is being revoked
/// ([`crate::Ledger::teardown`]). Every other grant owes none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoke
{
    /// No revoke: a grant on the holder's own account, or charged through a
    /// full node handle.
    None,
    /// A revoke owed at the holder's death that has not ended.
    Owed,
    /// A call of the owed revoke is being made, with no lock held, by the
    /// `PROCESS_DIED` call that marked it so ([`crate::Ledger::begin_revokes`]):
    /// no other call makes one or takes the grant back meanwhile. The revoke
    /// is owed again when that call did not end it
    /// ([`crate::Ledger::revoked`]).
    Revoking,
    /// The owed revoke has ended, or the kernel refused it.
    Done,
}

impl AaNode for GrantLink
{
    fn of(node: &Node) -> Option<Self>
    {
        if let Node::Grant(g) = node
        {
            Some(*g)
        }
        else
        {
            None
        }
    }

    fn into_node(self) -> Node
    {
        Node::Grant(self)
    }

    fn key(&self) -> u64
    {
        self.region_id
    }

    fn level(&self) -> u64
    {
        self.level
    }

    fn set_level(&mut self, level: u64)
    {
        self.level = level;
    }

    fn children(&self, next: NodeIdx) -> (NodeIdx, NodeIdx)
    {
        (self.left, next)
    }

    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, _next: NodeIdx) -> NodeIdx
    {
        self.left = left;
        right
    }
}

/// A limit-event registration on one handle state: the Notification and bits
/// a limit event is sent with, and the process that made it, with which it
/// goes. A slot of its own, named by [`NodeHandle::limit`] and chained both
/// ways on its registrant's [`ProcessCaps::limits`] list, so it is unlinked
/// without a walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitReg
{
    /// The Notification cap a limit event is sent on.
    pub cap: u64,
    /// The bits a limit event sends on [`LimitReg::cap`].
    pub bits: u64,
    /// The [`Node::Handle`] slot the registration is on, or [`NODE_NULL`]
    /// for a donation-end registration
    /// ([`crate::Ledger::set_donation_end`]).
    pub handle: NodeIdx,
    /// The record slot of the process that made the registration.
    pub by: NodeIdx,
    /// The next registration of the same process ([`ProcessCaps::limits`]).
    pub by_next: NodeIdx,
    /// The registration before this one on the same process's list,
    /// [`NODE_NULL`] at its head.
    pub by_prev: NodeIdx,
}

/// A run taken back from a process, or donated, and parked on the
/// [`crate::DeferredList`] until no other process can reach it. A run taken
/// back stays charged to the budget node it was charged to while the process
/// held it; a donated run was never charged, and its `budget` is
/// [`NODE_NULL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredRun
{
    pub run: FreeRun,
    pub budget: NodeIdx,
}

/// One registered demand region, a node of its process's region tree
/// ([`crate::aa`], keyed by base address; [`ProcessRecord::region_root`]): the
/// region ([`RegionNode::region`]), the root of its chunk table
/// ([`crate::chunk`]), [`NODE_NULL`] while no chunk of it has an entry, for a
/// committed region the slot of its commitment, and its left child in the
/// tree, its right child being the slot's `next` link. The region's protection,
/// its eviction class, its isolation score and the node's level share one word,
/// so the node keeps the slot size with its tree links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionNode
{
    va_base: u64,
    len: u64,
    /// The region's `prot` in the bits of [`REGION_PROT_MASK`],
    /// [`REGION_NO_EVICT`] for [`Evict::Never`], [`REGION_UNREGISTERING`] and
    /// [`REGION_WINDOWED`] as their methods say, the region's isolation score
    /// in the bits of [`REGION_SCORE_MASK`], and the node's level in the region
    /// tree from [`REGION_LEVEL_SHIFT`].
    attrs: u64,
    pub table: NodeIdx,
    /// The [`Node::Commit`] slot made with a committed region and freed with
    /// it; [`NODE_NULL`] for an uncommitted region.
    pub commit: NodeIdx,
    left: NodeIdx,
}

/// The bits of a region node's attribute word that hold its protection: every
/// `MAP_*` bit a region takes lies in them.
const REGION_PROT_MASK: u64 = 0xFFFF_FFFF;

/// The bit of a region node's attribute word set for [`Evict::Never`].
const REGION_NO_EVICT: u64 = 1 << 32;

/// The bit of a region node's attribute word set once an `UNREGISTER_REGION`
/// call has cut its top and left the rest for the calls after it
/// ([`RegionNode::unregistering`]).
const REGION_UNREGISTERING: u64 = 1 << 33;

/// The bit of a region node's attribute word set once a superpage window has
/// opened in the region ([`RegionNode::windowed`]).
const REGION_WINDOWED: u64 = 1 << 34;

/// The bits of a region node's attribute word that hold the region's isolation
/// score ([`RegionNode::fault_score`]), at most [`SPARSE_SCORE`].
const REGION_SCORE_MASK: u64 = 0xF << REGION_SCORE_SHIFT;

/// The bit of a region node's attribute word at which its isolation score
/// starts.
const REGION_SCORE_SHIFT: u32 = 40;

/// The bit of a region node's attribute word at which its level in the region
/// tree starts: a level is at most 65, for the at most `2^64` nodes a tree can
/// hold, which the 8 bits above fit.
const REGION_LEVEL_SHIFT: u32 = 56;

// Every protection bit a region takes, the eviction bit, the unregistering
// bit, the windowed bit and the score's bits lie below the level, each apart
// from the others, and the score's bits hold every score.
const _: () = assert!(
    (MAP_READ | MAP_WRITABLE | MAP_EXECUTABLE) & !REGION_PROT_MASK == 0
        && REGION_NO_EVICT & REGION_PROT_MASK == 0
        && REGION_UNREGISTERING & (REGION_PROT_MASK | REGION_NO_EVICT) == 0
        && REGION_WINDOWED & (REGION_PROT_MASK | REGION_NO_EVICT | REGION_UNREGISTERING) == 0
        && REGION_SCORE_MASK
            & (REGION_PROT_MASK | REGION_NO_EVICT | REGION_UNREGISTERING | REGION_WINDOWED)
            == 0
        && REGION_NO_EVICT < 1 << REGION_LEVEL_SHIFT
        && REGION_UNREGISTERING < 1 << REGION_LEVEL_SHIFT
        && REGION_WINDOWED < 1 << REGION_LEVEL_SHIFT
        && REGION_SCORE_MASK < 1 << REGION_LEVEL_SHIFT
        && REGION_SCORE_MASK >> REGION_SCORE_SHIFT == 0xF
        && SPARSE_SCORE <= 0xF
);

impl RegionNode
{
    /// A node of `region` with chunk-table root `table` and commitment slot
    /// `commit`, in no tree.
    #[must_use]
    pub const fn new(region: DemandRegion, table: NodeIdx, commit: NodeIdx) -> Self
    {
        let mut node = Self {
            va_base: 0,
            len: 0,
            attrs: 0,
            table,
            commit,
            left: NODE_NULL,
        };
        node.set_region(region);
        node
    }

    /// The region.
    #[must_use]
    pub const fn region(&self) -> DemandRegion
    {
        DemandRegion {
            va_base: self.va_base,
            len: self.len,
            prot: self.attrs & REGION_PROT_MASK,
            evict: if self.attrs & REGION_NO_EVICT == 0
            {
                Evict::Allowed
            }
            else
            {
                Evict::Never
            },
        }
    }

    /// Set the region's length, keeping its base, which is its key in the
    /// region tree.
    pub const fn set_len(&mut self, len: u64)
    {
        self.len = len;
    }

    /// Whether an `UNREGISTER_REGION` call has cut the region's top and left
    /// the rest for the calls after it: the region then takes only those calls
    /// and faults, and no resize or discard
    /// (services/memmgr/docs/ipc-interface.md § Label 9).
    #[must_use]
    pub const fn unregistering(&self) -> bool
    {
        self.attrs & REGION_UNREGISTERING != 0
    }

    /// Mark the region as one an `UNREGISTER_REGION` call has begun to cut
    /// ([`Self::unregistering`]).
    pub const fn mark_unregistering(&mut self)
    {
        self.attrs |= REGION_UNREGISTERING;
    }

    /// Whether a superpage window has opened in the region at any time
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows): a region
    /// where none has holds no reserved chunk, so a fault's retry there reads
    /// no chunk entry again to learn whether its chunk is reserved. The bit is never
    /// cleared, and every writer of the node writes it whole from a copy read
    /// in the same hold of the ledger lock ([`Self::fault_score`]), so it
    /// holds for as long as the node does.
    #[must_use]
    pub const fn windowed(&self) -> bool
    {
        self.attrs & REGION_WINDOWED != 0
    }

    /// Mark the region as one a superpage window has opened in
    /// ([`Self::windowed`]).
    pub const fn mark_windowed(&mut self)
    {
        self.attrs |= REGION_WINDOWED;
    }

    /// The region's isolation score: the demand faults with no backed
    /// neighbour that came in a row, up to [`SPARSE_SCORE`]
    /// ([`crate::window::fault_span`]). Every writer of the node writes it
    /// whole, from a copy read in the same hold of the ledger lock, so the
    /// score a fault's window writes is kept by every other write
    /// (`services/memmgr/docs/memory-pool.md` § Concurrency).
    #[must_use]
    pub fn fault_score(&self) -> u8
    {
        // The mask keeps 4 bits, which a `u8` holds.
        u8::try_from((self.attrs & REGION_SCORE_MASK).wrapping_shr(REGION_SCORE_SHIFT))
            .unwrap_or(SPARSE_SCORE)
    }

    /// Set the region's isolation score, at most [`SPARSE_SCORE`].
    pub fn set_fault_score(&mut self, score: u8)
    {
        self.attrs = (self.attrs & !REGION_SCORE_MASK)
            | u64::from(score.min(SPARSE_SCORE)).wrapping_shl(REGION_SCORE_SHIFT);
    }

    /// Set the region, before the node is in a tree.
    const fn set_region(&mut self, region: DemandRegion)
    {
        debug_assert!(region.prot & !REGION_PROT_MASK == 0);
        let evict = match region.evict
        {
            Evict::Allowed => 0,
            Evict::Never => REGION_NO_EVICT,
        };
        self.va_base = region.va_base;
        self.len = region.len;
        self.attrs = (region.prot & REGION_PROT_MASK)
            | evict
            | (self.attrs & !(REGION_PROT_MASK | REGION_NO_EVICT));
    }
}

impl AaNode for RegionNode
{
    fn of(node: &Node) -> Option<Self>
    {
        if let Node::Region(r) = node
        {
            Some(*r)
        }
        else
        {
            None
        }
    }

    fn into_node(self) -> Node
    {
        Node::Region(self)
    }

    fn key(&self) -> u64
    {
        self.va_base
    }

    fn level(&self) -> u64
    {
        self.attrs.wrapping_shr(REGION_LEVEL_SHIFT)
    }

    fn set_level(&mut self, level: u64)
    {
        let below = (1u64 << REGION_LEVEL_SHIFT).wrapping_sub(1);
        self.attrs = (self.attrs & below) | level.wrapping_shl(REGION_LEVEL_SHIFT);
    }

    fn children(&self, next: NodeIdx) -> (NodeIdx, NodeIdx)
    {
        (self.left, next)
    }

    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, _next: NodeIdx) -> NodeIdx
    {
        self.left = left;
        right
    }
}

/// The state of a committed region's commitment ([`crate::commit`]): what
/// is left of its page-table reservation and of its metadata bound, the
/// largest length it has had, and, for an attachment, the object it maps. In
/// a slot of its own beside the region's [`RegionNode`], so the region node
/// stays within the slot size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment
{
    /// The pages of the page-table reservation its faults' donations have not
    /// drawn.
    pub pt_left: u64,
    /// The pages of its metadata bound the arena's growth for its faults has
    /// not drawn from the pool ([`crate::commit::meta_bound`]).
    pub meta_left: u64,
    /// The largest length in bytes the region has had. A cut keeps the page
    /// tables of the pages it cuts, so the reservation is that of this length
    /// ([`crate::commit::regrow_need`]).
    pub high_len: u64,
    /// The memory object the region attaches, or `None` for a committed
    /// region of the process's own memory.
    pub source: Option<Attachment>,
}

/// The zero-object attachment pages one zero frame backs at most. Each page
/// maps its zero frame at most once, so the kernel's per-frame mapping count,
/// which saturates at 2^31 - 1 and refuses the map there, stays about half
/// that ceiling at most, and no process can make another's read of the zero object
/// fail. A larger zero region is attached in several attachments.
pub const ZERO_FRAME_SPAN: u64 = 1 << 30;

/// The regions that may attach one memory object at once. Each maps an object
/// frame at most once, and memmgr maps none itself ([`MemObject::runs`]), so
/// the kernel's per-frame mapping count of an object frame stays below its
/// ceiling, 2^31 - 1, and no attacher can make another's read fail.
pub const OBJECT_MAX_ATTACHMENTS: u32 = 1 << 30;

/// A zero frame (`services/memmgr/docs/memory-pool.md` § Memory objects,
/// Mapping bound): one zeroed page that every untouched page of the
/// zero-object attachments it backs maps read-only, charged to no budget node.
/// memmgr takes one whenever no zero frame's span takes a new attachment's
/// pages, and keeps it for its life unless the request that took it is
/// refused, when it gives the page back (`Ledger::remove_zero_frame`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroFrame
{
    /// memmgr's cap of the page.
    pub cap_slot: u64,
    pub phys_base: u64,
    /// The pages of the attachments it backs, at most [`ZERO_FRAME_SPAN`].
    pub span: u64,
}

/// How a region attaches a memory object
/// (`services/memmgr/docs/memory-pool.md` § Memory objects): the object, the
/// object page the region's first page shows, and whether the region shares
/// the object's pages or takes its own copy of each page it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attachment
{
    /// The [`Node::Object`] slot, or for the zero object the
    /// [`Node::ZeroFrame`] slot of the zero frame its pages map.
    pub object: NodeIdx,
    /// The object page at the region's base; 0 for the zero object.
    pub first_page: u64,
    pub share: Share,
}

/// Whether an attachment shares its object's pages or copies each it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share
{
    /// Read-only: every page maps the object's own frame, never copied.
    Shared,
    /// A write gives the region its own copy of the page; the region is
    /// charged and promised its whole length, as a committed region is.
    Private,
}

/// An immutable memory object (`services/memmgr/docs/memory-pool.md`
/// § Memory objects): the frames a process sealed, in object page order, and
/// its handle state. It is its own handle state: while `live`, the index
/// files it by `key`, the badge its handles carry, and it is chained on the
/// owner's list of handle states ([`ProcessCaps::handles`]). Its frames stay
/// charged to the budget node they were charged to when sealed. It lives
/// while it is live or attached; once it is neither it waits, chained through
/// `owned`, for the retire step, which retires its frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemObject
{
    /// The badge every handle to the object carries.
    pub key: u64,
    /// The badge of the process that sealed it, whose record owns its handle
    /// state.
    pub owner: u64,
    /// While it is live, its [`Node::Owned`] link on the owner's list
    /// ([`ProcessCaps::handles`]); once nothing names it, the next object
    /// waiting to retire.
    pub owned: NodeIdx,
    /// The first [`Node::Frame`] slot of its frames, chained through the
    /// slot `next` link in object page order. memmgr maps no object frame
    /// itself, so each frame keeps its grant's `va`, the caller-owned-mapping
    /// marker: the kernel copies a page from the frame's `cap_slot`
    /// (`services/memmgr/docs/memory-pool.md` § Memory objects, Copies).
    pub runs: NodeIdx,
    /// The [`BudgetNode`] its frames are charged to.
    pub budget: NodeIdx,
    /// The regions that attach it.
    pub attached: u32,
    /// Whether its handle state stands: neither released nor gone with its
    /// owner.
    pub live: bool,
    /// Whether it carries the checkpoint mark: procmgr's complete capture of
    /// a process at its quiesce point, sealed on an account memmgr verified
    /// (`services/memmgr/docs/memory-pool.md` § Memory objects, Checkpoint
    /// mark). Set once, for the object's life.
    pub checkpoint: bool,
}

// Hard size budget: a region node and a commitment share the arena slot with
// every other payload, and `SLOTS_PER_PAGE` is sized for the largest of them,
// a [`ProcessRecord`].
const _: () = assert!(size_of::<RegionNode>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<Commitment>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<NodeHandle>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<LimitReg>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<ProcessCaps>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<DiskNode>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<MemObject>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<ZeroFrame>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<Reclaim>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<FrameDesc>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<HolderLink>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<OwnedLink>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<GrantLink>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<BadgeLink>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<PooledRun>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<CacheNode>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<BudgetCells>() <= size_of::<ProcessRecord>());
const _: () = assert!(size_of::<ReserveNode>() <= size_of::<ProcessRecord>());

/// A receive thread's cache of free demand-chunk runs
/// (`services/memmgr/docs/memory-pool.md` § Per-CPU caches): its runs, each
/// a [`Node::Run`] slot of exactly `DEMAND_CHUNK_PAGES` pages, chained
/// through their slots' `next` links in ascending physical order. The cache
/// nodes are chained through their own slots' `next` links from the free pool
/// ([`crate::FreePool`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheNode
{
    /// The first run, the lowest physical base; [`NODE_NULL`] when empty.
    pub runs: NodeIdx,
    /// Runs on the cache.
    pub count: u32,
}

/// A superpage window open on one aligned run, `W`
/// (`services/memmgr/docs/memory-pool.md` § Superpage windows): its region,
/// its first chunk, `W`'s cap and physical base, and which of its chunks no
/// frame record holds on `W`. The record lives exactly as long as `W` is
/// memmgr's: from the fault that opens the window until `W` goes back to the
/// pool whole or a demotion splits every chunk off it
/// ([`crate::Ledger::demote_window`]). A reserved chunk's entry
/// ([`crate::chunk::ChunkState::Reserved`]) names this slot, and so does
/// the frame record of a chunk held on `W` ([`FrameDesc::window`]). A
/// record with a chunk reserved in `W` is chained
/// through its own slot's `next` link from the free pool
/// ([`crate::FreePool`]), oldest first, `prev` linking back, so a release
/// reaches it and unlinks it in one step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveNode
{
    /// The region slot of the window.
    pub reg: NodeIdx,
    /// The index in its region of the window's first chunk.
    pub first: u64,
    /// The cap of `W`.
    pub cap_slot: u64,
    /// The physical base of `W`, a multiple of [`crate::SUPERPAGE_BYTES`].
    pub phys_base: u64,
    /// The window's reserved chunks ([`crate::chunk::ChunkState::Reserved`]),
    /// bit `i` for its chunk `i`, whose parts of `W` no frame record holds:
    /// their pages are the window's in the pool's reserved pages.
    pub free: u32,
    /// The number of chunks whose parts of `W` a frame record holds
    /// ([`FrameDesc::window`]). A chunk of the window that `W` covers,
    /// neither reserved nor held, is a part no owner holds, which goes back
    /// to the pool with `W` or at its window's demotion.
    pub held: u8,
    /// The chunks of the window, from its first, that `W` still covers:
    /// [`crate::SUPERPAGE_CHUNKS`] until a demotion splits the chunks above
    /// off ([`crate::Ledger::demote_window`]).
    pub span: u8,
    /// The record is on the pool's chain, which holds the records of windows
    /// with a reserved chunk. A record whose last reserved chunk a shared
    /// fault took stays on it until an exclusive hold prunes it
    /// ([`crate::FreePool::prune_filled`]).
    pub chained: bool,
    /// The record before this one on the chain; [`NODE_NULL`] for the first
    /// and for a record off the chain.
    pub prev: NodeIdx,
}

/// Where a write stands ([`DiskNode`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskState
{
    /// `SWAP_TAKE` handed the chunk's sealed bytes to the swap service, whose
    /// write to the slot is in flight; the chunk's entry keeps its store runs,
    /// or a raw chunk's runs.
    Writing,
    /// The swap service wrote the slot: the chunk's bytes are on disk only.
    OnDisk,
    /// The chunk was restored or torn down while its write was in flight. The
    /// slot stays taken until the swap service ends the write
    /// (`SWAP_DONE`), so the write cannot land in a slot another chunk took.
    Cancelled,
}

/// One chunk the swap service holds, or is writing, in a swap slot
/// (`services/memmgr/docs/memory-pool.md` § Disk tier): the chunk, the nonce
/// its bytes were sealed under, the slot and its byte count. The chunk's
/// entry names this slot; the slot map names it by its swap slot ([`crate::disk::SwapSlots`]). The chunk fields are stale once
/// it is [`DiskState::Cancelled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskNode
{
    /// The record slot of the chunk's process.
    pub rec: NodeIdx,
    /// The region slot of the chunk.
    pub reg: NodeIdx,
    /// The chunk's base address.
    pub page_base: u64,
    /// The per-boot nonce counter the chunk's bytes were sealed under, used
    /// for no other seal.
    pub nonce: u64,
    /// The swap slot.
    pub slot: u32,
    /// Bytes the slot holds, 1 to a slot's: a compressed chunk's sealed stream
    /// and its tag, or a raw chunk's sealed pages.
    pub len: u32,
    pub state: DiskState,
    /// The code a restore of the chunk on disk was declined with for want of
    /// memory, left for the chunk's next fault
    /// ([`crate::Ledger::take_decline`]); `None` with none left.
    pub declined: Option<NonZeroU16>,
}

/// The payload of one arena slot.
///
/// Its primitive representation fixes its layout: the tag is the word at
/// offset 0, and a variant's payload follows it at the payload's alignment,
/// so [`Arena`] reaches the counters of a [`Node::Cells`] slot at a fixed
/// offset ([`CELLS_OFFSET`]) without reading the slot whole. The tag is a
/// full word, not a byte, so that every byte after it is word-aligned and a
/// slot is copied by whole words: after a one-byte tag the compiler copies
/// the rest as bytes, which riscv64, without unaligned access, moves one at
/// a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Node
{
    Free,
    /// A run on a list of runs: a demand chunk's, a compressed chunk's store
    /// runs, or one on its way into the free pool.
    Run(FreeRun),
    /// A run on the free pool, filed by physical base and by size
    /// ([`crate::FreePool`]).
    Pooled(PooledRun),
    Deferred(DeferredRun),
    Budget(BudgetNode),
    Region(RegionNode),
    Frame(FrameDesc),
    Process(ProcessRecord),
    /// The caps of the process whose record names this slot.
    Caps(ProcessCaps),
    /// The commitment of the committed region whose node names this slot.
    Commit(Commitment),
    /// The handle state of the budget node whose reclaim state's handle link
    /// names this slot ([`crate::budget::Reclaim::handle`]).
    Handle(NodeHandle),
    /// The limit-event registration the handle state that names this slot
    /// carries.
    Limit(LimitReg),
    /// A directory node of a chunk table: its children, [`NODE_NULL`] where
    /// no chunk below the child has an entry.
    ChunkDir([NodeIdx; DIR_FANOUT]),
    /// A leaf of a chunk table: one chunk's entry.
    Chunk(ChunkEntry),
    /// A chunk the swap service holds or is writing in a swap slot.
    Disk(DiskNode),
    /// An immutable memory object.
    Object(MemObject),
    /// A zero frame, on the ledger's list of them.
    ZeroFrame(ZeroFrame),
    /// The reclaim state of the budget node whose slot names this slot.
    Reclaim(Reclaim),
    /// A process holding grants charged to the node of the handle state
    /// whose holder tree this slot is a node of.
    Holder(HolderLink),
    /// The link of one grant in its record's grant tree.
    Grant(GrantLink),
    /// A receive thread's cache of free demand-chunk runs.
    Cache(CacheNode),
    /// A superpage window whose chunks are reserved.
    Reserve(ReserveNode),
    /// A process's node of the record tree.
    Badge(BadgeLink),
    /// A node handle state's or memory object's link on its owner's list of
    /// handle states.
    Owned(OwnedLink),
    /// The counters of the budget node whose [`BudgetNode::cells`] names this
    /// slot, reached as atomics ([`Arena::count`]).
    Cells(BudgetCells) = CELLS_TAG,
}

/// The tag of [`Node::Cells`]: the word at offset 0 of a slot that holds one.
const CELLS_TAG: u64 = 0xCE;

/// The offset in a slot of the payload of a [`Node::Cells`]: the node is the
/// slot's first field ([`Slot`] is `repr(C)`), and the payload of a
/// `repr(u64)` enum's variant follows its tag at the payload's alignment.
const CELLS_OFFSET: usize = core::mem::offset_of!(Slot, node)
    + size_of::<u64>().next_multiple_of(align_of::<BudgetCells>());

/// An arena slot: a payload plus the index of the next slot on whichever
/// list the slot is on (a free-run list, a per-process list, an index
/// bucket, or the arena free list). `repr(C)`, so the node is at offset 0
/// ([`CELLS_OFFSET`]).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Slot
{
    pub node: Node,
    pub next: NodeIdx,
}

/// Bytes per slot.
pub const SLOT_SIZE: usize = core::mem::size_of::<Slot>();

/// Slots per arena page. The page remainder is unused, so no slot straddles a
/// page and an index splits cleanly into (page, slot).
pub const SLOTS_PER_PAGE: u64 = PAGE_SIZE / SLOT_SIZE as u64;

/// What [`Arena::get`] returns for an index the arena never carved.
const VACANT: Slot = Slot {
    node: Node::Free,
    next: NODE_NULL,
};

/// The pages a slot holding `node` adds to [`Arena::frame_pages`]: a frame
/// record's, none for any other payload.
fn frame_pages_of(node: &Node) -> u64
{
    if let Node::Frame(f) = node
    {
        u64::from(f.page_count)
    }
    else
    {
        0
    }
}

/// Backing storage for arena slots.
///
/// # Safety
/// For every index below the slot count the owning [`Arena`] has carved,
/// [`SlotStore::slot_ptr`] MUST return null or a pointer to the storage that
/// [`SlotStore::read`] and [`SlotStore::write`] reach for that index,
/// aligned for [`Slot`] and valid for reads and writes through `&self`
/// until the store's next call that takes `&mut self` ([`SlotStore::write`],
/// [`SlotStore::replace`]), which may move the storage. [`Arena`]'s safe
/// counter accessors ([`Arena::count`], [`Arena::set_count`]) read and write
/// through it, never across such a call.
pub unsafe trait SlotStore
{
    /// Read the slot at `idx`.
    ///
    /// # Safety
    /// `idx` MUST lie below the slot count the owning [`Arena`] has carved,
    /// whose storage [`Arena::add_page`]'s contract made valid.
    unsafe fn read(&self, idx: NodeIdx) -> Slot;

    /// Write the slot at `idx`.
    ///
    /// # Safety
    /// As [`SlotStore::read`].
    unsafe fn write(&mut self, idx: NodeIdx, slot: Slot);

    /// Write the slot at `idx` and return the slot it held, finding the
    /// slot's storage once for both.
    ///
    /// # Safety
    /// As [`SlotStore::read`].
    unsafe fn replace(&mut self, idx: NodeIdx, slot: Slot) -> Slot;

    /// A pointer to the slot at `idx`, through which [`Arena`] reaches the
    /// counters of a [`Node::Cells`] slot as atomics, never reading or
    /// writing the slot whole; null when the store holds no storage for
    /// `idx`. What it points to is the trait's contract.
    ///
    /// # Safety
    /// As [`SlotStore::read`].
    unsafe fn slot_ptr(&self, idx: NodeIdx) -> *mut Slot;
}

/// The directory levels below the highest boundary a stream's window crosses
/// that [`SLOT_CACHE_MARK`] holds a directory for: every crossing in a region
/// of up to [`DIR_FANOUT`]^5 chunks (7776, 486 MiB), and every crossing but
/// one in each [`DIR_FANOUT`]^5 chunks of a larger region.
pub const SLOT_CACHE_LEVELS: u64 = SLOT_CACHE_LEVELS_LEN as u64;

/// [`SLOT_CACHE_LEVELS`], as a count of array entries.
const SLOT_CACHE_LEVELS_LEN: usize = 4;

/// The slots a receive thread's [`SlotCache`] holds at least after its
/// turn's tail (services/memmgr/docs/memory-pool.md § Metadata Arena): the
/// most a stream's window takes from it under the shared hold of G, in a
/// region of up to [`DIR_FANOUT`]^([`SLOT_CACHE_LEVELS`] + 1) chunks. The
/// window is [`WINDOW_CHUNKS`] chunks past a backed run, and the path of
/// each lacks its leaf; one past a boundary of the chunk table lacks, too,
/// one directory for each level up to the boundary's, the path of the chunk
/// before it sharing every node above. The window spans at most
/// [`DIR_FANOUT`] chunks (below), so it crosses one boundary at most:
/// [`WINDOW_CHUNKS`] leaves and [`SLOT_CACHE_LEVELS`] directories.
pub const SLOT_CACHE_MARK: u64 = (WINDOW_CHUNKS + SLOT_CACHE_LEVELS_LEN) as u64;

// Hard size budget: a window crosses at most one boundary of the chunk table
// only while it spans at most one directory's children.
const _: () = assert!(WINDOW_CHUNKS <= DIR_FANOUT);

/// The slots a [`SlotCache`] holds at most: twice [`SLOT_CACHE_MARK`], so a
/// refill takes at least the mark's worth of slots and serves several faults.
pub const SLOT_CACHE_SLOTS: u64 = SLOT_CACHE_LEN as u64;

/// [`SLOT_CACHE_SLOTS`], as the length of a [`SlotCache`]'s array.
const SLOT_CACHE_LEN: usize = 2 * (WINDOW_CHUNKS + SLOT_CACHE_LEVELS_LEN);

/// A receive thread's cache of free arena slots, for the records a demand
/// fault makes (services/memmgr/docs/memory-pool.md § Metadata Arena):
/// slots [`Arena::fill_cache`] took off the free list, which count as
/// allocated, each a [`Node::Free`] slot until [`Arena::take`] draws it. A
/// fixed array of indices, so finding a cached slot reads and writes no slot.
#[derive(Clone, Copy, Debug)]
pub struct SlotCache
{
    slots: [NodeIdx; SLOT_CACHE_LEN],
    len: u64,
}

impl SlotCache
{
    /// A cache holding no slot.
    pub const EMPTY: Self = Self {
        slots: [NODE_NULL; SLOT_CACHE_LEN],
        len: 0,
    };

    /// The slots it holds.
    #[must_use]
    pub const fn len(&self) -> u64
    {
        self.len
    }

    /// Whether it holds no slot.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// Hold `idx`; the caller checked there is room.
    fn push(&mut self, idx: NodeIdx)
    {
        if let Some(cell) = usize::try_from(self.len)
            .ok()
            .and_then(|i| self.slots.get_mut(i))
        {
            *cell = idx;
            self.len = self.len.saturating_add(1);
        }
    }

    /// The last slot it holds, given up.
    fn pop(&mut self) -> Option<NodeIdx>
    {
        let len = self.len.checked_sub(1)?;
        let idx = *self.slots.get(usize::try_from(len).ok()?)?;
        self.len = len;
        Some(idx)
    }
}

/// The slot allocator: a free list over every carved slot.
///
/// The last `reserve` free slots are held back from [`Arena::alloc`]; only
/// [`Arena::alloc_reserved`] takes them, so a caller can keep slots for a
/// path that must not fail while every other path sees the arena as full.
///
/// Every write of a whole slot goes through [`Arena::set`], which keeps the
/// pages of the frame records the arena holds ([`Arena::frame_pages`]); the
/// counters of a [`Node::Cells`] slot are written as atomics
/// ([`Arena::set_count`]) through `&mut self`, or by a holder of the arena
/// shared as the caller of `Arena::cell` contracts, so no write of a
/// counter overlaps a read of its slot whole. A holder of the arena shared
/// writes only the slots it owns ([`Arena::owned`]).
///
/// Holds no global state, so several arenas (one per pool shard) can coexist.
pub struct Arena<S>
{
    store: S,
    free_head: NodeIdx,
    free_count: u64,
    carved: u64,
    reserve: u64,
    /// The pages of every [`Node::Frame`] slot.
    frame_pages: AtomicU64,
}

impl<S: SlotStore> Arena<S>
{
    /// An arena with no carved slots over `store`.
    pub const fn new(store: S) -> Self
    {
        Self {
            store,
            free_head: NODE_NULL,
            free_count: 0,
            carved: 0,
            reserve: 0,
            frame_pages: AtomicU64::new(0),
        }
    }

    /// Hold back the last `reserve` free slots for [`Arena::alloc_reserved`].
    pub fn set_reserve(&mut self, reserve: u64)
    {
        self.reserve = reserve;
    }

    /// Free slots [`Arena::alloc`] may take: the free list less the reserve.
    #[must_use]
    pub const fn available(&self) -> u64
    {
        self.free_count.saturating_sub(self.reserve)
    }

    /// The backing store, for the layout queries its owner needs.
    pub const fn store(&self) -> &S
    {
        &self.store
    }

    /// Pages carved so far; the next [`Arena::add_page`] carves page
    /// `pages()`.
    #[must_use]
    pub const fn pages(&self) -> u64
    {
        self.carved / SLOTS_PER_PAGE
    }

    /// The pages of every [`Node::Frame`] slot: the frames the records of
    /// processes and memory objects hold. Kept by [`Arena::set`], so reading
    /// it walks nothing.
    #[must_use]
    pub fn frame_pages(&self) -> u64
    {
        self.frame_pages.load(Ordering::Relaxed)
    }

    /// Slots on the free list.
    #[must_use]
    pub const fn free_count(&self) -> u64
    {
        self.free_count
    }

    /// Carve the next page of slots (indices `[carved, carved +
    /// SLOTS_PER_PAGE)`) onto the free list.
    ///
    /// # Safety
    /// The store MUST accept [`SlotStore::read`], [`SlotStore::write`] and
    /// [`SlotStore::slot_ptr`] for every index in that range for the arena's
    /// life: in memmgr, page `pages()` of the arena window is mapped writable
    /// and nothing else uses it.
    pub unsafe fn add_page(&mut self)
    {
        let first = self.carved;
        for j in 0..SLOTS_PER_PAGE
        {
            // `j < SLOTS_PER_PAGE` and `first + SLOTS_PER_PAGE` is the carved count, so
            // neither sum nears `u64::MAX`.
            let next = if j.saturating_add(1) < SLOTS_PER_PAGE
            {
                first.saturating_add(j).saturating_add(1)
            }
            else
            {
                self.free_head
            };
            // SAFETY: the caller's contract covers `first + j`.
            unsafe {
                self.store.write(
                    first.saturating_add(j),
                    Slot {
                        node: Node::Free,
                        next,
                    },
                );
            }
        }
        self.free_head = first;
        self.carved = self.carved.saturating_add(SLOTS_PER_PAGE);
        self.free_count = self.free_count.saturating_add(SLOTS_PER_PAGE);
    }

    /// Take a free slot outside the reserve and fill it with `node` and
    /// `next`. `None` when only reserved slots (or none) are free; the owner
    /// grows the arena and retries.
    pub fn alloc(&mut self, node: Node, next: NodeIdx) -> Option<NodeIdx>
    {
        if self.available() == 0
        {
            return None;
        }
        self.alloc_reserved(node, next)
    }

    /// Take any free slot, the reserve included. `None` when the free list
    /// is empty.
    pub fn alloc_reserved(&mut self, node: Node, next: NodeIdx) -> Option<NodeIdx>
    {
        let idx = self.free_head;
        if idx == NODE_NULL
        {
            return None;
        }
        self.free_head = self.get(idx).next;
        // A non-null free head means the free list is non-empty, so `free_count` is above zero.
        self.free_count = self.free_count.saturating_sub(1);
        self.set(idx, Slot { node, next });
        Some(idx)
    }

    /// Return `idx` to the free list. An index the arena never carved is
    /// ignored.
    pub fn free(&mut self, idx: NodeIdx)
    {
        if idx >= self.carved
        {
            return;
        }
        self.set(
            idx,
            Slot {
                node: Node::Free,
                next: self.free_head,
            },
        );
        self.free_head = idx;
        // `idx` is below `carved`, so the free list holds fewer than `carved` slots.
        self.free_count = self.free_count.saturating_add(1);
    }

    /// Fill `cache` from the free list, outside the reserve, until it holds
    /// [`SLOT_CACHE_SLOTS`] slots or no slot outside the reserve is free.
    /// Each slot taken stays a [`Node::Free`] slot, off the free list, until
    /// [`Arena::take`] draws it. Returns the slots `cache` holds.
    pub fn fill_cache(&mut self, cache: &mut SlotCache) -> u64
    {
        while cache.len < SLOT_CACHE_SLOTS
        {
            let Some(idx) = self.alloc(Node::Free, NODE_NULL)
            else
            {
                break;
            };
            cache.push(idx);
        }
        cache.len
    }

    /// Take a slot for `node` and `next`: the last one `cache` holds, else a
    /// free one outside the reserve ([`Arena::alloc`]). `None` when neither
    /// has one.
    pub fn take(&mut self, cache: &mut SlotCache, node: Node, next: NodeIdx) -> Option<NodeIdx>
    {
        match cache.pop()
        {
            Some(idx) =>
            {
                self.set(idx, Slot { node, next });
                Some(idx)
            }
            None => self.alloc(node, next),
        }
    }

    /// Slots [`Arena::take`] may draw with `cache`: those it holds and those
    /// [`Arena::alloc`] may take.
    #[must_use]
    pub const fn available_with(&self, cache: &SlotCache) -> u64
    {
        self.available().saturating_add(cache.len)
    }

    /// The slot at `idx`. An index the arena never carved (a logic error)
    /// reads as a free slot with no successor, so list walks end there.
    #[must_use]
    pub fn get(&self, idx: NodeIdx) -> Slot
    {
        debug_assert!(idx < self.carved || idx == NODE_NULL);
        if idx >= self.carved
        {
            return VACANT;
        }
        // SAFETY: `idx < carved`, which `add_page`'s contract made valid.
        unsafe { self.store.read(idx) }
    }

    /// Overwrite the slot at `idx`, keeping [`Arena::frame_pages`]. An index
    /// the arena never carved is ignored.
    pub fn set(&mut self, idx: NodeIdx, slot: Slot)
    {
        debug_assert!(idx < self.carved);
        if idx >= self.carved
        {
            return;
        }
        let new = frame_pages_of(&slot.node);
        // SAFETY: `idx < carved`, which `add_page`'s contract made valid.
        let old = frame_pages_of(&unsafe { self.store.replace(idx, slot) }.node);
        // Every page counted is a frame record's, so the old record's pages
        // are in the count.
        let pages = self.frame_pages.get_mut();
        *pages = pages.saturating_sub(old).saturating_add(new);
    }

    /// Replace the `next` link of `idx`, keeping its payload.
    pub fn set_next(&mut self, idx: NodeIdx, next: NodeIdx)
    {
        let mut slot = self.get(idx);
        slot.next = next;
        self.set(idx, slot);
    }

    /// Replace the payload of `idx`, keeping its link.
    pub fn set_node(&mut self, idx: NodeIdx, node: Node)
    {
        let mut slot = self.get(idx);
        slot.node = node;
        self.set(idx, slot);
    }

    /// The counter `count` of the [`Node::Cells`] slot `idx` as an atomic,
    /// reached without reading the slot whole; `None` when `idx` was never
    /// carved or holds another node.
    ///
    /// # Safety
    /// A store through the returned atomic MUST NOT overlap an access of the
    /// slot `idx` as a whole ([`Arena::get`], [`Arena::set`]) by another
    /// thread. A load conflicts with none: a write of the slot whole takes
    /// `&mut self`.
    pub(crate) unsafe fn cell(&self, idx: NodeIdx, count: Count) -> Option<&AtomicU64>
    {
        if idx >= self.carved
        {
            return None;
        }
        // SAFETY: `idx < carved`, which `add_page`'s contract made valid.
        let slot = unsafe { self.store.slot_ptr(idx) };
        if slot.is_null()
        {
            return None;
        }
        // SAFETY: by the `SlotStore` contract, a non-null `slot` points to
        // the storage of carved slot `idx`, aligned and valid for reads,
        // written whole since `add_page`; its first word is the tag of its
        // node (`Slot` is `repr(C)` with the node first, `Node` is
        // `repr(u64)`), which only a write of the slot whole changes: one
        // through `&mut self`, or one through `OwnedSlots`, whose contract
        // confines it to slots its owner alone reaches, never a `Node::Cells`
        // slot another thread's counters live in.
        if unsafe { slot.cast::<u64>().read() } != CELLS_TAG
        {
            return None;
        }
        // SAFETY: the slot holds a `Node::Cells`, whose payload lies at
        // `CELLS_OFFSET` and its counter at `count.offset()` within it, inside
        // the slot's `SLOT_SIZE` bytes.
        let word =
            unsafe { slot.byte_add(CELLS_OFFSET.saturating_add(count.offset())) }.cast::<u64>();
        // SAFETY: `word` is 8-aligned (the `SlotStore` contract aligns the
        // slot for `Slot`, whose alignment is 8, and the payload and each
        // counter lie at multiples of 8 in it), initialised (every byte of a
        // `BudgetCells` is a counter's, written with the slot), and valid for
        // reads and writes through `&self` until the store's next `&mut self`
        // call (the `SlotStore` contract), which cannot come while the
        // returned reference, borrowed from `&self`, lives; the caller's
        // contract keeps every store through it from overlapping a
        // non-atomic access of the slot.
        Some(unsafe { AtomicU64::from_ptr(word) })
    }

    /// The counter `count` of the [`Node::Cells`] slot `idx`; 0 when `idx`
    /// holds no counters.
    #[must_use]
    pub fn count(&self, idx: NodeIdx, count: Count) -> u64
    {
        // SAFETY: only a load is made through the atomic.
        unsafe { self.cell(idx, count) }.map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Every counter of the [`Node::Cells`] slot `idx`; all 0 when `idx`
    /// holds no counters.
    #[must_use]
    pub fn counts(&self, idx: NodeIdx) -> BudgetCells
    {
        BudgetCells {
            own: self.count(idx, Count::Own),
            subtree: self.count(idx, Count::Subtree),
            resident: self.count(idx, Count::Resident),
            resident_committed: self.count(idx, Count::ResidentCommitted),
            meta: self.count(idx, Count::Meta),
        }
    }

    /// Set the counter `count` of the [`Node::Cells`] slot `idx` to `value`;
    /// nothing when `idx` holds no counters.
    pub fn set_count(&mut self, idx: NodeIdx, count: Count, value: u64)
    {
        self.update_count(idx, count, |_| value);
    }

    /// Replace the counter `count` of the [`Node::Cells`] slot `idx` by `f`
    /// of it; nothing when `idx` holds no counters.
    pub fn update_count(&mut self, idx: NodeIdx, count: Count, f: impl FnOnce(u64) -> u64)
    {
        // SAFETY: `&mut self` excludes every other access of the arena.
        if let Some(cell) = unsafe { self.cell(idx, count) }
        {
            cell.store(f(cell.load(Ordering::Relaxed)), Ordering::Relaxed);
        }
    }

    /// A writer of the slots the calling thread owns, through a shared
    /// reference to the arena ([`OwnedSlots`]): the way a demand fault
    /// served under the ledger lock held shared records its run
    /// (services/memmgr/docs/memory-pool.md § Concurrency).
    ///
    /// # Safety
    /// While the writer lives, each slot written through it MUST be the
    /// calling thread's alone: no other thread reads or writes that slot,
    /// whole or in part, until the calling thread's shared hold of the arena
    /// ends; and each [`SlotCache`] it draws from MUST be the calling
    /// thread's, whose slots no other thread holds.
    #[must_use]
    pub const unsafe fn owned(&self) -> OwnedSlots<'_, S>
    {
        OwnedSlots { arena: self }
    }
}

/// A writer of the slots the calling thread owns, through a shared reference
/// to their arena ([`Arena::owned`], whose contract every write through it
/// rests on). It takes slots from a [`SlotCache`] alone, never from the
/// free list, which only a holder of `&mut Arena` changes.
pub struct OwnedSlots<'a, S>
{
    arena: &'a Arena<S>,
}

impl<S: SlotStore> OwnedSlots<'_, S>
{
    /// The arena, for reads.
    #[must_use]
    pub const fn reader(&self) -> &Arena<S>
    {
        self.arena
    }

    /// Overwrite the slot at `idx`, keeping [`Arena::frame_pages`] as
    /// [`Arena::set`] does. An index the arena never carved is ignored.
    pub fn set(&self, idx: NodeIdx, slot: Slot)
    {
        let arena = self.arena;
        debug_assert!(idx < arena.carved);
        if idx >= arena.carved
        {
            return;
        }
        // SAFETY: `idx < carved`, which `add_page`'s contract made valid.
        let ptr = unsafe { arena.store.slot_ptr(idx) };
        if ptr.is_null()
        {
            return;
        }
        let new = frame_pages_of(&slot.node);
        // SAFETY: by the `SlotStore` contract, a non-null `ptr` points to
        // the storage of carved slot `idx`, aligned for `Slot` and valid
        // for reads and writes through `&self` until the store's next call
        // through `&mut self`, which cannot come while the arena is borrowed
        // shared here. `Arena::owned`'s contract makes the slot this
        // thread's alone, so the read and the write race no other access.
        let old = frame_pages_of(&unsafe { ptr.replace(slot) }.node);
        // Every page counted is a frame record's, so the old record's pages
        // are in the count; other owners move it beside this one, so the
        // change is one read-modify-write.
        let _ = crate::cas_update(&arena.frame_pages, |pages| {
            Some(pages.saturating_sub(old).saturating_add(new))
        });
    }

    /// Replace the payload of the slot `idx`, keeping its link.
    pub fn set_node(&self, idx: NodeIdx, node: Node)
    {
        let mut slot = self.arena.get(idx);
        slot.node = node;
        self.set(idx, slot);
    }

    /// Take the last slot `cache` holds for `node` and `next`; `None`
    /// when it holds none. Unlike [`Arena::take`] it never falls through
    /// to the free list.
    pub fn take(&self, cache: &mut SlotCache, node: Node, next: NodeIdx) -> Option<NodeIdx>
    {
        let idx = cache.pop()?;
        self.set(idx, Slot { node, next });
        Some(idx)
    }
}

/// The writes of a walk that both an arena's exclusive holder and an owner
/// of slots make ([`crate::chunk::set_entry_from`]): through `&mut Arena`,
/// or through [`OwnedSlots`].
pub trait SlotWrite
{
    /// The slot storage of the arena written.
    type Store: SlotStore;

    /// The arena, for reads.
    fn reader(&self) -> &Arena<Self::Store>;

    /// Take a slot for `node` and `next`, from `cache` first
    /// ([`Arena::take`], [`OwnedSlots::take`]).
    fn take(&mut self, cache: &mut SlotCache, node: Node, next: NodeIdx) -> Option<NodeIdx>;

    /// Replace the payload of the slot `idx`, keeping its link.
    fn set_node(&mut self, idx: NodeIdx, node: Node);

    /// Slots [`Self::take`] may draw with `cache`.
    fn available_with(&self, cache: &SlotCache) -> u64;
}

impl<S: SlotStore> SlotWrite for Arena<S>
{
    type Store = S;

    fn reader(&self) -> &Self
    {
        self
    }

    fn take(&mut self, cache: &mut SlotCache, node: Node, next: NodeIdx) -> Option<NodeIdx>
    {
        Self::take(self, cache, node, next)
    }

    fn set_node(&mut self, idx: NodeIdx, node: Node)
    {
        Self::set_node(self, idx, node);
    }

    fn available_with(&self, cache: &SlotCache) -> u64
    {
        Self::available_with(self, cache)
    }
}

impl<S: SlotStore> SlotWrite for OwnedSlots<'_, S>
{
    type Store = S;

    fn reader(&self) -> &Arena<S>
    {
        self.arena
    }

    fn take(&mut self, cache: &mut SlotCache, node: Node, next: NodeIdx) -> Option<NodeIdx>
    {
        Self::take(self, cache, node, next)
    }

    fn set_node(&mut self, idx: NodeIdx, node: Node)
    {
        Self::set_node(self, idx, node);
    }

    fn available_with(&self, cache: &SlotCache) -> u64
    {
        cache.len()
    }
}

/// Where arena page `page` lives in memmgr's address space: a low zone below
/// the shared layout ceiling, then a high zone above it that exists only on a
/// paging mode with a wider user half (the kernel refuses the map elsewhere).
#[derive(Clone, Copy, Debug)]
pub struct ArenaLayout
{
    pub low_base: u64,
    pub low_end: u64,
    pub high_base: u64,
    pub high_end: u64,
}

impl ArenaLayout
{
    /// VA of arena page `page`, or `None` once both zones are spent.
    #[must_use]
    pub const fn page_va(&self, page: u64) -> Option<u64>
    {
        let low_pages = self.low_end.saturating_sub(self.low_base) / PAGE_SIZE;
        if page < low_pages
        {
            // `page < low_pages`, so the address is below `low_end`.
            return Some(self.low_base.saturating_add(page.saturating_mul(PAGE_SIZE)));
        }
        let Some(off) = page.saturating_sub(low_pages).checked_mul(PAGE_SIZE)
        else
        {
            return None;
        };
        match self.high_base.checked_add(off)
        {
            Some(va) if va < self.high_end => Some(va),
            _ => None,
        }
    }

    /// VA of slot `idx`, or `None` past both zones.
    #[must_use]
    pub const fn slot_va(&self, idx: NodeIdx) -> Option<u64>
    {
        match self.page_va(idx / SLOTS_PER_PAGE)
        {
            // The slot offset is within one page of the page base.
            Some(va) =>
            {
                Some(va.saturating_add((idx % SLOTS_PER_PAGE).saturating_mul(SLOT_SIZE as u64)))
            }
            None => None,
        }
    }
}

/// Vector-backed store for host tests.
#[cfg(test)]
pub(crate) mod test_store
{
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU64, Ordering};

    use super::{NodeIdx, Slot, SlotStore, VACANT};

    /// Slots in cells, so [`SlotStore::slot_ptr`] may hand out a pointer
    /// that is written through, the count of slots read whole
    /// ([`SlotStore::read`]), which the tests that bound a walk read, and the
    /// count of slots written whole ([`SlotStore::write`] and
    /// [`SlotStore::replace`], which [`super::Arena::set`] writes through).
    #[derive(Default)]
    pub struct VecStore(pub Vec<UnsafeCell<Slot>>, pub AtomicU64, pub AtomicU64);

    impl VecStore
    {
        /// The cell of slot `idx`, the store grown to hold it.
        fn grown(&mut self, idx: NodeIdx) -> &mut Slot
        {
            let i = usize::try_from(idx).unwrap();
            if self.0.len() <= i
            {
                self.0.resize_with(i + 1, || UnsafeCell::new(VACANT));
            }
            self.0[i].get_mut()
        }
    }

    // SAFETY: the arena reads its slots through `&self` and writes them
    // through `&mut self`, or, through `&self`, writes only the slots its
    // caller owns (`Arena::owned`) and the counters of a `Node::Cells` slot
    // as atomics (`Arena::cell`), whose contracts keep each such write from
    // racing another access of the slot; so threads may share the store.
    unsafe impl Sync for VecStore {}

    // SAFETY: `slot_ptr` returns the cell of slot `idx`, which `read` and
    // `write` reach, aligned for `Slot` and writable through `UnsafeCell`;
    // a carved index lies below the vector's length, and the vector moves
    // its cells only when it grows, in `write` and `replace`, which take
    // `&mut self`.
    unsafe impl SlotStore for VecStore
    {
        unsafe fn read(&self, idx: NodeIdx) -> Slot
        {
            self.1.fetch_add(1, Ordering::Relaxed);
            // SAFETY: the arena writes a slot whole only through `&mut self`,
            // and its counters only as atomics, which a read does not race.
            unsafe { *self.0[usize::try_from(idx).unwrap()].get() }
        }

        unsafe fn write(&mut self, idx: NodeIdx, slot: Slot)
        {
            self.2.fetch_add(1, Ordering::Relaxed);
            *self.grown(idx) = slot;
        }

        unsafe fn replace(&mut self, idx: NodeIdx, slot: Slot) -> Slot
        {
            self.2.fetch_add(1, Ordering::Relaxed);
            core::mem::replace(self.grown(idx), slot)
        }

        unsafe fn slot_ptr(&self, idx: NodeIdx) -> *mut Slot
        {
            self.0[usize::try_from(idx).unwrap()].get()
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::test_store::VecStore;
    use super::*;

    /// The slot geometry docs/limits.md § memmgr states: the process record
    /// is the largest payload, and the slot is 64 bytes, 64 to a page.
    #[test]
    fn a_slot_is_64_bytes_and_the_process_record_its_largest_payload()
    {
        assert_eq!(size_of::<ProcessRecord>(), 48);
        assert!(size_of::<BudgetNode>() <= size_of::<ProcessRecord>());
        assert!(size_of::<DeferredRun>() <= size_of::<ProcessRecord>());
        assert!(size_of::<FrameDesc>() <= size_of::<ProcessRecord>());
        assert!(size_of::<ProcessCaps>() <= size_of::<ProcessRecord>());
        assert!(size_of::<Commitment>() <= size_of::<ProcessRecord>());
        assert!(size_of::<NodeHandle>() <= size_of::<ProcessRecord>());
        assert!(size_of::<LimitReg>() <= size_of::<ProcessRecord>());
        assert_eq!(SLOT_SIZE, 64);
        assert_eq!(SLOTS_PER_PAGE, 64);
    }

    /// The isolation score shares the attribute word with the protection, the
    /// eviction class, the unregistering mark and the level: each writer of
    /// one keeps the others, and a score past [`SPARSE_SCORE`] is held there.
    #[test]
    fn the_fault_score_and_the_other_attributes_keep_each_other()
    {
        let region = DemandRegion {
            va_base: 0x40_0000,
            len: 64 * PAGE_SIZE,
            prot: MAP_READ | MAP_WRITABLE,
            evict: Evict::Never,
        };
        let mut node = RegionNode::new(region, NODE_NULL, NODE_NULL);
        assert_eq!(node.fault_score(), 0);
        node.set_fault_score(5);
        AaNode::set_level(&mut node, 7);
        node.mark_unregistering();
        node.set_region(DemandRegion {
            len: 32 * PAGE_SIZE,
            ..region
        });
        assert_eq!(node.fault_score(), 5);
        assert_eq!(AaNode::level(&node), 7);
        assert!(node.unregistering());
        assert_eq!(node.region().prot, region.prot);
        assert_eq!(node.region().evict, Evict::Never);
        node.set_fault_score(SPARSE_SCORE + 9);
        assert_eq!(node.fault_score(), SPARSE_SCORE);
        node.set_fault_score(0);
        assert_eq!(node.fault_score(), 0);
        assert_eq!(AaNode::level(&node), 7);
        assert!(node.unregistering());
    }

    #[test]
    fn alloc_fails_until_a_page_is_carved_then_reuses_freed_slots()
    {
        let mut arena = Arena::new(VecStore::default());
        assert!(arena.alloc(Node::Free, NODE_NULL).is_none());
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        let mut taken = Vec::new();
        while let Some(i) = arena.alloc(Node::Free, NODE_NULL)
        {
            taken.push(i);
        }
        assert_eq!(taken.len() as u64, SLOTS_PER_PAGE);
        assert_eq!(arena.free_count(), 0);
        arena.free(taken[3]);
        assert_eq!(arena.alloc(Node::Free, NODE_NULL), Some(taken[3]));
    }

    /// A frame record of `pages` pages.
    fn frame(pages: u32) -> Node
    {
        Node::Frame(FrameDesc {
            cap_slot: 1,
            page_count: pages,
            phys_base: 0x1000,
            va: 0,
            region_id: 0,
            charge: NODE_NULL,
            window: OWN_CAP,
        })
    }

    #[test]
    fn frame_pages_follows_every_write_of_a_frame_record()
    {
        let mut arena = Arena::new(VecStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        let a = arena.alloc(frame(3), NODE_NULL).unwrap();
        let b = arena.alloc_reserved(frame(5), NODE_NULL).unwrap();
        assert_eq!(arena.frame_pages(), 8);
        // A record rewritten in place, then replaced by another payload.
        arena.set_node(a, frame(2));
        assert_eq!(arena.frame_pages(), 7);
        arena.set_node(b, Node::Free);
        assert_eq!(arena.frame_pages(), 2);
        // A link change keeps the record's pages; a free drops them.
        arena.set_next(a, b);
        assert_eq!(arena.frame_pages(), 2);
        arena.free(a);
        assert_eq!(arena.frame_pages(), 0);
    }

    #[test]
    fn alloc_leaves_the_reserve_to_alloc_reserved()
    {
        let mut arena = Arena::new(VecStore::default());
        arena.set_reserve(2);
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        while arena.alloc(Node::Free, NODE_NULL).is_some()
        {}
        assert_eq!((arena.free_count(), arena.available()), (2, 0));
        assert!(arena.alloc_reserved(Node::Free, NODE_NULL).is_some());
        assert!(arena.alloc_reserved(Node::Free, NODE_NULL).is_some());
        assert!(arena.alloc_reserved(Node::Free, NODE_NULL).is_none());
    }

    #[test]
    fn fill_cache_takes_free_slots_outside_the_reserve_up_to_its_bound()
    {
        let mut arena = Arena::new(VecStore::default());
        arena.set_reserve(2);
        let mut cache = SlotCache::EMPTY;
        assert_eq!(arena.fill_cache(&mut cache), 0);
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        assert_eq!(arena.fill_cache(&mut cache), SLOT_CACHE_SLOTS);
        // The cached slots count as allocated.
        assert_eq!(arena.free_count(), SLOTS_PER_PAGE - SLOT_CACHE_SLOTS);
        assert_eq!(
            arena.available_with(&cache),
            arena.available() + SLOT_CACHE_SLOTS
        );
        // A full cache takes nothing more.
        assert_eq!(arena.fill_cache(&mut cache), SLOT_CACHE_SLOTS);
        assert_eq!(arena.free_count(), SLOTS_PER_PAGE - SLOT_CACHE_SLOTS);
        // Filling from a list short of a cache's bound leaves the reserve.
        while arena.available() > 3
        {
            arena.alloc(Node::Free, NODE_NULL).unwrap();
        }
        let mut short = SlotCache::EMPTY;
        assert_eq!(arena.fill_cache(&mut short), 3);
        assert_eq!((arena.free_count(), arena.available()), (2, 0));
        // Every cached slot is distinct, free, and off the free list.
        let mut held: Vec<_> = cache
            .slots
            .iter()
            .chain(&short.slots[..3])
            .copied()
            .collect();
        assert!(held.iter().all(|&i| arena.get(i).node == Node::Free));
        held.sort_unstable();
        held.dedup();
        assert_eq!(held.len() as u64, SLOT_CACHE_SLOTS + 3);
        while let Some(i) = arena.alloc_reserved(Node::Free, NODE_NULL)
        {
            assert!(!held.contains(&i));
        }
    }

    #[test]
    fn take_draws_the_cache_before_the_free_list()
    {
        let mut arena = Arena::new(VecStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        let mut cache = SlotCache::EMPTY;
        arena.fill_cache(&mut cache);
        let cached = cache.slots;
        let free = arena.free_count();
        // The cache gives its slots last in first out, writing the record
        // into each, and leaves the free list alone.
        for (n, &want) in cached.iter().rev().enumerate()
        {
            let idx = arena.take(&mut cache, frame(1), NODE_NULL).unwrap();
            assert_eq!(idx, want);
            assert_eq!(arena.get(idx).node, frame(1));
            assert_eq!(arena.frame_pages(), n as u64 + 1);
            assert_eq!(arena.free_count(), free);
        }
        assert!(cache.is_empty());
        // An empty cache falls back to the free list, outside the reserve.
        let idx = arena.take(&mut cache, frame(1), NODE_NULL).unwrap();
        assert!(!cached.contains(&idx));
        assert_eq!(arena.free_count(), free - 1);
        arena.set_reserve(arena.free_count());
        assert_eq!(arena.take(&mut cache, frame(1), NODE_NULL), None);
    }

    #[test]
    fn free_of_an_uncarved_index_is_ignored()
    {
        let mut arena = Arena::new(VecStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        let before = arena.free_count();
        arena.free(SLOTS_PER_PAGE + 7);
        arena.free(NODE_NULL);
        assert_eq!(arena.free_count(), before);
    }

    #[test]
    fn layout_writes_from_the_low_zone_into_the_high_zone_then_ends()
    {
        let layout = ArenaLayout {
            low_base: 0x1000,
            low_end: 0x3000,
            high_base: 0x10_0000,
            high_end: 0x10_2000,
        };
        assert_eq!(layout.page_va(1), Some(0x2000));
        assert_eq!(layout.page_va(2), Some(0x10_0000));
        assert_eq!(layout.page_va(3), Some(0x10_1000));
        assert_eq!(layout.page_va(4), None);
        assert_eq!(
            layout.slot_va(SLOTS_PER_PAGE * 2 + 1),
            Some(0x10_0000 + SLOT_SIZE as u64)
        );
    }

    #[test]
    fn the_counters_of_a_cells_slot_are_reached_in_place_and_other_slots_have_none()
    {
        let mut arena = Arena::new(VecStore::default());
        // SAFETY: VecStore grows on write.
        unsafe { arena.add_page() };
        let cells = BudgetCells {
            own: 1,
            subtree: 2,
            resident: 3,
            resident_committed: 4,
            meta: 5,
        };
        let c = arena.alloc(Node::Cells(cells), NODE_NULL).unwrap();
        // Each counter reads where the slot written whole put it.
        assert_eq!(arena.counts(c), cells);
        // A counter written in place reads back in the slot read whole, the
        // other counters and the link unchanged.
        arena.set_count(c, Count::Subtree, 9);
        arena.set_next(c, 7);
        let slot = arena.get(c);
        assert_eq!(
            (slot.node, slot.next),
            (
                Node::Cells(BudgetCells {
                    subtree: 9,
                    ..cells
                }),
                7
            )
        );
        // A slot of another node, a free one and an uncarved index have no
        // counters: they read 0 and a write leaves the slot as it was.
        let f = arena.alloc(frame(3), NODE_NULL).unwrap();
        arena.set_count(f, Count::Own, 5);
        assert_eq!(arena.get(f).node, frame(3));
        assert_eq!(arena.count(f, Count::Own), 0);
        arena.free(f);
        assert_eq!(arena.count(f, Count::Own), 0);
        assert_eq!(arena.counts(SLOTS_PER_PAGE + 1), BudgetCells::ZERO);
    }
}
