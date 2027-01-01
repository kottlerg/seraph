// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/ledger.rs

//! memmgr's whole bookkeeping state: the arena, the free pool over it, the
//! deferred list beside it, and the process index, with the per-process
//! frame, grant and region operations and the chunk tables of the regions.
//!
//! A [`Ledger`] owns no global state. It is mutated through `&mut` under an
//! exclusive hold of the ledger lock G, or through `&self` under a shared hold
//! only on the shared fault paths ([`Ledger::fault_shared`],
//! [`Ledger::fault_shared_window`], [`Ledger::unpin_shared`]), which write
//! only within the faulting record's stripe, through
//! [`crate::arena::Arena::owned`], the atomic cells and the pool's atomic
//! counters (`services/memmgr/docs/memory-pool.md` § Concurrency). A `&self`
//! reader under a shared hold may not assume another record's tables are
//! stable. Other operations that need a fresh slot report a full arena instead of growing
//! it: growth takes a pool frame and maps it, which is the service's syscall
//! surface. [`Ledger::ensure_slots`] runs the growth the service supplies,
//! and a window release grows the arena by a released part's own first page
//! through [`WindowCuts::map_arena_page`] (`Ledger::file_part`).
//!
//! Every path that takes frames back from a process passes each one through a
//! caller-supplied quiescence check (a kernel query in memmgr): a frame it
//! accepts joins the free pool, and one it refuses is parked on the
//! [`DeferredList`] until a later [`Ledger::recheck_deferred`] accepts it
//! (`services/memmgr/docs/memory-pool.md` § Reclamation).
//!
//! Every frame accounted to a record is charged to the record's budget node
//! where it is accounted, and the charge is released where the frame joins the
//! free pool, so a node's own count is the pages of the frames, demand runs
//! and deferred runs charged to it ([`crate::budget`]), and the commitment of
//! each committed region of its records.
//!
//! A chunk evicted into the compressed store keeps its charge: its runs return
//! to the free pool charged to no node, its stream's store runs are counted in
//! `store_pages` and held on its entry, and its pages in `swapped_pages` and the
//! process's swapped count, until a restore maps it again or a teardown frees
//! its store and releases the charge (`services/memmgr/docs/memory-pool.md`
//! § Eviction). A compressed chunk the swap service takes is writing while its
//! write is in flight, its store runs still held on its entry
//! ([`ChunkEntry::store`]) and its disk node holding only the slot, the
//! nonce and the byte count, and on disk once the write ends, its store runs
//! back in the pool and its pages counted in `disk_pages` too; it stays in `swapped_pages` and keeps its charge
//! throughout, and so does a chunk lost to a failed authentication (§ Disk
//! tier).
//!
//! A committed region is charged its whole length and its page-table
//! reservation when it is committed or extended, and its runs are charged
//! nothing more when they are backed; the ledger counts in `promised` the pages
//! committed regions can still take ([`crate::commit`]), an evicted chunk's
//! among them, and every admission reads the free pool less `promised`, with
//! the overcommit allowance the free swap slots give for a commitment
//! ([`commit::allowance`]; `services/memmgr/docs/memory-pool.md` § Commit).
//!
//! Every budget node counts, over its subtree, the pages of the resident chunks
//! eviction may take ([`budget::BudgetCells`]), updated at every write of a chunk's
//! entry that moves the chunk into or out of the resident state and at every
//! teardown of a resident chunk. The eviction clock reads them: it never
//! evicts a chunk that would take a node below its floor, and sweeps each
//! node's records in proportion to its reclaim rate ([`budget::rate`];
//! `services/memmgr/docs/memory-pool.md` § Distribution policy, Floors and
//! weights).

use core::cell::Cell;
use core::num::NonZeroU16;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::aa;
use crate::arena::{
    Arena, Attachment, BadgeLink, Commitment, DeferredRun, DiskNode, DiskState, FrameDesc,
    GrantLink, HolderLink, LimitReg, MemObject, NO_REGION_ID, NODE_NULL, Node, NodeHandle, NodeIdx,
    OBJECT_MAX_ATTACHMENTS, OWN_CAP, OwnedLink, ProcessCaps, ProcessRecord, RegionIds, RegionNode,
    ReserveNode, Revoke, Share, Slot, SlotCache, SlotStore, ZERO_FRAME_SPAN, ZeroFrame,
};
use crate::budget::{self, BudgetCells, BudgetNode, ChargeError, NodeError, NodeSpec};
use crate::chunk::{self, ChunkEntry, ChunkError, ChunkState, RECLAIM_IDLE_SWEEPS, SealTag};
use crate::commit::{self, CommitNeed};
use crate::deferred::{DeferredList, RecheckBudget};
use crate::disk::{RestoreFor, SwapSlots};
use crate::index::{ProcessIndex, WordStore};
use crate::pool::{FreePool, MAX_GRANT_RUNS};
use crate::quiescence::{RunProbe, quiescent};
use crate::short_draw::{ShortDraw, Weighed};
use crate::window::{self, FaultSpan, WindowRuns};
use crate::{
    CHUNK_BYTES, DEMAND_CHUNK_PAGES, DemandRegion, Evict, FreeRun, PassStep, PressureBits,
    PressureLevel, PressurePass, PressureSignal, PressureState, RESERVING_WINDOWS_MAX,
    SUPERPAGE_BYTES, SUPERPAGE_CHUNKS, SUPERPAGE_PAGES, chunk_count, chunk_for, chunk_index,
    chunks_tile_windows, region_contains, regions_overlap,
};

use syscall_abi::{MAX_HARVEST_PAGES, PAGE_SIZE};

/// Whether [`Ledger::create_sub_node`] makes the sub-node in the system
/// reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership
{
    /// Outside the reserve: a charge to it leaves the growth floor.
    Outside,
    /// In the reserve, under a reserve parent and with a finite max.
    Reserve,
}

/// Why registering a region failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionError
{
    /// The range overlaps a region the process already registered.
    Overlap,
    /// The arena has no free slot outside its reserve.
    NoSlot,
    /// The record slot named holds no process record.
    NoRecord,
    /// The memory object named is not live.
    NoObject,
    /// The attachment's pages run past the object's end.
    OutsideObject,
    /// The attachment would map a frame more often than memmgr lets one
    /// frame be mapped: its object is attached [`OBJECT_MAX_ATTACHMENTS`]
    /// times, or its zero frame's span cannot take its pages
    /// ([`ZERO_FRAME_SPAN`]).
    MapBound,
}

/// Why [`Ledger::seal_object`] sealed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError
{
    /// The record slot named holds no process record.
    NoRecord,
    /// No grant is named, a region id names no frame of the record, or one is
    /// named twice.
    Grants,
    /// The arena has no free slot outside its reserve, or the index no
    /// bucket storage.
    NoSlot,
}

/// Whether [`Ledger::add_region`] registers a region committed
/// ([`crate::commit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commit
{
    /// Charged only for the runs its faults back.
    Uncommitted,
    /// Charged and promised its whole length when registered.
    Committed,
}

impl Commit
{
    /// [`Self::Committed`] for a region that holds the commitment
    /// `commitment`.
    const fn of(commitment: Option<Commitment>) -> Self
    {
        if commitment.is_some()
        {
            Self::Committed
        }
        else
        {
            Self::Uncommitted
        }
    }
}

/// The limits of one batch of a teardown ([`Ledger::teardown`]) or of the
/// retire step ([`Ledger::retire_drained`]): the steps it takes, and the cost
/// its quiescence checks may spend, in the caller's unit (for memmgr the
/// kernel's mapping-count windows), past which it begins no step. The step
/// that spends the last of the cost ends whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeardownBudget
{
    pub steps: u64,
    pub cost: u64,
}

#[cfg(test)]
impl TeardownBudget
{
    /// A budget that bounds neither steps nor cost.
    pub const UNBOUNDED: Self = Self {
        steps: u64::MAX,
        cost: u64::MAX,
    };
}

/// What a batch of a process's teardown ([`Ledger::teardown`]) left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Teardown
{
    /// No dying record has the badge: its teardown ended, or it had none.
    Gone,
    /// The dying record is left, smaller, for the next batch.
    More,
    /// The dying record holds nothing but its count of grants being zeroed
    /// ([`Ledger::charge_in_flight`]): it is left, its badge taken and its
    /// budget node referred to, until each of those zeroes has ended
    /// ([`Ledger::uncharge_in_flight`]) and the grant's runs are back in the
    /// pool, which the grant's own section does.
    Zeroing,
    /// The head of the dying record's frame list is a grant whose owed revoke
    /// another call is at with no lock held ([`Revoke::Revoking`]): the
    /// record is left until that call marks the revoke ended or owed again
    /// ([`Ledger::revoked`]).
    Revoking,
}

/// The account a grant is charged to ([`Ledger::push_grant`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantCharge
{
    /// The budget node of the holder's record.
    Own,
    /// A node with handle state, named through a full node handle: a node its
    /// holder made, or was given whole.
    Full(NodeIdx),
    /// A node with handle state, named through a charge-only node handle: a
    /// grant its holder took on the node owner's behalf, which owes a revoke
    /// at its holder's teardown ([`Revoke::Owed`]).
    ChargeOnly(NodeIdx),
}

/// Why [`Ledger::extend_region`], [`Ledger::shrink_region`] or
/// [`Ledger::discard_range`] changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResizeError
{
    /// The slot named holds no region of the record.
    NoRegion,
    /// The region is not committed.
    NotCommitted,
    /// The new length is not page-aligned, or is zero, leaves the address
    /// space, lies on the wrong side of the current length, or, for a shrink,
    /// ends inside a chunk that holds a page past it; or a discard's range is
    /// empty, leaves its region, or starts or ends off a chunk boundary other
    /// than the region's end.
    Length,
    /// The grown region would overlap another region of the record.
    Overlap,
    /// The arena has fewer free slots outside its reserve than the levels a
    /// grown chunk table adds.
    NoSlot,
    /// The region attaches a memory object, whose pages its attachment fixes
    /// ([`Ledger::attach_object`]).
    Attached,
}

/// How [`Ledger::back_chunk_as`] records a run: already mapped, or pinned
/// until its map ([`Ledger::back_chunk_pinned`]).
#[derive(Clone, Copy)]
enum Backing
{
    Mapped,
    Pinned,
}

/// Why [`Ledger::back_chunk`] recorded no run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackError
{
    /// The slot named holds no region.
    NoRegion,
    /// The record slot named holds no process record.
    NoRecord,
    /// The run is not page-aligned or does not lie inside the region.
    Outside,
    /// The arena has fewer free slots outside its reserve than the run's
    /// descriptor and the chunk's path in the table need
    /// ([`Ledger::back_slots`]).
    NoSlot,
    /// The chunk's entry refused the run ([`ChunkEntry::back`]).
    Chunk(ChunkError),
}

/// The kernel's part in releasing a superpage window
/// ([`Ledger::demote_window`]; `services/memmgr/docs/memory-pool.md`
/// § Superpage windows): the splits that cut its run, and the map that lets a
/// part no arena slot can hold carve one from its own first page
/// ([`Ledger::file_part`]). In the crate's tests a closure
/// `FnMut(cap, offset) -> Option<cap>` is one that only splits.
///
/// # Safety
/// [`WindowCuts::map_arena_page`] returns `true` only when it has mapped the
/// one-page run `cap` writable as page [`Arena::pages`] of the arena's
/// store, for the arena's life and for nothing else, as [`Arena::add_page`]
/// requires.
pub unsafe trait WindowCuts<S: SlotStore>
{
    /// Split the run `cap` at byte `offset` (the kernel's `memory_split`):
    /// the cap of the part from `offset`, or `None` when refused.
    fn split(&mut self, cap: u64, offset: u64) -> Option<u64>;

    /// Map the one-page run `cap` as the arena's next page, with no
    /// selection from the pool: a release can run inside a selection's pass,
    /// which must not start another. `false` when it maps nothing.
    fn map_arena_page(&mut self, _arena: &Arena<S>, _cap: u64) -> bool
    {
        false
    }
}

// SAFETY: a closure maps nothing: `map_arena_page` is the default, `false`.
// Test builds alone have it, so memmgr passes its own cuts on every path.
#[cfg(test)]
unsafe impl<S: SlotStore, F: FnMut(u64, u64) -> Option<u64>> WindowCuts<S> for F
{
    fn split(&mut self, cap: u64, offset: u64) -> Option<u64>
    {
        self(cap, offset)
    }
}

/// Whether a demand fault served with the ledger lock held shared serves
/// superpage windows (`services/memmgr/docs/memory-pool.md` § Superpage
/// windows; [`Ledger::fault_shared_window`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Superpages
{
    /// At `NORMAL`, a reserved chunk is backed with its part of its window's
    /// run, whatever node the faulting thread is on; a fault that opens a
    /// window goes to an exclusive hold.
    Served,
    /// A reserved chunk's fault goes to an exclusive hold, and a fault is
    /// served as though no window opened.
    Unserved,
}

/// Why a demand fault served with the ledger lock held shared
/// ([`Ledger::fault_shared`]) recorded no run, and goes to an exclusive hold
/// instead; nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Escalate
{
    /// Not the common fault: the record or region slot holds none, the region
    /// is committed (an attachment is), the page lies outside it, its chunk is
    /// shorter than [`DEMAND_CHUNK_PAGES`], or the chunk is not unbacked.
    Path,
    /// The thread's slot cache holds fewer slots than the paths in the table
    /// of the chunks the fault records take: the faulting chunk's, or every
    /// chunk's of its window ([`Ledger::fault_shared_window`]).
    Slots,
    /// The thread's run cache holds fewer runs than the chunks the fault
    /// records: none, or fewer than its window's chunks
    /// ([`Ledger::fault_shared_window`]).
    Cache,
    /// The chunk's pages would pass a max of the record's chain.
    Limit,
    /// The chunk's pages would leave fewer free pages outside `promised` than
    /// the charge must leave.
    Reserve,
    /// A superpage window would open, or its record does not hold the
    /// chunk reserved (`services/memmgr/docs/memory-pool.md` § Superpage
    /// windows): the fault opens the faulting chunk's window, or a further
    /// chunk of its stream lies in the next window and would open it. The
    /// chain of window records, the pool's lists and the opening of a window
    /// move only under an exclusive hold.
    Window,
}

/// Why an eviction or restore step ([`Ledger::begin_evict`],
/// [`Ledger::cancel_evict`], [`Ledger::finish_evict`],
/// [`Ledger::begin_restore`]) changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapError
{
    /// The record slot named holds no record, the region slot no region of
    /// it, or the page lies outside the region.
    NoRegion,
    /// The chunk may not be evicted ([`Ledger::evictable`]): its region is
    /// registered no-evict, committed while no swap service has registered
    /// slots, or a memory-object attachment, or its process's budget node is a
    /// reserve node.
    Ineligible,
    /// The chunk's entry refused the transition ([`ChunkEntry`]).
    Chunk(ChunkError),
    /// The chunk is not evicting under the job slot named: the eviction the
    /// job was posted for was cancelled, or its chunk torn down.
    Stale,
    /// The runs given for a restore do not cover exactly the chunk's backed
    /// pages, or leave the chunk, or overlap.
    Runs,
    /// The arena has fewer free slots outside its reserve than the step's
    /// list nodes.
    NoSlot,
    /// No swap slot is free, or the slot map has no storage for the next.
    NoSwapSlot,
    /// The swap slot named holds no write in the state the step needs.
    NotWriting,
    /// Another write is in flight ([`Ledger::writing`]).
    WriteInFlight,
}

/// Regions and chunks with an entry one [`Ledger::mark_no_lend`] step visits at
/// most: a tuning value that bounds a `MARK_NO_LEND` request's hold of the
/// ledger lock to a walk of as many slots as a `QUERY_RESIDENCY` request's
/// ([`crate::residency::RESIDENCY_VISITS`]). A process with more is unlent over
/// several requests.
pub const NO_LEND_VISITS: u32 = 64;

/// Where a [`Ledger::mark_no_lend`] step left the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoLendStep
{
    /// Every chunk of the process is unlent.
    Done,
    /// The walk stopped at its bound; the next step goes on from this
    /// address.
    From(u64),
}

/// Chunks one harvest of a [`Ledger::sweep`] covers: as many as
/// `MAX_HARVEST_PAGES` pages hold, so a span is one harvest call.
pub const SWEEP_SPAN_CHUNKS: u64 = MAX_HARVEST_PAGES / DEMAND_CHUNK_PAGES as u64;

/// Bytes of the accessed bitmap of one span.
const SPAN_BITMAP_BYTES: usize = (MAX_HARVEST_PAGES / 8) as usize;

/// Where the eviction clock's sweep ([`Ledger::sweep`]) goes on: the badge of
/// the process it reached, and the address in that process's regions it
/// sweeps from. The clock and the swap service's walk
/// ([`Ledger::next_to_write`]) take the records in record order, the order of
/// their badges, which no lookup and no growth of the index changes, so a hand
/// resumes where it stopped whatever ran between two slices. A hand whose
/// process is gone goes on at the record of the next badge. A clock hand that
/// stopped inside a span it had swept ([`Finds::room`]) also keeps the region
/// and the end of that span, so the slice that resumes there reads the chunks
/// up to it again without ageing them twice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockHand
{
    badge: Option<u64>,
    va: u64,
    /// The region slot and the end of the span this pass has swept in it
    /// past `va`, when the hand stopped inside that span.
    swept_to: Option<(NodeIdx, u64)>,
}

impl ClockHand
{
    /// A hand at the start of the first record.
    pub const START: Self = Self {
        badge: None,
        va: 0,
        swept_to: None,
    };
}

/// A superpage window [`Ledger::promotable_windows`] found: what the
/// same-rights protect that makes it one large leaf again names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Promotable
{
    /// The delegated address-space cap of the window's process.
    pub aspace: u64,
    /// The window's address, a multiple of [`SUPERPAGE_BYTES`].
    pub va: u64,
    /// The protection of the window's region, which memmgr maps every page
    /// of the region with.
    pub prot: u64,
    /// The cap of a run backing the window, which mapped its pages with
    /// `prot` and so authorises it.
    pub cap: u64,
}

/// What a slice of the clock records of the chunks it sweeps
/// ([`Ledger::sweep_finding`]).
pub struct Finds<R, T>
{
    /// Sweeps without an access after which a chunk is a victim
    /// ([`ChunkEntry::is_idle`]).
    pub idle_sweeps: u8,
    /// The victim's rank: once the victim list is full, a victim found takes
    /// the place of the first of the lowest rank when it ranks higher.
    pub rank: R,
    /// Whether background eviction would post a job for the victim now. A
    /// victim it names ranks above every victim it does not.
    pub takes: T,
    /// The victims `takes` names that the slice records first, at the front
    /// of the list, for the job slots: at the next one the hand stops, and
    /// the slice ends once its span is swept, so the clock never passes over
    /// a victim background eviction would take for want of a free job slot.
    /// The victims the rest of that span holds are recorded all the same,
    /// for direct reclaim. `usize::MAX` for no bound.
    pub room: usize,
}

/// A chunk a sweep found idle ([`ChunkEntry::is_idle`]) in an eligible
/// region: the record and region slots, and the chunk's base.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Victim
{
    pub rec: NodeIdx,
    pub reg: NodeIdx,
    pub page_base: u64,
}

/// The state of one [`Ledger::sweep`]: the harvest, the victims written, the
/// steps left of its budget, and the sweeps without an access that make a
/// victim.
struct Sweep<'a, H, P, T>
{
    harvest: H,
    finds: Finds<P, T>,
    victims: &'a mut [Victim],
    found: usize,
    /// The victims recorded that `finds.takes` names.
    taken: usize,
    /// The place and key of the victim a higher-ranked one would replace, kept
    /// from one victim to the next so that a full list is not weighed again
    /// for each ([`Ledger::lowest`]); `None` once the list changes.
    low: Option<(usize, (bool, u8))>,
    /// The chunk the slice stopped at, with no room for it
    /// ([`Finds::room`]).
    stop: Option<u64>,
    /// The hand's [`ClockHand::swept_to`]: chunks of that region below
    /// that address are read again, not aged.
    swept_to: Option<(NodeIdx, u64)>,
    left: u64,
    /// The record the clock last decided for ([`budget::visit`]),
    /// [`NODE_NULL`] before the first.
    rec: NodeIdx,
    /// Whether this pass sweeps that record's node.
    swept: bool,
    /// That node's reclaim rate ([`budget::rate`]).
    rate: u64,
}

/// What a teardown released from the chunks it freed ([`retire_entry`]).
#[derive(Clone, Copy, Default)]
struct Released
{
    /// Pages of the runs taken back.
    run_pages: u64,
    /// Pages of the compressed chunks freed, still charged.
    swapped: u64,
    /// The part of `swapped` in lent chunks ([`ChunkEntry::is_lent`]).
    lent: u64,
    /// Store pages returned to the pool.
    store: u64,
    /// Pages of the on-disk chunks freed, still charged.
    disk: u64,
    /// Raw chunks freed that were waiting for a slot ([`ChunkState::Raw`]).
    raw: u64,
    /// Pages of the resident chunks freed ([`resident_pages`]).
    resident: u64,
    /// The superpage window the walk is retiring ([`WindowRetire`]), flushed
    /// by the walk's caller once the walk ends.
    window: WindowRetire,
}

/// The turn state of one exclusive hold of the ledger lock, a section of a
/// memmgr turn: the chain its limit check reads and whether its deferred
/// recheck has run. The policy that reads it (when a section checks its
/// limits, how much a recheck does) is memmgr's; the ledger keeps it so that
/// it is written through `&mut` only, by the exclusive holder. A holder of
/// the lock shared has no section state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionState
{
    /// The budget node whose chain the section's limit check reads
    /// ([`NODE_NULL`] while the section has marked none).
    limit_node: NodeIdx,
    /// The most pages a charge to [`Self::limit_node`] was refused in the
    /// section.
    limit_refused: u64,
    /// Whether the section has run its deferred recheck.
    rechecked: bool,
}

impl SectionState
{
    /// A section that has marked no node and run no recheck.
    pub const NEW: Self = Self {
        limit_node: NODE_NULL,
        limit_refused: 0,
        rechecked: false,
    };

    /// Start a section, when the lock is taken exclusive: its first deferred
    /// recheck runs ([`Self::take_recheck`]).
    pub fn begin(&mut self)
    {
        self.rechecked = false;
    }

    /// Mark the chain of the budget node `node` for the section's limit
    /// check ([`Ledger::for_each_limit`]), with `refused` pages refused at
    /// it (`0` for a charge that was made): the most refused at the node the
    /// section marked already, or `refused` alone when the mark names
    /// another node, which it replaces.
    pub fn note_limit(&mut self, node: NodeIdx, refused: u64)
    {
        if self.limit_node == node
        {
            self.limit_refused = self.limit_refused.max(refused);
        }
        else
        {
            self.limit_node = node;
            self.limit_refused = refused;
        }
    }

    /// Take the section's limit mark ([`Self::note_limit`]), leaving none:
    /// the node and the pages refused at it; `None` when the section marked
    /// none.
    pub fn take_limit_mark(&mut self) -> Option<(NodeIdx, u64)>
    {
        let node = core::mem::replace(&mut self.limit_node, NODE_NULL);
        (node != NODE_NULL).then_some((node, self.limit_refused))
    }

    /// Whether the section's deferred recheck is still to run, marking it
    /// run: `true` once a section ([`Self::begin`]), so the rechecks of one
    /// hold are bounded whatever number of its selections fail.
    pub fn take_recheck(&mut self) -> bool
    {
        !core::mem::replace(&mut self.rechecked, true)
    }
}

/// The slots a process takes ([`Ledger::insert_process`]): its record, its
/// caps, its node of the record tree and its budget node
/// ([`budget::NODE_SLOTS`]).
pub const PROCESS_SLOTS: u64 = budget::NODE_SLOTS + 3;

/// The slots a sub-node takes ([`Ledger::create_sub_node`]): the node
/// ([`budget::NODE_SLOTS`]), its handle state and the state's link on its
/// owner's list ([`HANDLE_SLOTS`]).
pub const SUB_NODE_SLOTS: u64 = budget::NODE_SLOTS + HANDLE_SLOTS;

/// The slots a handle state takes, a node handle state or a memory object
/// ([`Ledger::attach_record_handle`], [`Ledger::seal_object`]): the state and
/// its [`OwnedLink`] on its owner's list.
pub const HANDLE_SLOTS: u64 = 2;

/// The slots a region takes: its own, and its commitment's for a
/// [`Commit::Committed`] one ([`Commitment`]). They are charged to its
/// record's budget node as metadata while it lives ([`budget::charge_meta`]).
#[must_use]
pub const fn region_slots(commit: Commit) -> u64
{
    match commit
    {
        Commit::Committed => 2,
        Commit::Uncommitted => 1,
    }
}

/// The slots a grant of [`MAX_GRANT_RUNS`] runs takes, two a run
/// ([`Ledger::push_grant`]): its frame descriptor and its grant link.
pub const GRANT_RUN_SLOTS: u64 = 2 * MAX_GRANT_RUNS as u64;

/// The bookkeeping state.
pub struct Ledger<S, W>
{
    pub arena: Arena<S>,
    pub pool: FreePool,
    /// Runs taken back from a process but held out of `pool` until the
    /// caller's quiescence check accepts them.
    pub deferred: DeferredList,
    pub index: ProcessIndex<W>,
    /// The turn state of the exclusive holder of the ledger lock
    /// ([`SectionState`]).
    pub section: SectionState,
    /// Pages the committed regions can still take from the pool: their data
    /// pages that hold no frame, the page-table reservations their faults have
    /// not drawn, and what the arena's growth has not drawn of their metadata
    /// bounds ([`crate::commit`]). Atomic, so a holder of the ledger lock
    /// shared reads it; written through `&mut self` only.
    promised: AtomicU64,
    /// Pool pages taken for grants and on no frame record yet, charged in
    /// flight while their zero runs ([`Ledger::charge_in_flight`]), which
    /// [`Ledger::held_pages`] counts with the frame records. Atomic, as
    /// `promised` is.
    in_flight: AtomicU64,
    /// Pool pages the compressed store holds: the store runs of every compressed
    /// chunk.
    store_pages: u64,
    /// Pages of every evicted chunk that holds no frame of its own: compressed,
    /// writing after it was compressed, on disk, or lost. A raw chunk's count
    /// once its write ends.
    swapped_pages: u64,
    /// Raw chunks waiting for a swap slot ([`ChunkState::Raw`]): not taken
    /// for a write. Their pages count in no other total.
    raw_chunks: u64,
    /// The swap slots and the disk node each taken one holds.
    pub slots: SwapSlots<W>,
    /// The swap slot of the one write in flight, a cancelled one included:
    /// the one taken slot whose disk node is not [`DiskState::OnDisk`].
    writing: Option<u32>,
    /// Pages of every on-disk chunk, which only its swap slot holds.
    disk_pages: u64,
    /// The subset of `swapped_pages` in the chunks of committed regions,
    /// which `promised` holds again ([`commit::allowance`]).
    committed_swapped: u64,
    /// The subset of `swapped_pages` in lent chunks ([`ChunkEntry::is_lent`]),
    /// which the committed draws' floor leaves out ([`Self::draw_floor`]).
    lent_pages: u64,
    /// Whether a committed draw found too few free pages since the draw room
    /// last opened ([`Self::note_short_draw`], [`Self::clear_short_draw`]),
    /// which makes memmgr evict for frames ([`Self::frames_short`]), and the
    /// chunks background eviction may not take, or may take hot, until then.
    short: ShortDraw,
    /// Evictions begun ([`Ledger::begin_evict`]), a count that only moves up,
    /// wrapping: every eviction, background or direct, ending compressed, raw
    /// or cancelled, starts there.
    evictions: u64,
    /// The first [`Node::ZeroFrame`] slot, the others chained through the
    /// slot `next` link; each kept for memmgr's life unless the request that
    /// took it is refused ([`Self::remove_zero_frame`]).
    zero_frames: NodeIdx,
    /// The zero frames on that list, a page each.
    zero_frame_count: u64,
    /// Pool pages memmgr retyped into kernel objects of its own, which it
    /// keeps for its life: its page tables, its `CSpace` growth and its
    /// eviction worker ([`Self::add_own_pages`]).
    own_pages: u64,
    /// The part of `own_pages` donated to memmgr's own `CSpace`
    /// ([`Self::add_cspace_pages`]).
    cspace_pages: u64,
    /// The first memory object that nothing names any more, whose frames wait
    /// to go to the pool, the others chained through [`MemObject::owned`]
    /// ([`Self::retire_drained`]).
    draining: NodeIdx,
    /// The first node handle state dropped with processes in its holder
    /// tree, whose links wait for their donation-end sends, the others
    /// chained through [`NodeHandle::owned`] ([`Self::retire_released`]).
    released: NodeIdx,
    /// The root of the record tree, the records in badge order
    /// ([`BadgeLink`]; [`Self::next_record`]), [`NODE_NULL`] for none.
    records: NodeIdx,
    /// The pass telling the registrants of a change of pressure level and of
    /// an opening of the draw room, over the record tree
    /// ([`Self::pressure_step`]).
    pressure_pass: PressurePass,
    /// The eviction clock's passes ended, wrapping: the pass a node's sweep
    /// is decided for ([`budget::visit`]).
    pass: u32,
    /// The greatest reclaim rate of a node the previous pass found a chunk of
    /// with no page accessed since its sweep before, 0 when it found none
    /// ([`budget::visit`]).
    q_max: u64,
    /// The same, so far, for the pass in progress.
    q_next: u64,
}

impl<S: SlotStore, W: WordStore> Ledger<S, W>
{
    /// A ledger over the arena storage `slots`, the process index's `words`
    /// and the swap slot map's `swap_words`,
    /// whose free pool merges runs through `merge`, the kernel's
    /// `memory_merge` ([`FreePool::new`]).
    pub const fn new(slots: S, words: W, swap_words: W, merge: fn(u64, u64) -> bool) -> Self
    {
        Self {
            arena: Arena::new(slots),
            pool: FreePool::new(merge),
            deferred: DeferredList::new(),
            index: ProcessIndex::new(words),
            section: SectionState::NEW,
            promised: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            store_pages: 0,
            swapped_pages: 0,
            raw_chunks: 0,
            slots: SwapSlots::new(swap_words),
            writing: None,
            disk_pages: 0,
            committed_swapped: 0,
            lent_pages: 0,
            short: ShortDraw::new(),
            evictions: 0,
            zero_frames: NODE_NULL,
            zero_frame_count: 0,
            own_pages: 0,
            cspace_pages: 0,
            draining: NODE_NULL,
            released: NODE_NULL,
            records: NODE_NULL,
            pressure_pass: PressurePass::NEW,
            pass: 0,
            q_max: 0,
            q_next: 0,
        }
    }

    /// Pages of the chunks on disk, which only their swap slots hold.
    #[must_use]
    pub const fn disk_pages(&self) -> u64
    {
        self.disk_pages
    }

    /// Pool pages the frame records of processes and memory objects hold
    /// ([`Node::Frame`]): a process's grants and page-table donations, the
    /// runs backing its regions, a copy a make-private drew, and an object's
    /// frames; and a grant's runs while their zero runs, before any record
    /// holds them ([`Self::charge_in_flight`]). Each is charged to a budget
    /// node. A run on the deferred list or in the store is not counted.
    #[must_use]
    pub fn held_pages(&self) -> u64
    {
        self.arena
            .frame_pages()
            .saturating_add(self.in_flight.load(Ordering::Relaxed))
    }

    /// Pool pages memmgr holds as its own metadata, charged to no node: the
    /// arena's pages, the process index's, the swap slot map's, the zero
    /// frames, and the pages retyped into its own kernel objects
    /// ([`Self::add_own_pages`]). None goes back to the pool but a zero
    /// frame a refused request took ([`Self::remove_zero_frame`]).
    #[must_use]
    pub const fn metadata_pages(&self) -> u64
    {
        self.arena
            .pages()
            .saturating_add(self.index.pages())
            .saturating_add(self.slots.pages())
            .saturating_add(self.zero_frame_count)
            .saturating_add(self.own_pages)
    }

    /// Count `pages` pool pages memmgr retyped into a kernel object of its
    /// own in [`Self::metadata_pages`]: a page-table or `CSpace` donation to
    /// itself, or its eviction worker's thread and Notification.
    pub const fn add_own_pages(&mut self, pages: u64)
    {
        self.own_pages = self.own_pages.saturating_add(pages);
    }

    /// Count `pages` pool pages donated to memmgr's own `CSpace`
    /// ([`Self::add_own_pages`]), which a selection inside another growth can
    /// make: [`Self::ensure_slots`] charges them to no region.
    pub const fn add_cspace_pages(&mut self, pages: u64)
    {
        self.add_own_pages(pages);
        self.cspace_pages = self.cspace_pages.saturating_add(pages);
    }

    /// Pool pages the compressed store holds, which count in `pool_total`
    /// beside the free pool, the deferred runs, the records' frames and the
    /// metadata.
    #[must_use]
    pub const fn store_pages(&self) -> u64
    {
        self.store_pages
    }

    /// Pages of the evicted chunks of every process that hold no frame of their
    /// own: compressed, writing after they were compressed, on disk or lost.
    #[must_use]
    pub const fn swapped_pages(&self) -> u64
    {
        self.swapped_pages
    }

    /// The subset of [`Self::swapped_pages`] in the chunks of committed
    /// regions, which `promised` holds again for their restores: the part of
    /// `promised` evicted committed chunks hold, the rest being committed
    /// pages never backed or discarded, and page-table and metadata bounds.
    #[must_use]
    pub const fn committed_swapped(&self) -> u64
    {
        self.committed_swapped
    }

    /// The subset of [`Self::swapped_pages`] in the chunks lent to the
    /// committed draws ([`Ledger::begin_evict`]), all of uncommitted regions:
    /// the restore headroom of growth counts them, the committed draws' floor
    /// does not ([`Self::draw_floor`]).
    #[must_use]
    pub const fn lent_pages(&self) -> u64
    {
        self.lent_pages
    }

    /// Evictions begun since the ledger was made, wrapping: the one way a
    /// chunk leaves the resident state, so a reader that finds the count the
    /// same at two reads knows no chunk began an eviction between them
    /// (`services/memmgr/docs/ipc-interface.md` § Label 6).
    #[must_use]
    pub const fn evictions(&self) -> u64
    {
        self.evictions
    }

    /// Raw chunks waiting for a swap slot: evicted raw ([`Ledger::finish_raw`])
    /// and not taken for a write since.
    #[must_use]
    pub const fn raw_chunks(&self) -> u64
    {
        self.raw_chunks
    }

    /// Pages of the evicted chunks (compressed, writing after they were
    /// compressed, on disk or lost) of the record `rec`, which its budget node stays charged for; 0 for a slot
    /// that holds no record.
    #[must_use]
    pub fn swapped_of(&self, rec: NodeIdx) -> u64
    {
        self.caps(rec).map_or(0, |c| c.swapped)
    }

    /// Pages the committed regions can still take from the pool
    /// ([`crate::commit`]).
    #[must_use]
    pub fn promised(&self) -> u64
    {
        self.promised.load(Ordering::Relaxed)
    }

    /// The overcommit allowance: the pages `promised` may exceed the free pool
    /// by, derived from the free swap slots and the chunks evicted and not on
    /// disk ([`commit::allowance`]); 0 while no swap service registered a
    /// slot (`services/memmgr/docs/memory-pool.md` § Commit, Overcommit).
    #[must_use]
    pub fn allowance(&self) -> u64
    {
        commit::allowance(
            self.slots.free(),
            self.swapped_pages,
            self.disk_pages,
            self.store_pages,
            self.committed_swapped,
        )
    }

    /// Whether `promised` may exceed the free pool: a swap service registered
    /// swap slots, which a registration never withdraws. The allowance can be
    /// spent to 0 while it does, the pool short of `promised` by what was
    /// promised past its frames, so the draws and eviction read this rather
    /// than the allowance (`services/memmgr/docs/memory-pool.md` § Commit,
    /// Overcommit).
    #[must_use]
    pub const fn overcommits(&self) -> bool
    {
        self.slots.total() != 0
    }

    /// The resident pages eviction may take ([`budget::evictable_resident`]):
    /// those of committed regions too while [`Self::overcommits`].
    #[must_use]
    pub const fn evict_scope(&self) -> budget::EvictScope
    {
        if self.overcommits()
        {
            budget::EvictScope::All
        }
        else
        {
            budget::EvictScope::Uncommitted
        }
    }

    /// The pages a commitment may still promise: the free pool a selection
    /// reaches ([`FreePool::selectable_pages`]) and the overcommit allowance,
    /// less `promised`, which a committed registration or growth reads
    /// ([`Ledger::admit_commit`]).
    #[must_use]
    pub fn promise_free(&self) -> u64
    {
        self.pool
            .selectable_pages()
            .saturating_add(self.allowance())
            .saturating_sub(self.promised())
    }

    /// Free pages no committed region is promised: the free pages a charge
    /// that takes frames now may take, which every other admission and the
    /// pressure level read. They are [`Ledger::promise_free`], and at most
    /// the free pool itself: with an allowance above 0 the free pool can be
    /// the lesser, and the growth floor stays one of free frames. Neither
    /// counts the run of a cache refill in flight, which no selection reaches
    /// (`services/memmgr/docs/memory-pool.md` § Per-CPU caches).
    #[must_use]
    pub fn uncommitted_free(&self) -> u64
    {
        self.uncommitted_free_at(self.pool.selectable_pages())
    }

    /// [`Self::uncommitted_free`] with `selectable` selectable pages, which a
    /// shared fault's take of cached pages checks its room against
    /// ([`FreePool::reserve_listed`]); it never falls as they rise.
    fn uncommitted_free_at(&self, selectable: u64) -> u64
    {
        selectable
            .saturating_add(self.allowance())
            .saturating_sub(self.promised())
            .min(selectable)
    }

    /// The pages a cache refill may take off the pool with the pressure level
    /// still `Normal` (`crate::normal_room`), out of the free pages outside
    /// `promised` ([`Self::uncommitted_free`]) of a pool of `pool_total`
    /// pages; so a refill takes no page a committed region is promised, nor
    /// one of the growth floor.
    #[must_use]
    pub fn normal_room(&self, pool_total: u64) -> u64
    {
        crate::normal_room(
            self.uncommitted_free(),
            pool_total,
            self.uncommitted_swapped(),
        )
    }

    /// The most pages a committed draw (a fault in a committed region, or a
    /// restore of a committed chunk, each drawing from `promised`, or of a
    /// lent chunk, [`Ledger::begin_evict`]) may take
    /// from the free pool: every free page while no swap service registered
    /// slots ([`Self::overcommits`]), else only those above `floor`, the
    /// allowance spent or not: for a budget node outside the system reserve,
    /// the committed draws' floor ([`Self::draw_floor`]), so the draws leave
    /// the reserve to the reserve nodes and the restore headroom of the
    /// chunks not lent to the restores of uncommitted chunks; 0 for a reserve
    /// node. That holds while the free
    /// frames cover `promised` too: the allowance lets admission leave fewer
    /// free frames than `promised` and the floor, so frames that cover
    /// `promised` can still be the reserve's and the headroom's, which a
    /// restore of an uncommitted chunk reads as free frames
    /// ([`Self::restore_fits`]). With no slot registered a draw takes its
    /// page off the free pool and `promised` alike, so it leaves the free
    /// pages outside `promised` as they were, the pool falls short of
    /// `promised` only by memmgr's own metadata, and a draw takes any free
    /// page, as every committed fault did before there was an allowance
    /// (`services/memmgr/docs/memory-pool.md` § Commit, Overcommit).
    #[must_use]
    pub fn draw_room(&self, floor: u64) -> u64
    {
        let free = self.pool.selectable_pages();
        if self.overcommits()
        {
            free.saturating_sub(floor)
        }
        else
        {
            free
        }
    }

    /// Whether memmgr evicts in the background for free frames
    /// (`services/memmgr/docs/memory-pool.md` § Eviction, Selection): the
    /// committed draws are short, the free pool not covering `promised` or a
    /// committed draw having found too few free pages since the draw room last
    /// opened ([`Self::note_short_draw`]), and the free frames stand at or
    /// below the growth floor `floor` and the hysteresis band `band`. Any
    /// evictable idle chunk is then a victim, a committed one included, since
    /// the draws need free frames alone, so write-out has chunks to take and
    /// frames come back for the committed draws. While the free pool covers
    /// `promised` only the growth floor keeps a draw short
    /// ([`Self::draw_room`]), and a frame eviction frees above it can go to
    /// the next admission as well, which a process draining the pool makes
    /// first; so eviction waits for a draw that found too few, and ends when
    /// the draw room opens.
    #[must_use]
    pub fn frames_short(&self, floor: u64, band: u64) -> bool
    {
        let free = self.pool.selectable_pages();
        (free < self.promised() || self.short.latched()) && free <= floor.saturating_add(band)
    }

    /// Whether a committed draw found too few free pages since the draw room
    /// last opened ([`Self::note_short_draw`]): memmgr evicts for frames
    /// until it opens (`ipc::memmgr_labels::QUERY_POOL_STATUS` `data[22]`).
    #[must_use]
    pub const fn draw_short(&self) -> bool
    {
        self.short.latched()
    }

    /// Record that a committed draw found too few free pages, so memmgr
    /// evicts for frames until the draw room opens ([`Self::frames_short`]);
    /// `spare`, a region and the base of a chunk of it, names the chunk its
    /// fault backs, which background eviction then does not take
    /// ([`ShortDraw::note`]).
    pub fn note_short_draw(&mut self, spare: Option<(NodeIdx, u64)>)
    {
        self.short.note(self.pass, spare);
    }

    /// Protect the committed or lent chunk of region `reg` at `base`, just
    /// restored, from background eviction until the draw room opens, while a
    /// committed draw is short ([`ShortDraw::protect`]).
    pub fn protect_restored(&mut self, reg: NodeIdx, base: u64)
    {
        self.short.protect(reg, base);
    }

    /// Whether the short draw protects the chunk of region `reg` at `base`
    /// from background eviction ([`ShortDraw::protects`]).
    #[must_use]
    pub fn short_draw_protects(&self, reg: NodeIdx, base: u64) -> bool
    {
        self.short.protects(reg, base)
    }

    /// How background eviction weighs the victim `v` in a pool of
    /// `pool_total` pages at pressure `level`, with `band` the band above
    /// the growth floor within which it evicts for frames
    /// ([`crate::short_draw::take`]).
    #[must_use]
    pub fn weigh(&self, v: &Victim, pool_total: u64, level: PressureLevel, band: u64) -> Weighed
    {
        let above_floor = self.above_floor(v.rec, v.reg, v.page_base);
        Weighed {
            age: self.chunk_at(v.reg, v.page_base).age(),
            background: self.evicts_in_background(v.rec, v.reg, pool_total, level, band),
            opens: self.frames_short(self.growth_floor(pool_total), band)
                && self.evicting_opens(v.rec, v.reg, pool_total)
                && above_floor,
            protected: self.short.protects(v.reg, v.page_base),
            above_floor,
        }
    }

    /// Record that background eviction found the victim weighed `w`: one
    /// that holds off a short draw's taking a chunk accessed since the last
    /// sweep ([`Weighed::holds_off_hot`]) restarts that wait
    /// ([`ShortDraw::note_aged_victim`]).
    pub fn note_found(&mut self, w: &Weighed)
    {
        if w.holds_off_hot()
        {
            self.short.note_aged_victim(self.pass);
        }
    }

    /// Whether background eviction may take, for a short draw, a chunk
    /// accessed since the last sweep: a whole clock pass has ended with no
    /// victim that holds off a hot one ([`Weighed::holds_off_hot`],
    /// [`ShortDraw::takes_hot`]).
    #[must_use]
    pub const fn short_draw_takes_hot(&self) -> bool
    {
        self.short.takes_hot(self.pass)
    }

    /// Record that the draw room opened, room for any one committed draw
    /// (`ipc::memmgr_labels::QUERY_POOL_STATUS` `data[16]`): a committed
    /// draw short since is noted again ([`Self::note_short_draw`]).
    pub fn clear_short_draw(&mut self)
    {
        self.short.clear();
    }

    /// The free pages outside `promised` that a charge to a node outside the
    /// system reserve must leave in a pool of `pool_total` pages: the reserve,
    /// and the restore headroom while chunks of uncommitted regions are
    /// evicted, compressed, writing or on disk ([`Self::uncommitted_swapped`];
    /// [`budget::growth_floor`]), lent chunks included. A committed chunk's
    /// restore is a committed draw, from `promised`, so its pages take no
    /// headroom.
    #[must_use]
    pub const fn growth_floor(&self, pool_total: u64) -> u64
    {
        budget::growth_floor(pool_total, self.uncommitted_swapped())
    }

    /// The free pages a committed draw for a node outside the system reserve
    /// leaves in a pool of `pool_total` pages ([`Self::draw_room`]): the
    /// reserve, and the restore headroom of the swapped chunks of uncommitted
    /// regions not lent ([`Self::lent_pages`]). A lent chunk's restore is a
    /// committed draw, so its pages take no part of the headroom the committed
    /// draws leave, and its eviction opens the draw room by the frames it
    /// frees while the growth floor rises by its pages as for any uncommitted
    /// eviction (`services/memmgr/docs/memory-pool.md` § Eviction, Lent
    /// chunks). It is at most the growth floor.
    #[must_use]
    pub const fn draw_floor(&self, pool_total: u64) -> u64
    {
        budget::growth_floor(pool_total, self.draw_swapped())
    }

    /// Whether the restore headroom the committed draws leave
    /// ([`Self::draw_floor`]) is full in a pool of `pool_total` pages: an
    /// uncommitted chunk's eviction then frees pages above the draw floor,
    /// and none is lent.
    #[must_use]
    pub const fn draw_headroom_full(&self, pool_total: u64) -> bool
    {
        budget::restore_headroom(pool_total, self.draw_swapped())
            >= budget::reserve_pages(pool_total)
    }

    /// The swapped pages of uncommitted regions not lent, whose restores the
    /// committed draws leave headroom for ([`Self::draw_floor`]).
    const fn draw_swapped(&self) -> u64
    {
        self.uncommitted_swapped().saturating_sub(self.lent_pages)
    }

    /// The pressure level after `prev` in a pool of `pool_total` pages
    /// ([`crate::pressure_level`]): for the free pages outside `promised`
    /// ([`Self::uncommitted_free`]) against the growth floor, whose restore
    /// headroom counts the swapped pages of uncommitted regions
    /// ([`Self::uncommitted_swapped`]), so the level reads `CRITICAL` exactly
    /// where a charge outside the reserve is refused.
    #[must_use]
    pub fn pressure_level(&self, prev: PressureLevel, pool_total: u64) -> PressureLevel
    {
        crate::pressure_level(
            prev,
            self.uncommitted_free(),
            pool_total,
            self.uncommitted_swapped(),
        )
    }

    /// Whether the draw room is open in a pool of `pool_total` pages: the
    /// free pages a committed draw for a node outside the system reserve may
    /// take ([`Self::draw_room`] above [`Self::draw_floor`]) are
    /// [`DEMAND_CHUNK_PAGES`] or more, room for any one committed draw, a
    /// fault's or a committed chunk's restore, so a fault declined as a commit
    /// overrun that is resumed on the opening finds its draw there
    /// (`ipc::memmgr_labels::QUERY_POOL_STATUS` `data[16]`).
    #[must_use]
    pub fn draw_open(&self, pool_total: u64) -> bool
    {
        self.draw_room(self.draw_floor(pool_total)) >= u64::from(DEMAND_CHUNK_PAGES)
    }

    /// What a turn reads after `last`, the state the last turn recorded, in a
    /// pool of `pool_total` pages: the level after `last`'s
    /// ([`Self::pressure_level`]) and whether the draw room is open
    /// ([`Self::draw_open`]). [`PressureState::signal`] gives what the turn
    /// signals (`services/memmgr/docs/memory-pool.md` § Memory pressure).
    #[must_use]
    pub fn pressure_state(&self, last: PressureState, pool_total: u64) -> PressureState
    {
        PressureState {
            level: self.pressure_level(last.level, pool_total),
            draw_open: self.draw_open(pool_total),
        }
    }

    /// Whether the free pool admits the restore of `pages` pages of an
    /// evicted chunk of an uncommitted region for a budget node that must
    /// leave `reserve` free pages (0 for a reserve node). Its pages are
    /// charged already. While no swap service has registered slots the
    /// allowance stays 0 and the restore lowers the free pages outside
    /// `promised` by its pages, so it reads those ([`Self::uncommitted_free`]),
    /// which keeps a frame for every promised page. While one has, it leaves
    /// the pages a commitment may still promise ([`Self::promise_free`]) as
    /// they were, since the allowance offers again the swap they took, and
    /// takes frames alone: it reads the free frames, since the free pages
    /// outside `promised` can stand below the growth floor while the allowance
    /// bounds them, the evictions that raised the restore headroom having
    /// freed frames alone.
    #[must_use]
    pub fn restore_fits(&self, pages: u64, reserve: u64) -> bool
    {
        let free = if self.overcommits()
        {
            self.pool.selectable_pages()
        }
        else
        {
            self.uncommitted_free()
        };
        free >= pages.saturating_add(reserve)
    }

    /// The pages of the evicted chunks of uncommitted regions, compressed,
    /// writing or on disk, whose restores the restore headroom keeps free
    /// pages for: the swapped pages less those of committed regions, lent
    /// chunks included ([`Self::lent_pages`]).
    #[must_use]
    pub const fn uncommitted_swapped(&self) -> u64
    {
        self.swapped_pages.saturating_sub(self.committed_swapped)
    }

    /// The record slot keyed by `badge`, the badge of a process, unless its
    /// teardown has begun ([`Self::begin_teardown`]): a dying record is
    /// found by its teardown alone ([`Self::find_dying`]).
    #[must_use]
    pub fn find(&self, badge: u64) -> Option<NodeIdx>
    {
        self.find_any(badge)
            .filter(|&rec| self.record(rec).is_some_and(|r| !r.region_ids.dying()))
    }

    /// The record slot keyed by `badge`, as [`Ledger::find`], moved to the
    /// head of its index chain ([`ProcessIndex::find_front`]): for a fault's
    /// and a grant's lookup of their caller, so the lookup's cost does not
    /// follow which badges share its bucket.
    pub fn find_front(&mut self, badge: u64) -> Option<NodeIdx>
    {
        self.index
            .find_front(&mut self.arena, badge)
            .filter(|&rec| self.record(rec).is_some_and(|r| !r.region_ids.dying()))
    }

    /// The slot of the dying record keyed by `badge`, for its teardown
    /// ([`Self::teardown`]).
    #[must_use]
    pub fn find_dying(&self, badge: u64) -> Option<NodeIdx>
    {
        self.find_any(badge)
            .filter(|&rec| self.record(rec).is_some_and(|r| r.region_ids.dying()))
    }

    /// The record slot keyed by `badge`, dying or not: for the ledger's own
    /// unlinks from its lists.
    fn find_any(&self, badge: u64) -> Option<NodeIdx>
    {
        self.index
            .find(&self.arena, badge)
            .filter(|&rec| self.record(rec).is_some())
    }

    /// The record in slot `rec`.
    #[must_use]
    pub fn record(&self, rec: NodeIdx) -> Option<ProcessRecord>
    {
        match self.arena.get(rec).node
        {
            Node::Process(r) => Some(r),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
            | Node::Deferred(_)
            | Node::Budget(_)
            | Node::Region(_)
            | Node::Frame(_)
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

    /// The region node in slot `reg`.
    fn region_node(&self, reg: NodeIdx) -> Option<RegionNode>
    {
        match self.arena.get(reg).node
        {
            Node::Region(r) => Some(r),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
            | Node::Deferred(_)
            | Node::Budget(_)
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
            | Node::Badge(_)
            | Node::Owned(_)
            | Node::Cells(_)
            | Node::Holder(_)
            | Node::Reserve(_) => None,
        }
    }

    /// The commitment in slot `at`, or `None` when it holds none (an
    /// uncommitted region's [`NODE_NULL`]).
    fn commit_at(&self, at: NodeIdx) -> Option<Commitment>
    {
        match self.arena.get(at).node
        {
            Node::Commit(c) => Some(c),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
            | Node::Deferred(_)
            | Node::Budget(_)
            | Node::Region(_)
            | Node::Frame(_)
            | Node::Process(_)
            | Node::ChunkDir(_)
            | Node::Chunk(_)
            | Node::Caps(_)
            | Node::Handle(_)
            | Node::Limit(_)
            | Node::Disk(_)
            | Node::Object(_)
            | Node::ZeroFrame(_)
            | Node::Reclaim(_)
            | Node::Cache(_)
            | Node::Badge(_)
            | Node::Owned(_)
            | Node::Grant(_)
            | Node::Cells(_)
            | Node::Holder(_)
            | Node::Reserve(_) => None,
        }
    }

    /// The commitment of the region in slot `reg`: `None` for an uncommitted
    /// region, or a slot that holds no region.
    #[must_use]
    pub fn commitment(&self, reg: NodeIdx) -> Option<Commitment>
    {
        self.commit_at(self.region_node(reg)?.commit)
    }

    /// Rewrite the commitment of the committed region `reg` to `c`. A region
    /// that is not committed, or a slot that holds no region, is left alone.
    fn set_commitment(&mut self, reg: NodeIdx, c: Commitment)
    {
        if let Some(node) = self.region_node(reg)
            && self.commit_at(node.commit).is_some()
        {
            self.arena.set_node(node.commit, Node::Commit(c));
        }
    }

    fn set_record(&mut self, rec: NodeIdx, r: ProcessRecord)
    {
        self.arena.set_node(rec, Node::Process(r));
    }

    /// The caps memmgr holds for the record `rec`.
    #[must_use]
    pub fn caps(&self, rec: NodeIdx) -> Option<ProcessCaps>
    {
        match self.arena.get(self.record(rec)?.caps).node
        {
            Node::Caps(c) => Some(c),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
            | Node::Deferred(_)
            | Node::Budget(_)
            | Node::Region(_)
            | Node::Frame(_)
            | Node::Process(_)
            | Node::ChunkDir(_)
            | Node::Chunk(_)
            | Node::Commit(_)
            | Node::Handle(_)
            | Node::Limit(_)
            | Node::Disk(_)
            | Node::Object(_)
            | Node::ZeroFrame(_)
            | Node::Reclaim(_)
            | Node::Badge(_)
            | Node::Owned(_)
            | Node::Cache(_)
            | Node::Grant(_)
            | Node::Cells(_)
            | Node::Holder(_)
            | Node::Reserve(_) => None,
        }
    }

    /// Rewrite the caps of `rec` with `f`. Returns `false`, changing nothing,
    /// when `rec` holds no record.
    fn update_caps(&mut self, rec: NodeIdx, f: impl FnOnce(&mut ProcessCaps)) -> bool
    {
        let (Some(r), Some(mut c)) = (self.record(rec), self.caps(rec))
        else
        {
            return false;
        };
        f(&mut c);
        self.arena.set_node(r.caps, Node::Caps(c));
        true
    }

    /// Add a record for `badge` with empty lists and no caps, charged to a new
    /// budget node made for `spec` ([`budget::create`]).
    ///
    /// # Errors
    /// [`NodeError::Parent`] for a parent the node cannot take;
    /// [`NodeError::Depth`] for a parent already [`budget::MAX_NODE_DEPTH`]
    /// deep; [`NodeError::NoSlot`] when the arena has fewer than the
    /// [`PROCESS_SLOTS`] free slots outside its reserve the record, its caps,
    /// its node of the record tree and its budget node take, or the index has
    /// no bucket storage. Nothing is left allocated then.
    pub fn insert_process(&mut self, badge: u64, spec: NodeSpec) -> Result<NodeIdx, NodeError>
    {
        if self.arena.available() < PROCESS_SLOTS
        {
            return Err(NodeError::NoSlot);
        }
        let node = budget::create(&mut self.arena, spec)?;
        let no_caps = Node::Caps(ProcessCaps {
            aspace: 0,
            pressure: 0,
            pressure_bits: PressureBits::default(),
            handles: NODE_NULL,
            limits: NODE_NULL,
            swapped: 0,
        });
        let Some(caps) = self.arena.alloc(no_caps, NODE_NULL)
        else
        {
            budget::unref(&mut self.arena, node);
            return Err(NodeError::NoSlot);
        };
        let record = Node::Process(ProcessRecord {
            badge,
            frame_head: NODE_NULL,
            region_root: NODE_NULL,
            caps,
            region_ids: RegionIds::FIRST,
            budget: node,
        });
        let Some(rec) = self.arena.alloc(record, NODE_NULL)
        else
        {
            self.arena.free(caps);
            budget::unref(&mut self.arena, node);
            return Err(NodeError::NoSlot);
        };
        let Some(link) = self
            .arena
            .alloc(Node::Badge(BadgeLink::new(badge, rec)), NODE_NULL)
        else
        {
            self.arena.free(rec);
            self.arena.free(caps);
            budget::unref(&mut self.arena, node);
            return Err(NodeError::NoSlot);
        };
        if !self.index.insert(&mut self.arena, rec)
        {
            self.arena.free(link);
            self.arena.free(rec);
            self.arena.free(caps);
            budget::unref(&mut self.arena, node);
            return Err(NodeError::NoSlot);
        }
        self.records = aa::insert::<BadgeLink, _>(&mut self.arena, self.records, link);
        Ok(rec)
    }

    /// The budget node of the record `rec`.
    #[must_use]
    pub fn budget(&self, rec: NodeIdx) -> Option<BudgetNode>
    {
        budget::node(&self.arena, self.record(rec)?.budget)
    }

    /// The counters of the budget node of the record `rec`
    /// ([`budget::BudgetCells`]).
    #[must_use]
    pub fn counts(&self, rec: NodeIdx) -> Option<BudgetCells>
    {
        let node = self.record(rec)?.budget;
        budget::node(&self.arena, node).map(|_| budget::counts(&self.arena, node))
    }

    /// Whether `pages` more may be charged to the budget node of `rec`, beside
    /// `pending` pages taken from the pool for it and not yet charged, against
    /// the free pages outside `promised`, of which a charge to a node outside
    /// the system reserve must leave `reserve` ([`Self::growth_floor`];
    /// [`budget::admit`]). A record that does
    /// not exist admits nothing.
    ///
    /// # Errors
    /// [`ChargeError::Limit`] or [`ChargeError::Reserve`].
    pub fn admit(
        &self,
        rec: NodeIdx,
        pages: u64,
        pending: u64,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        let node = self.record(rec).ok_or(ChargeError::Limit)?.budget;
        self.admit_node(node, pages, pending, reserve)
    }

    /// [`Ledger::admit`] for the budget node `node`: whether `pages` more
    /// may be charged to it, beside `pending` pages taken from the pool for
    /// it and not yet charged, against its chain's max and the free pages
    /// outside `promised`, of which a charge to a node outside the system
    /// reserve must leave `reserve`. A grant charged to a node handle's node
    /// is admitted here ([`Ledger::push_grant`]).
    ///
    /// # Errors
    /// [`ChargeError::Limit`] or [`ChargeError::Reserve`].
    pub fn admit_node(
        &self,
        node: NodeIdx,
        pages: u64,
        pending: u64,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        budget::admit(
            &self.arena,
            node,
            pages,
            pending,
            self.uncommitted_free(),
            reserve,
        )
    }

    /// Whether the growth `need` of a committed region of `rec` may be
    /// committed, with `reserve` the free pages a charge to a node outside the
    /// system reserve must leave ([`Self::growth_floor`]): its data pages and
    /// page-table reservation charged to the budget node of `rec`, and those
    /// and its metadata bound taken from the pages a commitment may still
    /// promise ([`Self::promise_free`]; [`budget::admit`]). A commitment takes
    /// no frame when it is made, so the overcommit allowance counts here
    /// whole. A record that does not exist admits nothing.
    ///
    /// # Errors
    /// [`ChargeError::Limit`] or [`ChargeError::Reserve`].
    pub fn admit_commit(
        &self,
        rec: NodeIdx,
        need: CommitNeed,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        let node = self.record(rec).ok_or(ChargeError::Limit)?.budget;
        self.admit_need(node, need, 0, reserve)
    }

    /// [`Self::admit_commit`] for the budget node `node`, with `meta` pages
    /// of metadata charged beside the commitment `need` ([`budget::meta_cost`]).
    fn admit_need(
        &self,
        node: NodeIdx,
        need: CommitNeed,
        meta: u64,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        let free = self.promise_free();
        if free < need.meta
        {
            return Err(ChargeError::Reserve);
        }
        budget::admit(
            &self.arena,
            node,
            need.charged().saturating_add(meta),
            0,
            free.saturating_sub(need.meta),
            reserve,
        )
    }

    /// Whether a region of `len` bytes, committed as `commit`, may be
    /// registered for `rec` ([`Self::add_region`]), with `reserve` the free
    /// pages a charge to a node outside the system reserve must leave
    /// ([`Self::growth_floor`]): the pages its slots add to the metadata
    /// charged to the record's budget node ([`budget::meta_cost`] of
    /// [`region_slots`]), and for a committed region its commitment as
    /// [`Self::admit_commit`] admits it, against the chain's max and the free
    /// pages. Slots that fit the pages already charged admit at once. A record
    /// that does not exist admits nothing.
    ///
    /// # Errors
    /// [`ChargeError::Limit`] or [`ChargeError::Reserve`].
    pub fn admit_region(
        &self,
        rec: NodeIdx,
        len: u64,
        commit: Commit,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        let node = self.record(rec).ok_or(ChargeError::Limit)?.budget;
        let meta = budget::meta_cost(&self.arena, node, region_slots(commit));
        if commit == Commit::Committed
        {
            self.admit_need(node, commit::grow_need(0, len), meta, reserve)
        }
        else if meta == 0
        {
            Ok(())
        }
        else
        {
            budget::admit(&self.arena, node, meta, 0, self.uncommitted_free(), reserve)
        }
    }

    /// The most pages, up to `want`, that may be charged to the budget node of
    /// `rec`, against the free pages outside `promised`, of which a charge to
    /// a node outside the system reserve must leave `reserve`
    /// ([`Self::growth_floor`]; [`budget::admissible`]). A
    /// record that does not exist admits nothing.
    ///
    /// # Errors
    /// [`ChargeError::Limit`] or [`ChargeError::Reserve`].
    pub fn admissible(&self, rec: NodeIdx, want: u64, reserve: u64) -> Result<u64, ChargeError>
    {
        let node = self.record(rec).ok_or(ChargeError::Limit)?.budget;
        budget::admissible(&self.arena, node, want, self.uncommitted_free(), reserve)
    }

    /// Set the max of the budget node of `rec` ([`budget::set_max`]).
    pub fn set_max(&mut self, rec: NodeIdx, max: u64)
    {
        if let Some(r) = self.record(rec)
        {
            budget::set_max(&mut self.arena, r.budget, max);
        }
    }

    // ── Budget-node handles ─────────────────────────────────────────────────

    /// The handle state in slot `h`; `None` for a state dropped and queued
    /// for its holders' sends ([`Self::drop_handle`]), which names no node.
    #[must_use]
    pub fn handle(&self, h: NodeIdx) -> Option<NodeHandle>
    {
        match self.arena.get(h).node
        {
            Node::Handle(s) => (s.node != NODE_NULL).then_some(s),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
            | Node::Deferred(_)
            | Node::Budget(_)
            | Node::Region(_)
            | Node::Frame(_)
            | Node::Process(_)
            | Node::ChunkDir(_)
            | Node::Chunk(_)
            | Node::Caps(_)
            | Node::Commit(_)
            | Node::Limit(_)
            | Node::Disk(_)
            | Node::Object(_)
            | Node::ZeroFrame(_)
            | Node::Badge(_)
            | Node::Owned(_)
            | Node::Reclaim(_)
            | Node::Cache(_)
            | Node::Grant(_)
            | Node::Cells(_)
            | Node::Holder(_)
            | Node::Reserve(_) => None,
        }
    }

    /// The limit-event registration in slot `reg`, or `None` when `reg`
    /// holds none.
    #[must_use]
    pub fn limit_reg(&self, reg: NodeIdx) -> Option<LimitReg>
    {
        match self.arena.get(reg).node
        {
            Node::Limit(l) => Some(l),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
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
            | Node::Disk(_)
            | Node::Object(_)
            | Node::Badge(_)
            | Node::Owned(_)
            | Node::ZeroFrame(_)
            | Node::Reclaim(_)
            | Node::Cache(_)
            | Node::Grant(_)
            | Node::Cells(_)
            | Node::Holder(_)
            | Node::Reserve(_) => None,
        }
    }

    /// The handle-state slot keyed by `badge`, the badge of a node handle,
    /// unless the teardown of the process that owns it has begun
    /// ([`Self::begin_teardown`]): from then on a request finds nothing the
    /// dying process owns, as once its teardown has dropped it.
    #[must_use]
    pub fn find_handle(&self, badge: u64) -> Option<NodeIdx>
    {
        self.index.find(&self.arena, badge).filter(|&h| {
            self.handle(h)
                .is_some_and(|s| self.find_dying(s.owner).is_none())
        })
    }

    /// Whether `badge` keys a record or a handle state.
    #[must_use]
    pub fn key_in_use(&self, badge: u64) -> bool
    {
        self.index.find(&self.arena, badge).is_some()
    }

    /// The handle-state slot of the budget node `node`, named by its reclaim
    /// state ([`budget::Reclaim::handle`]), or `None` when it has none.
    #[must_use]
    pub fn node_handle(&self, node: NodeIdx) -> Option<NodeIdx>
    {
        let h = budget::reclaim(&self.arena, node)?.handle;
        self.handle(h).map(|_| h)
    }

    /// Give the budget node of the record `rec` handle state keyed by
    /// `key` (a badge no slot is keyed by), owned by `rec`, holding a
    /// reference on the node. Returns the state's slot: the node's existing
    /// one when it has handle state already.
    ///
    /// # Errors
    /// [`NodeError::Parent`] when `rec` holds no record;
    /// [`NodeError::NoSlot`] when the arena has fewer than the
    /// [`HANDLE_SLOTS`] free slots outside its reserve the state and its owned
    /// link take, or the index no bucket storage.
    pub fn attach_record_handle(&mut self, rec: NodeIdx, key: u64) -> Result<NodeIdx, NodeError>
    {
        let node = self.record(rec).ok_or(NodeError::Parent)?.budget;
        if let Some(h) = self.node_handle(node)
        {
            return Ok(h);
        }
        let mut b = budget::node(&self.arena, node).ok_or(NodeError::Parent)?;
        let h = self.attach(rec, node, key)?;
        b.refs = b.refs.saturating_add(1);
        self.arena.set_node(node, Node::Budget(b));
        Ok(h)
    }

    /// Make a sub-node under the budget node `parent`, in the system reserve
    /// when `membership` is [`Membership::Reserve`] and outside it otherwise, with the max `max`
    /// clamped as [`budget::create`] clamps it, and give it handle state
    /// keyed by `key` (a badge no slot is keyed by), owned by the record
    /// `owner`. A reserve sub-node needs a reserve parent and a finite max,
    /// which bounds what its subtree can take of the reserve and which it
    /// keeps ([`Self::set_node_max`]). The node's one
    /// reference is its handle state's, so it lives until that state is
    /// dropped and then while a child node or a charge refers to it. Returns
    /// the state's slot.
    ///
    /// # Errors
    /// [`NodeError::Parent`] when `parent` is not a budget node or `owner`
    /// holds no record, or a reserve sub-node is asked for with no max or
    /// under a parent outside the reserve; [`NodeError::Depth`] for a parent
    /// already [`budget::MAX_NODE_DEPTH`] deep; [`NodeError::NoSlot`] when the arena has fewer than
    /// the [`SUB_NODE_SLOTS`] free slots outside its reserve the node and its
    /// handle state take, or the index has no bucket storage. Nothing changes
    /// then.
    pub fn create_sub_node(
        &mut self,
        owner: NodeIdx,
        parent: NodeIdx,
        max: u64,
        key: u64,
        membership: Membership,
    ) -> Result<NodeIdx, NodeError>
    {
        let reserve = membership == Membership::Reserve;
        if self.record(owner).is_none() || (reserve && max == crate::NO_MAX)
        {
            return Err(NodeError::Parent);
        }
        if self.arena.available() < SUB_NODE_SLOTS
        {
            return Err(NodeError::NoSlot);
        }
        let node = budget::create(
            &mut self.arena,
            NodeSpec {
                parent,
                max,
                reserve,
            },
        )?;
        budget::charge_sub_node(&mut self.arena, node);
        // The charge took room from the parent's chain: the max stays within
        // what is left, as `budget::create` clamped it.
        let clamped = budget::clamp_max(&self.arena, node, max);
        if clamped != max
        {
            budget::set_max(&mut self.arena, node, clamped);
        }
        if reserve
        {
            budget::set_bounded(&mut self.arena, node);
        }
        self.attach(owner, node, key).inspect_err(|_| {
            budget::unref(&mut self.arena, node);
        })
    }

    /// Allocate handle state for `node` keyed by `key`, index it, link it
    /// first on the owner `rec`'s list and name it from the node's reclaim
    /// state ([`budget::set_handle`]). The reference on the node is the caller's to account.
    fn attach(&mut self, rec: NodeIdx, node: NodeIdx, key: u64) -> Result<NodeIdx, NodeError>
    {
        let r = self.record(rec).ok_or(NodeError::Parent)?;
        if self.caps(rec).is_none()
        {
            return Err(NodeError::Parent);
        }
        if self.arena.available() < HANDLE_SLOTS
        {
            return Err(NodeError::NoSlot);
        }
        let state = Node::Handle(NodeHandle {
            key,
            node,
            owner: r.badge,
            limit: NODE_NULL,
            owned: NODE_NULL,
            holders: NODE_NULL,
        });
        let h = self
            .arena
            .alloc(state, NODE_NULL)
            .ok_or(NodeError::NoSlot)?;
        if !self.index.insert(&mut self.arena, h)
        {
            self.arena.free(h);
            return Err(NodeError::NoSlot);
        }
        let Some(link) = self.link_owned(rec, h)
        else
        {
            let _ = self.index.remove(&mut self.arena, key);
            self.arena.free(h);
            return Err(NodeError::NoSlot);
        };
        if let Some(mut s) = self.handle(h)
        {
            s.owned = link;
            self.arena.set_node(h, Node::Handle(s));
        }
        budget::set_handle(&mut self.arena, node, h);
        Ok(h)
    }

    /// Drop the handle state in slot `h`: unindex it, so every handle
    /// carrying its key is refused from then on, unlink it from its owner's
    /// list, take its limit registration off, and drop its reference on its
    /// node, which frees the node when no record, child node or charge refers
    /// to it any more ([`budget::unref`]). A grant charged to the node keeps
    /// its charge there, and the node with it, until its holder lets it go.
    /// A state with no holder is freed; one with holders is detached (no
    /// lookup finds it, [`Self::handle`] included) and queued with its holder
    /// links, for the retire step to send each holder its donation-end
    /// Notification and free the links a bounded batch at a time
    /// ([`Self::retire_released`]). Returns the limit cap, `0` for none, for
    /// the caller to delete; `None` when `h` holds no handle state.
    pub fn drop_handle(&mut self, h: NodeIdx) -> Option<u64>
    {
        let s = self.handle(h)?;
        let limit = self.clear_limit(h);
        let _ = self.index.remove(&mut self.arena, s.key);
        self.unlink_owned(s.owner, s.owned);
        if s.holders == NODE_NULL
        {
            self.arena.free(h);
        }
        else
        {
            self.arena.set_node(
                h,
                Node::Handle(NodeHandle {
                    key: 0,
                    node: NODE_NULL,
                    limit: NODE_NULL,
                    owned: self.released,
                    ..s
                }),
            );
            self.released = h;
        }
        if budget::node(&self.arena, s.node).is_some()
        {
            budget::set_handle(&mut self.arena, s.node, NODE_NULL);
            budget::unref(&mut self.arena, s.node);
        }
        Some(limit)
    }

    /// One step of the retire step's work on the node handle states dropped
    /// with holders ([`Self::drop_handle`]), at most `steps` of them: each
    /// takes the first holder link of the first state, calls `send` with the
    /// cap and bits of that holder's donation-end registration when it has
    /// one ([`Self::set_donation_end`]), and frees the link, or frees a state
    /// left with no link. A holder whose process is gone, or dying, is sent
    /// nothing. Returns the steps taken.
    pub fn retire_released(&mut self, steps: u64, mut send: impl FnMut(u64, u64)) -> u64
    {
        let mut taken: u64 = 0;
        while taken < steps
        {
            let h = self.released;
            let Node::Handle(mut s) = self.arena.get(h).node
            else
            {
                // An entry that is no handle state cannot arise; cut the list
                // there rather than loop on it.
                self.released = NODE_NULL;
                break;
            };
            taken = taken.saturating_add(1);
            // The tree is taken whole and nothing else reaches it, so the
            // rest need not stay balanced ([`aa::pop_first`]).
            let Some((link, rest)) = aa::pop_first::<HolderLink, _>(&mut self.arena, s.holders)
            else
            {
                self.released = s.owned;
                self.arena.free(h);
                continue;
            };
            if let Some((hl, _, _)) = aa::read::<HolderLink, _>(&self.arena, link)
                && let Some((_, l)) = self
                    .find(hl.badge)
                    .and_then(|rec| self.donation_end_reg(rec))
            {
                send(l.cap, l.bits);
            }
            s.holders = rest;
            self.arena.set_node(h, Node::Handle(s));
            self.arena.free(link);
        }
        taken
    }

    /// Whether the retire step has work: a memory object to retire
    /// ([`Self::retire_drained`]) or a dropped node handle state's holders
    /// ([`Self::retire_released`]).
    #[must_use]
    pub fn retire_due(&self) -> bool
    {
        self.draining != NODE_NULL || self.released != NODE_NULL
    }

    /// Link the handle state `state`, a node handle state or a memory object,
    /// first on the list of the record `rec`: a new [`OwnedLink`] slot,
    /// which the caller records in the state ([`NodeHandle::owned`],
    /// [`MemObject::owned`]). `None`, changing nothing, when the arena has
    /// no free slot outside its reserve or `rec` holds no record.
    fn link_owned(&mut self, rec: NodeIdx, state: NodeIdx) -> Option<NodeIdx>
    {
        let head = self.caps(rec)?.handles;
        let link = self.arena.alloc(
            Node::Owned(OwnedLink {
                state,
                prev: NODE_NULL,
            }),
            head,
        )?;
        if let Node::Owned(o) = self.arena.get(head).node
        {
            self.arena
                .set_node(head, Node::Owned(OwnedLink { prev: link, ..o }));
        }
        self.update_caps(rec, |c| c.handles = link);
        Some(link)
    }

    /// Unlink the [`OwnedLink`] slot `link` from the list of the process
    /// `owner` and free it, in O(1): the link names the one before it and
    /// its slot the one after. A slot that holds no link is left alone.
    fn unlink_owned(&mut self, owner: u64, link: NodeIdx)
    {
        let Node::Owned(o) = self.arena.get(link).node
        else
        {
            return;
        };
        let next = self.arena.get(link).next;
        if let Node::Owned(n) = self.arena.get(next).node
        {
            self.arena
                .set_node(next, Node::Owned(OwnedLink { prev: o.prev, ..n }));
        }
        if o.prev != NODE_NULL
        {
            self.arena.set_next(o.prev, next);
        }
        else if let Some(rec) = self.find_any(owner)
        {
            self.update_caps(rec, |c| c.handles = next);
        }
        self.arena.free(link);
    }

    /// Drop the handle state that the first link on the list of the record
    /// `rec`, `link`, names: a node handle state ([`Ledger::drop_handle`]),
    /// calling `release` with its limit cap when it has one, or a memory
    /// object's ([`Ledger::release_object`]), which retires once no region
    /// attaches it. Either unlinks and frees `link`. One step of a teardown
    /// ([`Self::teardown`]).
    fn drop_first_owned(&mut self, rec: NodeIdx, link: NodeIdx, release: &mut impl FnMut(u64))
    {
        let h = if let Node::Owned(o) = self.arena.get(link).node
        {
            o.state
        }
        else
        {
            NODE_NULL
        };
        if self.release_object(h)
        {
            return;
        }
        match self.drop_handle(h)
        {
            Some(0) =>
            {}
            Some(cap) => release(cap),
            None =>
            {
                // A list entry that names no handle state cannot arise; cut
                // the list there rather than loop on it.
                self.update_caps(rec, |c| c.handles = NODE_NULL);
            }
        }
    }

    /// Register `cap` as the limit Notification of the handle state `h`,
    /// signalled with `bits`, made by the record `by`, with which it goes
    /// ([`Ledger::teardown`]), in place of any earlier registration on `h`.
    /// Returns the cap it replaces, `0` for none, for the caller to delete.
    ///
    /// # Errors
    /// [`NodeError::Parent`] when `h` holds no handle state or `by` no
    /// record; [`NodeError::NoSlot`] when the arena has no free slot outside
    /// its reserve. The earlier registration stands then.
    pub fn set_limit(
        &mut self,
        h: NodeIdx,
        by: NodeIdx,
        cap: u64,
        bits: u64,
    ) -> Result<u64, NodeError>
    {
        let mut s = self.handle(h).ok_or(NodeError::Parent)?;
        if self.caps(by).is_none()
        {
            return Err(NodeError::Parent);
        }
        let reg = self
            .arena
            .alloc(
                Node::Limit(LimitReg {
                    cap,
                    bits,
                    handle: h,
                    by,
                    by_next: NODE_NULL,
                    by_prev: NODE_NULL,
                }),
                NODE_NULL,
            )
            .ok_or(NodeError::NoSlot)?;
        // After the donation-end registration, which stays the head.
        let after = self
            .donation_end_reg(by)
            .map_or(NODE_NULL, |(head, _)| head);
        self.link_limit(by, reg, after);
        let prior = self.clear_limit(h);
        s.limit = reg;
        self.arena.set_node(h, Node::Handle(s));
        Ok(prior)
    }

    /// Take the limit registration off the handle state `h`: unlink it from
    /// its registrant's list and free its slot. Returns its cap, `0` when `h`
    /// has none, for the caller to delete.
    fn clear_limit(&mut self, h: NodeIdx) -> u64
    {
        let Some(mut s) = self.handle(h)
        else
        {
            return 0;
        };
        let Some(l) = self.limit_reg(s.limit)
        else
        {
            return 0;
        };
        let reg = s.limit;
        s.limit = NODE_NULL;
        self.arena.set_node(h, Node::Handle(s));
        self.unlink_limit(reg, l);
        self.arena.free(reg);
        l.cap
    }

    /// Link the registration `reg` into the list of the record `by`, after
    /// the registration `after`, or at the head for [`NODE_NULL`].
    fn link_limit(&mut self, by: NodeIdx, reg: NodeIdx, after: NodeIdx)
    {
        let (prev, next) = if let Some(mut prev) = self.limit_reg(after)
        {
            let next = prev.by_next;
            prev.by_next = reg;
            self.arena.set_node(after, Node::Limit(prev));
            (after, next)
        }
        else
        {
            let next = self.caps(by).map_or(NODE_NULL, |c| c.limits);
            self.update_caps(by, |c| c.limits = reg);
            (NODE_NULL, next)
        };
        if let Some(mut n) = self.limit_reg(next)
        {
            n.by_prev = reg;
            self.arena.set_node(next, Node::Limit(n));
        }
        if let Some(mut l) = self.limit_reg(reg)
        {
            l.by_prev = prev;
            l.by_next = next;
            self.arena.set_node(reg, Node::Limit(l));
        }
    }

    /// Unlink the registration `l` in slot `reg` from its registrant's
    /// list, through its two links.
    fn unlink_limit(&mut self, reg: NodeIdx, l: LimitReg)
    {
        match self.limit_reg(l.by_prev)
        {
            Some(mut prev) =>
            {
                prev.by_next = l.by_next;
                self.arena.set_node(l.by_prev, Node::Limit(prev));
            }
            None =>
            {
                if self.caps(l.by).is_some_and(|c| c.limits == reg)
                {
                    self.update_caps(l.by, |c| c.limits = l.by_next);
                }
            }
        }
        if let Some(mut next) = self.limit_reg(l.by_next)
        {
            next.by_prev = l.by_prev;
            self.arena.set_node(l.by_next, Node::Limit(next));
        }
    }

    /// Drop the first registration on the list of the record `rec`, `reg`: a
    /// limit registration, on whichever handle state it is, or its
    /// donation-end registration ([`Ledger::set_donation_end`]), calling
    /// `release` with its cap. One step of a teardown ([`Self::teardown`]).
    fn drop_first_limit(&mut self, rec: NodeIdx, reg: NodeIdx, release: &mut impl FnMut(u64))
    {
        match self.limit_reg(reg)
        {
            Some(l) if l.handle == NODE_NULL =>
            {
                self.unlink_limit(reg, l);
                self.arena.free(reg);
                release(l.cap);
            }
            Some(l) if self.handle(l.handle).is_some_and(|s| s.limit == reg) =>
            {
                release(self.clear_limit(l.handle));
            }
            _ =>
            {
                // A list entry that is no registration of a live handle state
                // cannot arise; cut the list there rather than loop on it.
                self.update_caps(rec, |c| c.limits = NODE_NULL);
            }
        }
    }

    /// Register `cap` as the donation-end Notification of the record `rec`,
    /// signalled with `bits` when the handle state of a node it holds grants
    /// charged to ends ([`Ledger::retire_released`]), in place of any
    /// earlier one. The registration is a [`LimitReg`] on no handle state, at
    /// the head of the record's [`ProcessCaps::limits`] list, where
    /// [`Self::donation_end_reg`] reads it, and goes with the record
    /// ([`Ledger::teardown`]). Returns the cap it replaces, `0` for none,
    /// for the caller to delete.
    ///
    /// # Errors
    /// [`NodeError::Parent`] when `rec` holds no record;
    /// [`NodeError::NoSlot`] when it has no registration yet and the arena
    /// has no free slot outside its reserve. Nothing changes then.
    pub fn set_donation_end(&mut self, rec: NodeIdx, cap: u64, bits: u64)
    -> Result<u64, NodeError>
    {
        if self.caps(rec).is_none()
        {
            return Err(NodeError::Parent);
        }
        if let Some((reg, l)) = self.donation_end_reg(rec)
        {
            self.arena
                .set_node(reg, Node::Limit(LimitReg { cap, bits, ..l }));
            return Ok(l.cap);
        }
        let reg = self
            .arena
            .alloc(
                Node::Limit(LimitReg {
                    cap,
                    bits,
                    handle: NODE_NULL,
                    by: rec,
                    by_next: NODE_NULL,
                    by_prev: NODE_NULL,
                }),
                NODE_NULL,
            )
            .ok_or(NodeError::NoSlot)?;
        self.link_limit(rec, reg, NODE_NULL);
        Ok(0)
    }

    /// The donation-end registration of the record `rec`
    /// ([`Ledger::set_donation_end`]), with its slot: the head of its limit
    /// list when that is on no handle state.
    fn donation_end_reg(&self, rec: NodeIdx) -> Option<(NodeIdx, LimitReg)>
    {
        let head = self.caps(rec)?.limits;
        self.limit_reg(head)
            .filter(|l| l.handle == NODE_NULL)
            .map(|l| (head, l))
    }

    /// Count one more frame charged to the budget node `node` held by the
    /// process `badge` in the holder tree of the node's handle state, adding
    /// a link for a first frame. Returns `false`, changing nothing, when the
    /// node has no handle state or the link takes a slot the arena has not
    /// outside its reserve.
    fn note_holder(&mut self, node: NodeIdx, badge: u64) -> bool
    {
        let Some(h) = self.node_handle(node)
        else
        {
            return false;
        };
        let Some(mut s) = self.handle(h)
        else
        {
            return false;
        };
        if let Some((link, hl)) = self.holder_link(s.holders, badge)
        {
            let frames = hl.frames.saturating_add(1);
            self.arena
                .set_node(link, Node::Holder(hl.with_frames(frames)));
            return true;
        }
        let Some(link) = self
            .arena
            .alloc(Node::Holder(HolderLink::new(badge, 1)), NODE_NULL)
        else
        {
            return false;
        };
        s.holders = aa::insert::<HolderLink, _>(&mut self.arena, s.holders, link);
        self.arena.set_node(h, Node::Handle(s));
        true
    }

    /// Count one frame fewer charged to the budget node `node` held by the
    /// process `badge` ([`Ledger::note_holder`]), freeing the link with the
    /// last; nothing when the node's handle state, or the link, is gone.
    fn drop_holder_frame(&mut self, node: NodeIdx, badge: u64)
    {
        let Some(h) = self.node_handle(node)
        else
        {
            return;
        };
        let Some(mut s) = self.handle(h)
        else
        {
            return;
        };
        let Some((link, hl)) = self.holder_link(s.holders, badge)
        else
        {
            return;
        };
        if hl.frames > 1
        {
            let frames = hl.frames.saturating_sub(1);
            self.arena
                .set_node(link, Node::Holder(hl.with_frames(frames)));
            return;
        }
        s.holders = aa::remove::<HolderLink, _>(&mut self.arena, s.holders, link);
        self.arena.set_node(h, Node::Handle(s));
        self.arena.free(link);
    }

    /// The link of the process `badge` in the holder tree rooted at `root`,
    /// with its slot: one descent of the tree.
    fn holder_link(&self, root: NodeIdx, badge: u64) -> Option<(NodeIdx, HolderLink)>
    {
        let link = aa::find::<HolderLink, _>(&self.arena, root, badge)?;
        aa::read::<HolderLink, _>(&self.arena, link).map(|(hl, _, _)| (link, hl))
    }

    /// Set the max of the budget node `node` to `max`, clamped to its
    /// usage plus its parent chain's headroom ([`budget::clamp_max`]).
    /// On a reserve sub-node, whose max bounds what its subtree can take of
    /// the reserve ([`Self::create_sub_node`]), `max` is first clamped to the
    /// node's current max, so that max only falls. Returns the max it took;
    /// `None` when `node` is not a budget node.
    pub fn set_node_max(&mut self, node: NodeIdx, max: u64) -> Option<u64>
    {
        let b = budget::node(&self.arena, node)?;
        let max = if b.bounded() { max.min(b.max) } else { max };
        let max = budget::clamp_max(&self.arena, node, max);
        budget::set_max(&mut self.arena, node, max);
        Some(max)
    }

    /// Set the floor of the budget node `node` to `floor` pages and its
    /// weight to `weight`, clamped to the weight range
    /// ([`budget::set_reclaim`]). Admission is unchanged: the floor reserves
    /// no free page. Returns the weight it took; `None` when `node` is not a
    /// budget node.
    pub fn set_node_reclaim(&mut self, node: NodeIdx, floor: u64, weight: u32) -> Option<u32>
    {
        budget::set_reclaim(&mut self.arena, node, floor, weight)
    }

    /// The floor and weight of the budget node `node`, and the evictable
    /// resident pages of its subtree the floor is held against
    /// ([`budget::evictable_resident`]); `None` when `node` is not a budget
    /// node.
    #[must_use]
    pub fn node_reclaim(&self, node: NodeIdx) -> Option<(u64, u32, u64)>
    {
        let r = budget::reclaim(&self.arena, node)?;
        Some((
            r.floor,
            r.weight,
            budget::evictable_resident(&budget::counts(&self.arena, node), self.evict_scope()),
        ))
    }

    /// Call `f` with the limit cap and bits of each node on the chain from
    /// `node` up that has a limit registration and is at its limit
    /// ([`budget::at_limit`]), `refused` being the pages of a charge just
    /// refused at `node` (`0` after a charge that was made).
    pub fn for_each_limit(&self, node: NodeIdx, refused: u64, mut f: impl FnMut(u64, u64))
    {
        let mut cur = node;
        while let Some(b) = budget::node(&self.arena, cur)
        {
            if budget::at_limit(&self.arena, &b, refused)
                && let Some(s) = self.node_handle(cur).and_then(|h| self.handle(h))
                && let Some(l) = self.limit_reg(s.limit)
            {
                f(l.cap, l.bits);
            }
            cur = b.parent;
        }
    }

    /// Begin the teardown of the record `rec`, whose process is dead: mark it
    /// dying, so that no lookup but its teardown's finds it ([`Self::find`],
    /// [`Self::find_dying`]) while its badge stays taken
    /// ([`Self::key_in_use`]); take it out of the record tree, so the
    /// eviction clock and the pressure pass no longer reach it
    /// ([`Self::next_record`]); clear its delegated address-space cap, which
    /// the process's teardown revoked; and take its pressure
    /// registration ([`Self::take_pressure`]). Returns the pressure cap, `0`
    /// for none, for the caller to delete. Nothing changes, and `0` is
    /// returned, for a slot that holds no record or a dying one.
    pub fn begin_teardown(&mut self, rec: NodeIdx) -> u64
    {
        let Some(mut r) = self.record(rec).filter(|r| !r.region_ids.dying())
        else
        {
            return 0;
        };
        r.region_ids = r.region_ids.doomed();
        self.set_record(rec, r);
        self.unlink_record(r.badge);
        self.set_aspace_cap(rec, 0);
        self.take_pressure(rec)
    }

    /// One batch of the teardown of the dying record keyed by `badge`
    /// ([`Self::begin_teardown`]): at most `budget.steps` steps, none begun
    /// once the quiescence checks have spent `budget.cost`, each check
    /// costing `cost` of its run. The batch ends at the step that queues a
    /// memory object to retire ([`Self::retire_drained`]), so a batch queues
    /// one object at most, which the caller retires whole before the next
    /// batch. Each step takes the head of a
    /// list, or the lowest-based region of its region tree, so the record
    /// needs no cursor, in this order: a handle state it owns
    /// ([`Self::drop_first_owned`]); a registration it made
    /// ([`Self::drop_first_limit`]), `release` taking each cap the two free;
    /// a frame of its frame list, taken back with its grant link; the first
    /// link left in its grant tree, of a grant sealed into an object that has
    /// not retired, taken out and freed; a leaf of
    /// its first region's chunk table, cut from the top, or the region, taken
    /// out of the tree and freed with its commitment once its table is empty
    /// ([`Self::cut_dying_region`]); and last the record, unindexed and
    /// freed with its caps slot, and its reference on its budget node
    /// dropped, once no grant of it is being zeroed. A frame at the head of
    /// the frame list that owes a revoke ([`Revoke::Owed`]) ends the batch
    /// before its step: the caller revokes its derivations first
    /// ([`Self::begin_revokes`]); one whose revoke another call is making
    /// ([`Revoke::Revoking`]) ends it with [`Teardown::Revoking`]. Every
    /// run taken back is
    /// pooled or deferred as `quiescent` decides ([`retire`]). Between
    /// batches the record is a valid record holding less, whose pages stay
    /// charged to its node until a batch takes them back. Returns
    /// [`Teardown::More`] while the record is left with more to take,
    /// [`Teardown::Zeroing`] while it is left holding nothing but grants being
    /// zeroed ([`Self::charge_in_flight`]), and [`Teardown::Gone`] once no
    /// dying record has the badge.
    pub fn teardown(
        &mut self,
        badge: u64,
        budget: TeardownBudget,
        cost: impl Fn(&FreeRun) -> u64,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
        mut release: impl FnMut(u64),
    ) -> Teardown
    {
        let Some(rec) = self.find_dying(badge)
        else
        {
            return Teardown::Gone;
        };
        let left = Cell::new(budget.cost);
        let mut checked = |run: &FreeRun| {
            left.set(left.get().saturating_sub(cost(run)));
            quiescent(run)
        };
        let mut steps = budget.steps;
        // The head of the list of objects to retire: a step that queues one
        // puts it there.
        let waiting = self.draining;
        while steps > 0 && left.get() > 0
        {
            let (Some(r), Some(caps)) = (self.record(rec), self.caps(rec))
            else
            {
                return Teardown::Gone;
            };
            if caps.handles != NODE_NULL
            {
                steps = steps.saturating_sub(1);
                self.drop_first_owned(rec, caps.handles, &mut release);
            }
            else if caps.limits != NODE_NULL
            {
                steps = steps.saturating_sub(1);
                self.drop_first_limit(rec, caps.limits, &mut release);
            }
            else if let Node::Frame(f) = self.arena.get(r.frame_head).node
            {
                match self.frame_revoke(&r, &f)
                {
                    // The revoke goes first: made after the take-back, it
                    // could reach the cap once the run is pooled and granted
                    // again, and cut its next grantee's grant.
                    Revoke::Owed => break,
                    Revoke::Revoking => return Teardown::Revoking,
                    Revoke::None | Revoke::Done =>
                    {}
                }
                steps = steps.saturating_sub(1);
                self.return_first_frame(rec, &r, &f, &mut checked);
            }
            else if let Some(link) = aa::first::<GrantLink, _>(&self.arena, self.grant_root(&r))
            {
                steps = steps.saturating_sub(1);
                self.drop_link(&r, link);
            }
            else if let Some(reg) = self.first_region(rec)
                && self.region_node(reg).is_some()
            {
                self.cut_dying_region(rec, reg, &mut steps, &left, &mut checked);
            }
            else if r.region_ids.zeroing() > 0
            {
                return Teardown::Zeroing;
            }
            else
            {
                // The grant step above emptied the tree, so freeing the caps
                // slot strands no link.
                debug_assert_eq!(self.grant_root(&r), NODE_NULL);
                let _ = self.index.remove(&mut self.arena, badge);
                self.arena.free(rec);
                self.arena.free(r.caps);
                budget::unref(&mut self.arena, r.budget);
                return Teardown::Gone;
            }
            if self.draining != waiting
            {
                break;
            }
        }
        Teardown::More
    }

    /// The caps of the frames that owe a revoke ([`Revoke::Owed`]) among the
    /// first `out.len()` frames of the frame list of the dying record keyed
    /// by `badge`, written to `out` in list order, each grant marked as
    /// being revoked ([`Revoke::Revoking`]), so no other call names it again
    /// and no batch takes it back meanwhile ([`Self::teardown`]): every frame
    /// a teardown batch of at most `out.len()` steps can reach, since each
    /// frame it takes back is a step and is the list's head. Returns how many
    /// it wrote, `0` when no dying record has the badge. The caller makes one
    /// call of each cap's revoke, in order, with no lock held, up to the first
    /// that does not end, then marks which ended ([`Self::revoked`]), before
    /// the batch.
    pub fn begin_revokes(&mut self, badge: u64, out: &mut [u64]) -> usize
    {
        let Some(r) = self.find_dying(badge).and_then(|rec| self.record(rec))
        else
        {
            return 0;
        };
        let mut n = 0;
        let mut cur = r.frame_head;
        for _ in 0..out.len()
        {
            let slot = self.arena.get(cur);
            let Node::Frame(f) = slot.node
            else
            {
                break;
            };
            if let Some(o) = out.get_mut(n)
                && let Some(link) = self.grant_link(&r, f.region_id)
                && self.set_revoke(link, Revoke::Owed, Revoke::Revoking)
            {
                *o = f.cap_slot;
                n = n.saturating_add(1);
            }
            cur = slot.next;
        }
        n
    }

    /// The revoke the grant of the frame `f` of the frame list of the record
    /// `r` owes, [`Revoke::None`] for a frame of no grant.
    fn frame_revoke(&self, r: &ProcessRecord, f: &FrameDesc) -> Revoke
    {
        self.grant_link(r, f.region_id)
            .and_then(|link| self.link(link))
            .map_or(Revoke::None, |g| g.revoke)
    }

    /// Set the revoke of the grant link `link` to `to` when it is `from`;
    /// returns whether it was.
    fn set_revoke(&mut self, link: NodeIdx, from: Revoke, to: Revoke) -> bool
    {
        let slot = self.arena.get(link);
        let Node::Grant(mut g) = slot.node
        else
        {
            return false;
        };
        if g.revoke != from
        {
            return false;
        }
        g.revoke = to;
        self.arena.set(
            link,
            Slot {
                node: Node::Grant(g),
                next: slot.next,
            },
        );
        true
    }

    /// Mark the revokes a call began ([`Self::begin_revokes`]), of the frames
    /// among the first `within` of the frame list of the dying record keyed by
    /// `badge`: ended ([`Revoke::Done`]) where the cap is in `ended`, and owed
    /// again ([`Revoke::Owed`]) where it is in `left`, the one the kernel cut
    /// short and those the call did not reach, which the next call goes on
    /// with. A revoke the kernel refused belongs in `ended`, since repeating it
    /// ends nothing: the frame's quiescence check keeps it off the free pool
    /// while a derivation still reaches it ([`retire`]), as every frame's
    /// does.
    pub fn revoked(&mut self, badge: u64, within: usize, ended: &[u64], left: &[u64])
    {
        let Some(r) = self.find_dying(badge).and_then(|rec| self.record(rec))
        else
        {
            return;
        };
        let mut cur = r.frame_head;
        for _ in 0..within
        {
            let slot = self.arena.get(cur);
            let Node::Frame(f) = slot.node
            else
            {
                break;
            };
            let to = if ended.contains(&f.cap_slot)
            {
                Some(Revoke::Done)
            }
            else if left.contains(&f.cap_slot)
            {
                Some(Revoke::Owed)
            }
            else
            {
                None
            };
            if let Some(to) = to
                && let Some(link) = self.grant_link(&r, f.region_id)
            {
                self.set_revoke(link, Revoke::Revoking, to);
            }
            cur = slot.next;
        }
    }

    /// Take the first frame of the frame list of `rec`, `f`, back, pooled or
    /// deferred as `quiescent` decides ([`retire`]), with its grant link.
    fn return_first_frame(
        &mut self,
        rec: NodeIdx,
        r: &ProcessRecord,
        f: &FrameDesc,
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
    )
    {
        if let Some(link) = self.grant_link(r, f.region_id)
        {
            self.drop_link(r, link);
        }
        let idx = self.detach_frame(rec, r.frame_head);
        let charged = self.unhold(r, f);
        retire(
            &mut self.arena,
            &mut self.pool,
            &mut self.deferred,
            idx,
            f,
            charged,
            quiescent,
        );
    }

    /// Steps of a teardown on the first region of the dying record `rec`, in
    /// slot `reg`: cut leaves off its chunk table from the top
    /// ([`Self::cut_top`]), each a step taken from `steps`, until `steps` or
    /// the cost `left` is spent; lower the region's length to the chunk past
    /// the highest leaf left; and, with the table empty, free the region,
    /// within the step that cut its last leaf, or a step of its own for a
    /// region found with no leaf. Between steps the region is a valid region
    /// of its new length.
    fn cut_dying_region(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        steps: &mut u64,
        left: &Cell<u64>,
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
    )
    {
        let Some((leaves, len)) = self.cut_top(
            rec,
            reg,
            0,
            |len, top| len.min(top.saturating_mul(CHUNK_BYTES)),
            quiescent,
            || {
                *steps = steps.saturating_sub(1);
                *steps > 0 && left.get() > 0
            },
        )
        else
        {
            return;
        };
        if len == 0 && leaves == 0
        {
            *steps = steps.saturating_sub(1);
        }
    }

    /// Lower the top of the region `reg` of `rec` to `new_len` bytes, for
    /// any kind of region, and free it at 0: one call of an
    /// `UNREGISTER_REGION` cut into spans (services/memmgr/docs/ipc-interface.md
    /// § Label 9). The chunks at or past the chunk `new_len` falls in are cut
    /// from the chunk table ([`Self::cut_top`]), each run of theirs taken back,
    /// pooled or deferred as `quiescent` decides, and the commitment of the
    /// pages cut released; at 0 the region, its table and the rest of its
    /// commitment go as [`Self::remove_region`] frees them. memmgr unmaps the
    /// pages cut first, reclaiming their page tables, so their mappings keep no
    /// run deferred. Returns the region's length now.
    ///
    /// # Errors
    /// [`ResizeError::NoRegion`] when `reg` is not one of `rec`'s regions, and
    /// [`ResizeError::Length`] for a `new_len` past the length, or neither 0
    /// nor a chunk multiple. Nothing changes then.
    pub fn cut_region(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        new_len: u64,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
        mut cuts: impl WindowCuts<S>,
    ) -> Result<u64, ResizeError>
    {
        let have = self.own_region(rec, reg).ok_or(ResizeError::NoRegion)?;
        if new_len > have.region().len || !new_len.is_multiple_of(CHUNK_BYTES)
        {
            return Err(ResizeError::Length);
        }
        let keep = new_len / crate::CHUNK_BYTES;
        self.release_window_across(reg, keep, &mut cuts);
        self.cut_top(rec, reg, keep, |_, _| new_len, &mut quiescent, || true)
            .map(|(_, len)| len)
            .ok_or(ResizeError::NoRegion)
    }

    /// Cut leaves off the top of the chunk table of the region in slot `reg`
    /// of `rec`, none below the chunk `keep` ([`chunk::cut`]), until `more`
    /// returns `false` after a leaf: each chunk's runs and store taken back as
    /// [`retire_entry`] takes them, charged to `rec`'s budget node, and
    /// accounted as [`Self::settle`] accounts them. Then set the region's
    /// length to `len_of` of its length and the chunk past the highest leaf
    /// left, releasing the commitment of the pages cut ([`Self::uncommit_cut`]);
    /// at length 0 free the region, out of `rec`'s region tree, and the rest
    /// of its commitment, as [`Self::release_region`] does. Returns the leaves
    /// cut and the length, `None`, changing nothing, when `reg` holds no
    /// region of a record `rec`.
    fn cut_top(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        keep: u64,
        len_of: impl FnOnce(u64, u64) -> u64,
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
        mut more: impl FnMut() -> bool,
    ) -> Option<(u64, u64)>
    {
        let mut node = self.region_node(reg)?;
        let charged = self.record(rec)?.budget;
        let height = chunk::table_height(chunk_count(&node.region()));
        let mut released = Released::default();
        let mut leaves: u64 = 0;
        let top = {
            let Self {
                arena,
                pool,
                deferred,
                slots,
                ..
            } = self;
            chunk::cut(arena, &mut node.table, height, keep, |arena, entry| {
                retire_entry(
                    arena,
                    pool,
                    deferred,
                    slots,
                    entry,
                    charged,
                    quiescent,
                    &mut released,
                );
                leaves = leaves.saturating_add(1);
                // A window's chunks are retired together ([`WindowRetire`]).
                more() || !released.window.whole(arena)
            })
        };
        released.window.flush(
            &mut self.arena,
            &mut self.pool,
            &mut self.deferred,
            quiescent,
        );
        self.count_resident(rec, &node, 0, released.resident);
        let commitment = self.commit_at(node.commit);
        self.settle(rec, charged, released, Commit::of(commitment));
        let len = len_of(node.region().len, top);
        let cut = node.region().len.saturating_sub(len) / PAGE_SIZE;
        if let Some(c) = commitment
        {
            let zero = self.uncommit_cut(charged, &c, cut, &released);
            if len == 0
            {
                budget::uncharge(&mut self.arena, charged, c.pt_left);
                *self.promised.get_mut() = self
                    .promised()
                    .saturating_sub(c.pt_left.saturating_add(c.meta_left));
                self.arena.free(node.commit);
                if let Some(source) = c.source
                    && !zero
                {
                    self.detach(source.object);
                }
            }
        }
        if len == 0
        {
            if let Some(mut now) = self.record(rec)
            {
                now.region_root =
                    aa::remove::<RegionNode, _>(&mut self.arena, now.region_root, reg);
                self.set_record(rec, now);
            }
            self.arena.free(reg);
            budget::uncharge_meta(
                &mut self.arena,
                charged,
                region_slots(Commit::of(commitment)),
            );
        }
        else
        {
            node.set_len(len);
            self.arena.set_node(reg, Node::Region(node));
        }
        Some((leaves, len))
    }

    /// The accounting of a dying region's teardown for the `cut` pages its
    /// last cut took off its top, `released` holding what the cut's chunks
    /// gave back, under its commitment `c`, charged to `charged`
    /// ([`Self::cut_dying_region`]): the commitment of the pages cut, as
    /// [`Self::shrink_region`] releases it, and the span of its zero frame.
    /// Returns whether the commitment's source has a zero frame.
    fn uncommit_cut(
        &mut self,
        charged: NodeIdx,
        c: &Commitment,
        cut: u64,
        released: &Released,
    ) -> bool
    {
        // The chunks cut lay in the pages cut, so the pages that held
        // data, in runs or in the store, are at most those; `promised`
        // held every page cut that held no run, the evicted ones among
        // them, whose charge went with them ([`Self::settle`]). A shared
        // attachment promised no data page: it never takes one.
        let unbacked = cut.saturating_sub(released.run_pages.saturating_add(released.swapped));
        budget::uncharge(&mut self.arena, charged, unbacked);
        let unpromised = match c.source
        {
            Some(Attachment {
                share: Share::Shared,
                ..
            }) => 0,
            Some(Attachment {
                share: Share::Private,
                ..
            })
            | None => cut.saturating_sub(released.run_pages),
        };
        *self.promised.get_mut() = self.promised().saturating_sub(unpromised);
        // An attachment's pages are those it added to its zero frame's
        // span, so those cut leave it.
        let zero = c
            .source
            .and_then(|s| self.zero_frame(s.object).map(|z| (s.object, z)));
        if let Some((object, z)) = zero
        {
            let span = z.span.saturating_sub(cut);
            self.arena
                .set_node(object, Node::ZeroFrame(ZeroFrame { span, ..z }));
        }
        zero.is_some()
    }

    // ── Memory objects ──────────────────────────────────────────────────────

    /// The memory object in slot `obj`.
    #[must_use]
    pub fn object(&self, obj: NodeIdx) -> Option<MemObject>
    {
        match self.arena.get(obj).node
        {
            Node::Object(o) => Some(o),
            Node::Free
            | Node::Run(_)
            | Node::Pooled(_)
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
            | Node::Badge(_)
            | Node::Owned(_)
            | Node::Disk(_)
            | Node::ZeroFrame(_)
            | Node::Reclaim(_)
            | Node::Cache(_)
            | Node::Grant(_)
            | Node::Cells(_)
            | Node::Holder(_)
            | Node::Reserve(_) => None,
        }
    }

    /// The slot of the live memory object keyed by `badge`, the badge of an
    /// object handle; `None` once its handle state is dropped.
    #[must_use]
    pub fn find_object(&self, badge: u64) -> Option<NodeIdx>
    {
        self.index
            .find(&self.arena, badge)
            .filter(|&obj| self.object(obj).is_some_and(|o| o.live))
    }

    /// The frame of the frame list of `rec` that the grant `region_id`
    /// returned, with its slot, found in the record's grant tree; `None` for
    /// [`NO_REGION_ID`], an id that names no grant of `rec`, or a grant
    /// sealed into an object.
    #[must_use]
    pub fn granted_frame(&self, rec: NodeIdx, region_id: u64) -> Option<(NodeIdx, FrameDesc)>
    {
        let r = self.record(rec)?;
        let link = self.grant_link(&r, region_id)?;
        let idx = self.link(link)?.frame;
        if let Node::Frame(f) = self.arena.get(idx).node
        {
            Some((idx, f))
        }
        else
        {
            None
        }
    }

    /// The root of the grant tree of the record `r` ([`GrantLink`]), the
    /// link of its caps slot; [`NODE_NULL`] for none.
    fn grant_root(&self, r: &ProcessRecord) -> NodeIdx
    {
        if matches!(self.arena.get(r.caps).node, Node::Caps(_))
        {
            self.arena.get(r.caps).next
        }
        else
        {
            NODE_NULL
        }
    }

    /// The slot of the link of the grant `region_id` in the grant tree of the
    /// record `r`, sealed or not; `None` for [`NO_REGION_ID`] or an id that
    /// names no grant of `r`. One descent of the record's tree, whatever other
    /// processes hold.
    fn any_link(&self, r: &ProcessRecord, region_id: u64) -> Option<NodeIdx>
    {
        if region_id == NO_REGION_ID
        {
            return None;
        }
        aa::find::<GrantLink, _>(&self.arena, self.grant_root(r), region_id)
    }

    /// The slot of the link of the grant `region_id` of the record `r`, not
    /// sealed ([`Self::any_link`]).
    fn grant_link(&self, r: &ProcessRecord, region_id: u64) -> Option<NodeIdx>
    {
        self.any_link(r, region_id)
            .filter(|&link| self.link(link).is_some_and(|g| !g.sealed))
    }

    /// The slot of the sealed link of the grant `region_id` of the record
    /// `r` whose frame is the slot `frame` ([`Self::seal_object`]).
    fn sealed_link(&self, r: &ProcessRecord, region_id: u64, frame: NodeIdx) -> Option<NodeIdx>
    {
        self.any_link(r, region_id).filter(|&link| {
            self.link(link)
                .is_some_and(|g| g.sealed && g.frame == frame)
        })
    }

    /// The grant link in slot `link`.
    fn link(&self, link: NodeIdx) -> Option<GrantLink>
    {
        if let Node::Grant(g) = self.arena.get(link).node
        {
            Some(g)
        }
        else
        {
            None
        }
    }

    /// Take the grant link in slot `link` out of the grant tree of the record
    /// `r` and free its slot.
    fn drop_link(&mut self, r: &ProcessRecord, link: NodeIdx)
    {
        if self.link(link).is_none() || !matches!(self.arena.get(r.caps).node, Node::Caps(_))
        {
            return;
        }
        let root = self.grant_root(r);
        let root = aa::remove::<GrantLink, _>(&mut self.arena, root, link);
        self.arena.set_next(r.caps, root);
        self.arena.free(link);
    }

    /// Take the frame in slot `idx` off the frame list of `rec` in constant
    /// time, and return the slot that holds it then, off the list: `idx` when
    /// it is the head; else the head's slot, the head's frame taking its place
    /// in `idx`, with the head's grant link, when it is a grant, pointed at
    /// `idx`. The list's order below the head changes, its frames do not.
    /// `idx` MUST be on the list of `rec`; nothing changes when `rec` holds
    /// no record.
    fn detach_frame(&mut self, rec: NodeIdx, idx: NodeIdx) -> NodeIdx
    {
        let Some(mut r) = self.record(rec)
        else
        {
            return idx;
        };
        let head = r.frame_head;
        let taken = self.arena.get(idx);
        if head == idx
        {
            r.frame_head = taken.next;
            self.set_record(rec, r);
            self.arena.set_next(idx, NODE_NULL);
            return idx;
        }
        let top = self.arena.get(head);
        // The head's link is found before the move, while the frame it names
        // is still at the head.
        let head_link = if let Node::Frame(f) = top.node
        {
            self.grant_link(&r, f.region_id)
        }
        else
        {
            None
        };
        self.arena.set_node(idx, top.node);
        self.arena.set_node(head, taken.node);
        self.arena.set_next(head, NODE_NULL);
        r.frame_head = top.next;
        self.set_record(rec, r);
        if let Some(link) = head_link
            && let Some(mut g) = self.link(link)
        {
            g.frame = idx;
            self.arena.set_node(link, Node::Grant(g));
        }
        head
    }

    /// Seal the frames of `rec` that the grants `region_ids` returned into a
    /// new memory object keyed by `key` (a badge no slot is keyed by), its
    /// pages in the order of the ids, owned by `rec` and live. The frames
    /// leave the record's frame list and keep their charge on its budget node,
    /// which the object names; their grant links stay in the record's grant
    /// tree, marked sealed, so no lookup of a grant finds them, for as long as
    /// the frames are the object's: [`Self::retire_drained`] frees each with
    /// its frame, or the sealer's teardown frees them all first, and
    /// [`Self::unseal_object`] clears the marks, so an undone seal takes no
    /// slot. That no process can still write a frame (the
    /// caller's quiescence check) is the caller's to establish first. Each
    /// frame keeps the `va` its grant carries, the caller-owned-mapping
    /// marker: memmgr maps no object frame itself ([`MemObject::runs`]).
    ///
    /// # Errors
    /// [`SealError::NoRecord`]; [`SealError::Grants`] for no id, an id that
    /// names no frame of `rec` or a grant charged to a node handle's node
    /// ([`FrameDesc::charge`]), whose charge an object could not carry, or an
    /// id named twice;
    /// [`SealError::NoSlot`] when the arena has fewer than the [`HANDLE_SLOTS`]
    /// free slots outside its reserve the object and its owned link take, or
    /// the index no bucket storage. Nothing changes then.
    pub fn seal_object(
        &mut self,
        rec: NodeIdx,
        region_ids: &[u64],
        key: u64,
    ) -> Result<NodeIdx, SealError>
    {
        let r = self.record(rec).ok_or(SealError::NoRecord)?;
        self.caps(rec).ok_or(SealError::NoRecord)?;
        if region_ids.is_empty()
        {
            return Err(SealError::Grants);
        }
        for (i, &id) in region_ids.iter().enumerate()
        {
            let repeated = region_ids.iter().take(i).any(|&before| before == id);
            let charged_elsewhere = self
                .granted_frame(rec, id)
                .is_none_or(|(_, f)| f.charge != NODE_NULL);
            if repeated || charged_elsewhere
            {
                return Err(SealError::Grants);
            }
        }
        if self.arena.available() < HANDLE_SLOTS
        {
            return Err(SealError::NoSlot);
        }
        let object = Node::Object(MemObject {
            key,
            owner: r.badge,
            owned: NODE_NULL,
            runs: NODE_NULL,
            budget: r.budget,
            attached: 0,
            live: true,
            checkpoint: false,
        });
        let obj = self
            .arena
            .alloc(object, NODE_NULL)
            .ok_or(SealError::NoSlot)?;
        if !self.index.insert(&mut self.arena, obj)
        {
            self.arena.free(obj);
            return Err(SealError::NoSlot);
        }
        let Some(link) = self.link_owned(rec, obj)
        else
        {
            let _ = self.index.remove(&mut self.arena, key);
            self.arena.free(obj);
            return Err(SealError::NoSlot);
        };
        // The last id's frame first, each put at the head, so the list runs in
        // the order of the ids. Each link is marked as its frame leaves the
        // list, so a later detach, which re-points only the head's unsealed
        // link, leaves it alone.
        let mut runs = NODE_NULL;
        for &id in region_ids.iter().rev()
        {
            if let Some(link) = self.grant_link(&r, id)
                && let Some(g) = self.link(link)
            {
                let idx = self.detach_frame(rec, g.frame);
                self.arena.set_next(idx, runs);
                runs = idx;
                // Read again: the detach may have re-pointed this link.
                if let Some(mut g) = self.link(link)
                {
                    g.frame = idx;
                    g.sealed = true;
                    self.arena.set_node(link, Node::Grant(g));
                }
            }
        }
        self.set_object(obj, |o| {
            o.runs = runs;
            o.owned = link;
        });
        Ok(obj)
    }

    /// Undo the seal of the memory object `obj`, which no region attaches,
    /// whose reply did not reach its sealer `rec`: its frames go back onto
    /// the record's frame list under the region ids they had, still charged,
    /// each with the `va` it kept from its grant, and their grant links, still
    /// in the record's grant tree, lose the sealed mark, so the sealer holds
    /// its grants as before the seal and a repeat of the call finds them; no
    /// slot is taken and no link moves. Returns `false`,
    /// changing nothing, when `obj` holds no live object of `rec` or one a
    /// region attaches.
    pub fn unseal_object(&mut self, rec: NodeIdx, obj: NodeIdx) -> bool
    {
        let Some(o) = self.object(obj).filter(|o| o.live && o.attached == 0)
        else
        {
            return false;
        };
        if self.record(rec).is_none_or(|r| r.badge != o.owner)
        {
            return false;
        }
        let _ = self.index.remove(&mut self.arena, o.key);
        self.unlink_owned(o.owner, o.owned);
        let Some(mut r) = self.record(rec)
        else
        {
            return false;
        };
        let mut cur = o.runs;
        while let Node::Frame(f) = self.arena.get(cur).node
        {
            let next = self.arena.get(cur).next;
            if let Some(link) = self.sealed_link(&r, f.region_id, cur)
                && let Some(mut g) = self.link(link)
            {
                g.sealed = false;
                self.arena.set_node(link, Node::Grant(g));
            }
            self.arena.set_next(cur, r.frame_head);
            r.frame_head = cur;
            cur = next;
        }
        self.set_record(rec, r);
        self.arena.free(obj);
        true
    }

    /// Rewrite the memory object in slot `obj` with `f`; a slot that holds
    /// none is left alone.
    fn set_object(&mut self, obj: NodeIdx, f: impl FnOnce(&mut MemObject))
    {
        if let Some(mut o) = self.object(obj)
        {
            f(&mut o);
            self.arena.set_node(obj, Node::Object(o));
        }
    }

    /// Pages of the memory object in slot `obj`: those of its frames; 0 for
    /// a slot that holds none.
    #[must_use]
    pub fn object_pages(&self, obj: NodeIdx) -> u64
    {
        let mut pages: u64 = 0;
        self.for_each_object_frame(obj, |_, f| {
            pages = pages.saturating_add(u64::from(f.page_count));
        });
        pages
    }

    /// The frame that holds page `page` of the memory object `obj`, with the
    /// page's index in it; `None` for a page past its end.
    #[must_use]
    pub fn object_frame(&self, obj: NodeIdx, page: u64) -> Option<(FrameDesc, u64)>
    {
        let mut first: u64 = 0;
        let mut found = None;
        self.for_each_object_frame(obj, |_, f| {
            let end = first.saturating_add(u64::from(f.page_count));
            if found.is_none() && page >= first && page < end
            {
                found = Some((*f, page.saturating_sub(first)));
            }
            first = end;
        });
        found
    }

    /// Call `f` with the slot and descriptor of each frame of the memory
    /// object `obj`, in object page order.
    fn for_each_object_frame(&self, obj: NodeIdx, mut f: impl FnMut(NodeIdx, &FrameDesc))
    {
        let Some(o) = self.object(obj)
        else
        {
            return;
        };
        let mut cur = o.runs;
        while let Node::Frame(frame) = self.arena.get(cur).node
        {
            f(cur, &frame);
            cur = self.arena.get(cur).next;
        }
    }

    /// Mark the live memory object `obj` as a checkpoint, when `account` is
    /// the badge of the process record that sealed it: procmgr seals its
    /// capture on the account the checkpoint's caller presents, so the mark
    /// names that seal (`services/memmgr/docs/memory-pool.md` § Memory
    /// objects, Checkpoint mark). The mark stays for the object's life.
    /// Returns `false`, changing nothing, for an object that is not live or
    /// that another record sealed, and for a badge that names no record.
    pub fn mark_checkpoint(&mut self, obj: NodeIdx, account: u64) -> bool
    {
        let sealed = self
            .object(obj)
            .is_some_and(|o| o.live && o.owner == account);
        if !sealed || self.find(account).is_none()
        {
            return false;
        }
        self.set_object(obj, |o| o.checkpoint = true);
        true
    }

    /// Drop the handle state of the live memory object `obj`: unindex it, so
    /// every handle carrying its key is refused from then on, and unlink it
    /// from its owner's list. An object no region attaches retires
    /// ([`Ledger::retire_drained`]); an attached one retires when its last
    /// attachment goes. Returns `false`, changing nothing, when `obj` holds no
    /// live object.
    pub fn release_object(&mut self, obj: NodeIdx) -> bool
    {
        let Some(o) = self.object(obj).filter(|o| o.live)
        else
        {
            return false;
        };
        let _ = self.index.remove(&mut self.arena, o.key);
        self.unlink_owned(o.owner, o.owned);
        self.set_object(obj, |o| {
            o.live = false;
            o.owned = NODE_NULL;
        });
        if o.attached == 0
        {
            self.queue_retire(obj);
        }
        true
    }

    /// Drop one attachment's reference on the memory object `obj`, retiring
    /// it when it was the last and its handle state is gone.
    fn detach(&mut self, obj: NodeIdx)
    {
        let Some(o) = self.object(obj)
        else
        {
            return;
        };
        let attached = o.attached.saturating_sub(1);
        self.set_object(obj, |o| o.attached = attached);
        if attached == 0 && !o.live
        {
            self.queue_retire(obj);
        }
    }

    /// Put the memory object `obj`, which nothing names any more, first on
    /// the list of objects to retire, chained through its `owned`, which
    /// names no link on its owner's list any more ([`Self::retire_drained`]).
    fn queue_retire(&mut self, obj: NodeIdx)
    {
        let next = self.draining;
        self.set_object(obj, |o| o.owned = next);
        self.draining = obj;
    }

    /// Retire the frames of the memory objects nothing names any more
    /// ([`Self::queue_retire`]), at most `budget.steps` steps, none begun
    /// once the quiescence checks have spent `budget.cost`, each check costing
    /// `cost` of its run. A step takes the first frame of the first object:
    /// the frame moves to the free pool, its charge on the object's budget
    /// node released, when `quiescent` accepts it, else to the deferred list,
    /// still charged ([`retire`]), and its sealed grant link is taken out of
    /// the sealer's grant tree and freed, the sealer's record found by the
    /// object's owner badge in the process index, while it still has one
    /// ([`Self::seal_object`]); or it frees an object left with no frame.
    /// Returns the steps taken.
    pub fn retire_drained(
        &mut self,
        budget: TeardownBudget,
        cost: impl Fn(&FreeRun) -> u64,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> u64
    {
        let mut left = budget.cost;
        let mut taken: u64 = 0;
        while taken < budget.steps && left > 0
        {
            let obj = self.draining;
            let Some(o) = self.object(obj)
            else
            {
                // An entry that is no object cannot arise; cut the list there
                // rather than loop on it.
                self.draining = NODE_NULL;
                break;
            };
            taken = taken.saturating_add(1);
            let cur = o.runs;
            let Node::Frame(frame) = self.arena.get(cur).node
            else
            {
                self.draining = o.owned;
                self.arena.free(obj);
                continue;
            };
            let next = self.arena.get(cur).next;
            self.set_object(obj, |o| o.runs = next);
            if let Some(r) = self.find_any(o.owner).and_then(|rec| self.record(rec))
                && let Some(link) = self.sealed_link(&r, frame.region_id, cur)
            {
                self.drop_link(&r, link);
            }
            let mut checked = |run: &FreeRun| {
                left = left.saturating_sub(cost(run));
                quiescent(run)
            };
            retire(
                &mut self.arena,
                &mut self.pool,
                &mut self.deferred,
                cur,
                &frame,
                o.budget,
                &mut checked,
            );
        }
        taken
    }

    /// Whether region `len` bytes long attaching shared or private
    /// (`share`) may be attached by `rec`, with `reserve` the free pages
    /// a charge to a node outside the system reserve must leave
    /// ([`Self::growth_floor`]). A private attachment is admitted as a
    /// committed region of its length ([`Self::admit_commit`]). A shared one
    /// is charged the same, its pages and page-table reservation, against the
    /// node's max, but promises only the reservation
    /// ([`commit::attach_promise`]), so only that is taken from the pages a
    /// commitment may still promise. Both are charged the metadata pages the
    /// region's slots add ([`budget::meta_cost`]) as well, against the max
    /// and the free pages. A record that does not exist admits nothing.
    ///
    /// # Errors
    /// [`ChargeError::Limit`] or [`ChargeError::Reserve`].
    pub fn admit_attach(
        &self,
        rec: NodeIdx,
        len: u64,
        share: Share,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        let need = commit::grow_need(0, len);
        let node = self.record(rec).ok_or(ChargeError::Limit)?.budget;
        let meta = budget::meta_cost(&self.arena, node, region_slots(Commit::Committed));
        match share
        {
            Share::Private => self.admit_need(node, need, meta, reserve),
            Share::Shared =>
            {
                // The data pages count against the max as pending pages do,
                // and take no free page.
                budget::admit(
                    &self.arena,
                    node,
                    need.pt.saturating_add(meta),
                    need.pages,
                    self.promise_free(),
                    reserve,
                )
            }
        }
    }

    /// Attach pages `[source.first_page, source.first_page + region.len /
    /// PAGE_SIZE)` of the memory object `source.object`, or of the zero
    /// object, as the region `region` of `rec`
    /// (`services/memmgr/docs/memory-pool.md` § Memory objects). The region
    /// holds a commitment that names the object, and the object a reference
    /// for it. It is charged to the budget node of `rec` as a committed region
    /// of its length is, and promises what [`commit::attach_promise`] says;
    /// admitting it is the caller's ([`Self::admit_attach`]).
    ///
    /// A zero-object attachment names the zero frame its pages map
    /// ([`Self::zero_frame_for`], [`Self::add_zero_frame`]) and adds its pages
    /// to that frame's span.
    ///
    /// # Errors
    /// [`RegionError::NoObject`] for a slot that holds neither a live object
    /// nor a zero frame; [`RegionError::MapBound`] for an object attached
    /// [`OBJECT_MAX_ATTACHMENTS`] times, or a zero frame whose span cannot
    /// take the pages; [`RegionError::OutsideObject`] for pages past the
    /// object's end, or a zero-object attachment whose first page is not 0;
    /// and as [`Ledger::add_region`]. Nothing changes then.
    pub fn attach_object(
        &mut self,
        rec: NodeIdx,
        region: DemandRegion,
        source: Attachment,
    ) -> Result<NodeIdx, RegionError>
    {
        let pages = region.len / PAGE_SIZE;
        // The origin as it stands once the region attaches it.
        let origin = if let Some(z) = self.zero_frame(source.object)
        {
            if source.first_page != 0
            {
                return Err(RegionError::OutsideObject);
            }
            let span = z
                .span
                .checked_add(pages)
                .filter(|&s| s <= ZERO_FRAME_SPAN)
                .ok_or(RegionError::MapBound)?;
            Node::ZeroFrame(ZeroFrame { span, ..z })
        }
        else
        {
            let o = self
                .object(source.object)
                .filter(|o| o.live)
                .ok_or(RegionError::NoObject)?;
            let end = source
                .first_page
                .checked_add(pages)
                .ok_or(RegionError::OutsideObject)?;
            if end > self.object_pages(source.object)
            {
                return Err(RegionError::OutsideObject);
            }
            if o.attached >= OBJECT_MAX_ATTACHMENTS
            {
                return Err(RegionError::MapBound);
            }
            Node::Object(MemObject {
                attached: o.attached.saturating_add(1),
                ..o
            })
        };
        let need = commit::grow_need(0, region.len);
        let meta_left = match source.share
        {
            Share::Private => need.meta,
            Share::Shared => 0,
        };
        let commitment = Commitment {
            pt_left: need.pt,
            meta_left,
            high_len: region.len,
            source: Some(source),
        };
        let (idx, budget) = self.link_region(rec, region, Some(commitment))?;
        budget::charge(&mut self.arena, budget, need.charged());
        *self.promised.get_mut() = self
            .promised()
            .saturating_add(commit::attach_promise(need, source.share));
        self.arena.set_node(source.object, origin);
        Ok(idx)
    }

    /// The zero frame in slot `idx`, or `None` for a slot that holds none.
    #[must_use]
    pub fn zero_frame(&self, idx: NodeIdx) -> Option<ZeroFrame>
    {
        if let Node::ZeroFrame(z) = self.arena.get(idx).node
        {
            Some(z)
        }
        else
        {
            None
        }
    }

    /// The fullest zero frame whose span still takes `pages` more
    /// zero-object attachment pages, for [`Self::attach_object`]; `None` when
    /// none does, and memmgr takes a new one ([`Self::add_zero_frame`]). An
    /// emptier frame is chosen only when no fuller one has room, so a new
    /// frame is taken only when every frame lacks room for the pages.
    #[must_use]
    pub fn zero_frame_for(&self, pages: u64) -> Option<NodeIdx>
    {
        let mut best: Option<(NodeIdx, u64)> = None;
        let mut cur = self.zero_frames;
        while let Some(z) = self.zero_frame(cur)
        {
            let fits = z
                .span
                .checked_add(pages)
                .is_some_and(|s| s <= ZERO_FRAME_SPAN);
            if fits && best.is_none_or(|(_, span)| z.span > span)
            {
                best = Some((cur, z.span));
            }
            cur = self.arena.get(cur).next;
        }
        best.map(|(idx, _)| idx)
    }

    /// Record the zeroed page `cap_slot` at `phys_base` as a new zero frame
    /// backing no attachment yet, kept for memmgr's life unless the request that
    /// took it is refused ([`Self::remove_zero_frame`]).
    ///
    /// # Errors
    /// [`RegionError::NoSlot`] when the arena has no free slot outside its
    /// reserve; nothing changes then.
    pub fn add_zero_frame(&mut self, cap_slot: u64, phys_base: u64)
    -> Result<NodeIdx, RegionError>
    {
        let node = Node::ZeroFrame(ZeroFrame {
            cap_slot,
            phys_base,
            span: 0,
        });
        let idx = self
            .arena
            .alloc(node, self.zero_frames)
            .ok_or(RegionError::NoSlot)?;
        self.zero_frames = idx;
        self.zero_frame_count = self.zero_frame_count.saturating_add(1);
        Ok(idx)
    }

    /// Remove the zero frame in slot `idx` when it backs no attachment, for
    /// a request refused after it took the frame, and return its record, whose
    /// page the caller gives back to the pool. `None`, changing nothing, for
    /// a slot that holds no zero frame or one that backs an attachment.
    pub fn remove_zero_frame(&mut self, idx: NodeIdx) -> Option<ZeroFrame>
    {
        let zero = self.zero_frame(idx).filter(|z| z.span == 0)?;
        let next = self.arena.get(idx).next;
        if self.zero_frames == idx
        {
            self.zero_frames = next;
        }
        else
        {
            let mut cur = self.zero_frames;
            while self.zero_frame(cur).is_some()
            {
                let after = self.arena.get(cur).next;
                if after == idx
                {
                    self.arena.set_next(cur, next);
                    break;
                }
                cur = after;
            }
        }
        self.arena.free(idx);
        self.zero_frame_count = self.zero_frame_count.saturating_sub(1);
        Some(zero)
    }

    /// The attachment of the region in slot `reg`: `None` for a region of the
    /// process's own memory, or a slot that holds no region.
    #[must_use]
    pub fn attachment(&self, reg: NodeIdx) -> Option<Attachment>
    {
        self.commitment(reg)?.source
    }

    /// Promise the page a copy of an object page takes in the attachment
    /// `reg` of `rec`, before a make-private draws it
    /// (`services/memmgr/docs/memory-pool.md` § Memory objects, Make
    /// private): the draw takes the page from `promised` as any committed
    /// run does ([`Self::back_chunk`]). A private attachment promised each
    /// page that holds no copy when it was made, so nothing changes. A shared
    /// one promised no data page, so one is added to `promised`, admitted
    /// against the pages a commitment may still promise, of which a promise
    /// for a node outside the system reserve must leave `reserve`
    /// ([`Self::growth_floor`]); its charge is not raised, since the
    /// attachment is charged every page of its length already. The page the
    /// copy takes then leaves `promised` as it was, and a detach, which
    /// unpromises no data page of a shared attachment, keeps it exact.
    ///
    /// # Errors
    /// [`ChargeError::Reserve`] when the free pages a commitment may still
    /// promise leave no page above `reserve`; [`ChargeError::Limit`] when
    /// `reg` holds no attachment or `rec` no record. Nothing changes then.
    pub fn promise_copy(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        reserve: u64,
    ) -> Result<(), ChargeError>
    {
        let node = self.record(rec).ok_or(ChargeError::Limit)?.budget;
        match self.attachment(reg).ok_or(ChargeError::Limit)?.share
        {
            Share::Private => Ok(()),
            Share::Shared =>
            {
                // No charge is admitted, only the page: one free page above
                // the floor, which `admit` of no page over one page fewer
                // reads.
                let free = self.promise_free();
                if free == 0
                {
                    return Err(ChargeError::Reserve);
                }
                budget::admit(&self.arena, node, 0, 0, free.saturating_sub(1), reserve)?;
                *self.promised.get_mut() = self.promised().saturating_add(1);
                Ok(())
            }
        }
    }

    /// Take back the page [`Self::promise_copy`] promised for the attachment
    /// `reg` when its copy was not made: one page out of `promised` for a
    /// shared attachment, nothing for a private one.
    pub fn unpromise_copy(&mut self, reg: NodeIdx)
    {
        if self
            .attachment(reg)
            .is_some_and(|a| a.share == Share::Shared)
        {
            *self.promised.get_mut() = self.promised().saturating_sub(1);
        }
    }

    /// The delegated address-space cap of `rec`, or `0` for none.
    #[must_use]
    pub fn aspace_cap(&self, rec: NodeIdx) -> u64
    {
        self.caps(rec).map_or(0, |c| c.aspace)
    }

    /// Set the delegated address-space cap of `rec`.
    pub fn set_aspace_cap(&mut self, rec: NodeIdx, cap: u64)
    {
        self.update_caps(rec, |c| c.aspace = cap);
    }

    /// Register `cap` as the pressure Notification of `rec`, signalled with
    /// `bits`, in place of any earlier one. Returns the cap it replaces, `0`
    /// for none, for the caller to delete; `None` when `rec` holds no record.
    pub fn set_pressure(&mut self, rec: NodeIdx, cap: u64, bits: PressureBits) -> Option<u64>
    {
        let prior = self.caps(rec)?.pressure;
        self.update_caps(rec, |c| {
            c.pressure = cap;
            c.pressure_bits = bits;
        });
        Some(prior)
    }

    /// Clear the pressure registration of `rec` and return its cap, `0` for
    /// none, for the caller to delete.
    pub fn take_pressure(&mut self, rec: NodeIdx) -> u64
    {
        let prior = self.caps(rec).map_or(0, |c| c.pressure);
        self.update_caps(rec, |c| {
            c.pressure = 0;
            c.pressure_bits = PressureBits::default();
        });
        prior
    }

    /// Start the pressure pass of each kind `signal` names, or start it again
    /// from where the pass stands ([`PressurePass::note`]).
    pub const fn note_pressure(&mut self, signal: PressureSignal)
    {
        self.pressure_pass.note(signal);
    }

    /// Whether a pressure pass runs ([`Self::pressure_step`]).
    #[must_use]
    pub const fn pressure_due(&self) -> bool
    {
        self.pressure_pass.due()
    }

    /// At most `steps` steps of the pressure pass over the record tree, each
    /// a record visited or the pass's wrap past the last: `f` is called with
    /// the cap of each registration visited that its signal sends bits to,
    /// and those bits ([`PressureBits::for_signal`]). Returns the steps
    /// taken, fewer than `steps` once the pass ends.
    pub fn pressure_step(&mut self, steps: u64, mut f: impl FnMut(u64, u64)) -> u64
    {
        let mut taken: u64 = 0;
        while taken < steps
        {
            let mut pass = self.pressure_pass;
            let step = pass.step(|after| {
                self.record_link_after(after)
                    .map(|(badge, link)| (badge, link.record()))
            });
            self.pressure_pass = pass;
            match step
            {
                PassStep::Idle => break,
                PassStep::Wrapped =>
                {}
                PassStep::Visit(rec, signal) =>
                {
                    if let Some(c) = self.caps(rec)
                        && c.pressure != 0
                    {
                        let bits = c.pressure_bits.for_signal(signal);
                        if bits != 0
                        {
                            f(c.pressure, bits);
                        }
                    }
                }
            }
            taken = taken.saturating_add(1);
        }
        taken
    }

    /// Account `frame` to `rec`, charged to its budget node. Returns `false`
    /// when the arena has no free slot outside its reserve.
    pub fn push_frame(&mut self, rec: NodeIdx, frame: FrameDesc) -> bool
    {
        let Some(mut r) = self.record(rec)
        else
        {
            return false;
        };
        let Some(idx) = self.arena.alloc(Node::Frame(frame), r.frame_head)
        else
        {
            return false;
        };
        r.frame_head = idx;
        self.set_record(rec, r);
        budget::charge(&mut self.arena, r.budget, u64::from(frame.page_count));
        true
    }

    /// Account a caller-owned grant of `page_count` pages at `phys_base`,
    /// held by memmgr's `cap_slot`, to `rec`, marked with `va` (the
    /// service's caller-owned-mapping marker) and the record's next region
    /// id, which it returns for the grant reply. The grant is charged as
    /// `charge` says ([`GrantCharge`]): to the record's own node, or to a
    /// node with handle state, in whose holder tree `rec` is counted
    /// ([`HolderLink`]), and through a charge-only handle owing a revoke at
    /// the record's teardown ([`Revoke::Owed`]). The grant takes two slots:
    /// its frame, and its link in the record's grant tree ([`GrantLink`]).
    /// `None` when the arena has no two free slots outside its reserve, the
    /// charge's node is a node without handle state, or the record's id
    /// sequence is spent; nothing changes then.
    pub fn push_grant(
        &mut self,
        rec: NodeIdx,
        cap_slot: u64,
        page_count: u32,
        phys_base: u64,
        va: u64,
        charge: GrantCharge,
    ) -> Option<u64>
    {
        let (charge, revoke) = match charge
        {
            GrantCharge::Own => (NODE_NULL, Revoke::None),
            GrantCharge::Full(node) => (node, Revoke::None),
            GrantCharge::ChargeOnly(node) => (node, Revoke::Owed),
        };
        let mut r = self.record(rec)?;
        if !matches!(self.arena.get(r.caps).node, Node::Caps(_))
        {
            return None;
        }
        let region_id = r.region_ids.next();
        let region_ids = r.region_ids.advanced()?;
        let frame = FrameDesc {
            cap_slot,
            page_count,
            phys_base,
            va,
            region_id,
            charge,
            window: OWN_CAP,
        };
        let idx = self.arena.alloc(Node::Frame(frame), r.frame_head)?;
        let Some(link) = self.arena.alloc(
            Node::Grant(GrantLink::new(region_id, idx, revoke)),
            NODE_NULL,
        )
        else
        {
            self.arena.free(idx);
            return None;
        };
        if charge != NODE_NULL && !self.note_holder(charge, r.badge)
        {
            self.arena.free(link);
            self.arena.free(idx);
            return None;
        }
        let root = self.grant_root(&r);
        let root = aa::insert::<GrantLink, _>(&mut self.arena, root, link);
        self.arena.set_next(r.caps, root);
        r.frame_head = idx;
        r.region_ids = region_ids;
        self.set_record(rec, r);
        let charged = Self::charged_node(&r, &frame);
        budget::charge(&mut self.arena, charged, u64::from(page_count));
        Some(region_id)
    }

    /// Charge `pages` to the budget node `node` for runs taken from the pool
    /// for a grant to the record `rec` and on no frame list yet: a
    /// `REQUEST_MEMORY_CAPS` grant while its zero runs with no lock held, and
    /// count the grant on the record ([`RegionIds::zeroing`]). The charge holds
    /// the room the grant was admitted to against every other admission, and
    /// keeps the node alive whatever teardown runs meanwhile
    /// ([`budget::uncharge`] frees a node only once nothing refers to it and
    /// nothing is charged to it), so [`Ledger::uncharge_in_flight`] finds it.
    /// The count keeps the record, dying or not, and so its badge and its
    /// reference to its budget node, until the grant's end: its teardown frees
    /// it only once no grant of it is being zeroed ([`Ledger::teardown`]), so
    /// the end of a teardown means the runs of each grant it raced are back. The
    /// pages count in [`Ledger::held_pages`] meanwhile, so the accounts
    /// `QUERY_POOL_STATUS` reports still sum to the pool's total. `false`,
    /// with nothing charged, for a slot that holds no record or one with
    /// [`RegionIds::ZEROING_MAX`] grants being zeroed.
    #[must_use]
    pub fn charge_in_flight(&mut self, rec: NodeIdx, node: NodeIdx, pages: u64) -> bool
    {
        let Some(mut r) = self.record(rec)
        else
        {
            return false;
        };
        let Some(ids) = r.region_ids.zero_begun()
        else
        {
            return false;
        };
        r.region_ids = ids;
        self.set_record(rec, r);
        budget::charge(&mut self.arena, node, pages);
        let n = self.in_flight.get_mut();
        *n = n.saturating_add(pages);
        true
    }

    /// Release a charge [`Ledger::charge_in_flight`] made for a grant to the
    /// record `rec`, freeing the node when nothing else refers to it or is
    /// charged to it, and take the grant off the record's count. The caller
    /// pools the grant's runs or records them on the record in the same hold
    /// of G, so a teardown the count held finds them back when it next runs.
    pub fn uncharge_in_flight(&mut self, rec: NodeIdx, node: NodeIdx, pages: u64)
    {
        if let Some(mut r) = self.record(rec)
        {
            r.region_ids = r.region_ids.zero_ended();
            self.set_record(rec, r);
        }
        budget::uncharge(&mut self.arena, node, pages);
        let n = self.in_flight.get_mut();
        *n = n.saturating_sub(pages);
    }

    /// The budget node the frame `f` of the record `r`'s frame list is
    /// charged to: its own charge node ([`FrameDesc::charge`]), or the
    /// record's.
    fn charged_node(r: &ProcessRecord, f: &FrameDesc) -> NodeIdx
    {
        if f.charge == NODE_NULL
        {
            r.budget
        }
        else
        {
            f.charge
        }
    }

    /// Take the frame `f` off the count of its holder, the record `r`, in the
    /// holder tree of its charge node ([`Ledger::drop_holder_frame`]), and
    /// return the node it is charged to ([`Ledger::charged_node`]), for the
    /// caller to release the charge from.
    fn unhold(&mut self, r: &ProcessRecord, f: &FrameDesc) -> NodeIdx
    {
        if f.charge != NODE_NULL
        {
            self.drop_holder_frame(f.charge, r.badge);
        }
        Self::charged_node(r, f)
    }

    /// Undo the most recent [`Ledger::push_frame`] or [`Ledger::push_grant`]
    /// on `rec`, releasing its charge, and a grant's link, and return the
    /// descriptor. The frame's cap is the caller's to return to the pool. The
    /// caller has held the ledger since that push: another holder may push on
    /// the list too, and a grant is then undone by its region id
    /// ([`Ledger::withdraw_grant`]).
    pub fn pop_frame(&mut self, rec: NodeIdx) -> Option<FrameDesc>
    {
        let mut r = self.record(rec)?;
        let slot = self.arena.get(r.frame_head);
        let Node::Frame(f) = slot.node
        else
        {
            return None;
        };
        if let Some(link) = self.grant_link(&r, f.region_id)
        {
            self.drop_link(&r, link);
        }
        self.arena.free(r.frame_head);
        r.frame_head = slot.next;
        self.set_record(rec, r);
        let charged = self.unhold(&r, &f);
        budget::uncharge(&mut self.arena, charged, u64::from(f.page_count));
        Some(f)
    }

    /// Register a demand-paged region on `rec`, rejecting overlap, and return
    /// its slot. Its chunk table starts empty. A [`Commit::Committed`] region is charged
    /// its data pages and page-table reservation, and adds those and its
    /// metadata bound to `promised` ([`commit::grow_need`]); admitting that
    /// ([`Ledger::admit_commit`]) is the caller's. Its commitment takes a
    /// second slot ([`Commitment`]).
    ///
    /// # Errors
    /// [`RegionError::Overlap`], [`RegionError::NoSlot`] when the arena has
    /// fewer free slots outside its reserve than the region takes (one, or two
    /// for a committed region), or [`RegionError::NoRecord`]. Nothing is left
    /// allocated then.
    pub fn add_region(
        &mut self,
        rec: NodeIdx,
        region: DemandRegion,
        commit: Commit,
    ) -> Result<NodeIdx, RegionError>
    {
        let need = commit::grow_need(0, region.len);
        let commitment = (commit == Commit::Committed).then_some(Commitment {
            pt_left: need.pt,
            meta_left: need.meta,
            high_len: region.len,
            source: None,
        });
        let (idx, budget) = self.link_region(rec, region, commitment)?;
        if commitment.is_some()
        {
            budget::charge(&mut self.arena, budget, need.charged());
            *self.promised.get_mut() = self.promised().saturating_add(need.promised());
        }
        Ok(idx)
    }

    /// Insert `region` into the region tree of `rec` with an empty chunk
    /// table and, when `commitment` is given, a slot of its own for it, and
    /// charge its slots ([`region_slots`]) to the record's budget node as
    /// metadata ([`budget::charge_meta`]), admitted by the caller
    /// ([`Self::admit_region`], [`Self::admit_attach`]). Returns the region's
    /// slot and the record's budget node; charging the commitment is the
    /// caller's.
    ///
    /// # Errors
    /// As [`Ledger::add_region`]. Nothing is left allocated then.
    fn link_region(
        &mut self,
        rec: NodeIdx,
        region: DemandRegion,
        commitment: Option<Commitment>,
    ) -> Result<(NodeIdx, NodeIdx), RegionError>
    {
        let Some(mut r) = self.record(rec)
        else
        {
            return Err(RegionError::NoRecord);
        };
        if self.region_overlaps(r.region_root, region.va_base, region.len, NODE_NULL)
        {
            return Err(RegionError::Overlap);
        }
        let slots = region_slots(Commit::of(commitment));
        if self.arena.available() < slots
        {
            return Err(RegionError::NoSlot);
        }
        let commit_slot = match commitment
        {
            Some(c) => self
                .arena
                .alloc(Node::Commit(c), NODE_NULL)
                .ok_or(RegionError::NoSlot)?,
            None => NODE_NULL,
        };
        let node = RegionNode::new(region, NODE_NULL, commit_slot);
        let Some(idx) = self.arena.alloc(Node::Region(node), NODE_NULL)
        else
        {
            self.arena.free(commit_slot);
            return Err(RegionError::NoSlot);
        };
        r.region_root = aa::insert::<RegionNode, _>(&mut self.arena, r.region_root, idx);
        self.set_record(rec, r);
        budget::charge_meta(&mut self.arena, r.budget, slots);
        Ok((idx, r.budget))
    }

    /// The region of `rec` based at `va_base`, with its slot.
    #[must_use]
    pub fn region_based(&self, rec: NodeIdx, va_base: u64) -> Option<(NodeIdx, RegionNode)>
    {
        let root = self.record(rec)?.region_root;
        let reg = aa::find::<RegionNode, _>(&self.arena, root, va_base)?;
        self.region_node(reg).map(|have| (reg, have))
    }

    /// The slot of the region of `rec` with the lowest base, `None` when it has
    /// none.
    #[must_use]
    pub fn first_region(&self, rec: NodeIdx) -> Option<NodeIdx>
    {
        aa::first::<RegionNode, _>(&self.arena, self.record(rec)?.region_root)
    }

    /// The region node in slot `reg` when it is one of `rec`'s regions: the
    /// one `rec`'s region tree holds at its base.
    fn own_region(&self, rec: NodeIdx, reg: NodeIdx) -> Option<RegionNode>
    {
        let have = self.region_node(reg)?;
        let (at, _) = self.region_based(rec, have.region().va_base)?;
        (at == reg).then_some(have)
    }

    /// Whether `[va_base, va_base + len)` meets a region of the tree rooted at
    /// `root` other than `except`. Regions do not overlap, so only two can:
    /// the last one based at or below `va_base`, and the first one based
    /// above it.
    fn region_overlaps(&self, root: NodeIdx, va_base: u64, len: u64, except: NodeIdx) -> bool
    {
        let below = aa::at_or_below::<RegionNode, _>(&self.arena, root, va_base);
        let above = aa::above::<RegionNode, _>(&self.arena, root, va_base);
        [below, above].into_iter().flatten().any(|reg| {
            reg != except
                && self.region_node(reg).is_some_and(|have| {
                    regions_overlap(va_base, len, have.region().va_base, have.region().len)
                })
        })
    }

    /// The committed region `reg` of `rec` with its commitment, or why it is
    /// none.
    fn committed_region(
        &self,
        rec: NodeIdx,
        reg: NodeIdx,
    ) -> Result<(RegionNode, Commitment), ResizeError>
    {
        let have = self
            .own_region(rec, reg)
            .filter(|have| !have.unregistering())
            .ok_or(ResizeError::NoRegion)?;
        let c = self
            .commit_at(have.commit)
            .ok_or(ResizeError::NotCommitted)?;
        if c.source.is_some()
        {
            return Err(ResizeError::Attached);
        }
        Ok((have, c))
    }

    /// Grow the committed region `reg` of `rec` to `new_len` bytes in place,
    /// raising its chunk table to the new length's height
    /// ([`chunk::raise`]), and charge and promise the growth as
    /// [`Ledger::add_region`] does, against the largest length the region has
    /// had ([`commit::regrow_need`]), adding the growth's metadata bound to what
    /// is left of the region's; admitting it is the caller's. A `new_len` equal
    /// to the length changes nothing.
    ///
    /// # Errors
    /// [`ResizeError::NoRegion`], [`ResizeError::NotCommitted`],
    /// [`ResizeError::Length`] for a length that is unaligned, smaller, or
    /// leaves the address space, [`ResizeError::Overlap`] when the growth meets
    /// another region of `rec`, and [`ResizeError::NoSlot`]. Nothing changes
    /// then.
    pub fn extend_region(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        new_len: u64,
    ) -> Result<(), ResizeError>
    {
        let (mut node, c) = self.committed_region(rec, reg)?;
        let old_len = node.region().len;
        let base = node.region().va_base;
        if !new_len.is_multiple_of(PAGE_SIZE)
            || new_len < old_len
            || base.checked_add(new_len).is_none()
        {
            return Err(ResizeError::Length);
        }
        if new_len == old_len
        {
            return Ok(());
        }
        let grown = (
            base.saturating_add(old_len),
            new_len.saturating_sub(old_len),
        );
        let r = self.record(rec).ok_or(ResizeError::NoRegion)?;
        if self.region_overlaps(r.region_root, grown.0, grown.1, reg)
        {
            return Err(ResizeError::Overlap);
        }
        let new_region = DemandRegion {
            len: new_len,
            ..node.region()
        };
        let old_height = chunk::table_height(chunk_count(&node.region()));
        if !chunk::raise(
            &mut self.arena,
            &mut node.table,
            old_height,
            chunk::table_height(chunk_count(&new_region)),
        )
        {
            return Err(ResizeError::NoSlot);
        }
        let need = commit::regrow_need(old_len, c.high_len, new_len);
        node.set_len(new_len);
        self.arena.set_node(reg, Node::Region(node));
        self.set_commitment(
            reg,
            Commitment {
                pt_left: c.pt_left.saturating_add(need.pt),
                meta_left: c.meta_left.saturating_add(need.meta),
                high_len: c.high_len.max(new_len),
                ..c
            },
        );
        budget::charge(&mut self.arena, r.budget, need.charged());
        *self.promised.get_mut() = self.promised().saturating_add(need.promised());
        Ok(())
    }

    /// Lower the top of the committed region `reg` of `rec` to `new_len`
    /// bytes: cut its chunk table to the chunks below the new top
    /// ([`chunk::truncate`]), taking each run of the chunks cut back, pooled or
    /// deferred as `quiescent` decides, and release the commitment of the
    /// pages cut: their charge, less the runs' (which retire as any run does),
    /// and their part of `promised`, the metadata bound of the pages cut at
    /// most what is left of the region's. The page-table reservation stays whole:
    /// memmgr unmaps the pages cut first without reclaiming page tables, so the
    /// tables of the pages cut stay in the address space until the region is
    /// unregistered, and a regrowth up to the largest length the region has had
    /// adds no reservation ([`commit::regrow_need`]). Their mappings gone, the
    /// pages cut keep no run deferred. A `new_len` equal to the length changes
    /// nothing.
    ///
    /// # Errors
    /// [`ResizeError::NoRegion`], [`ResizeError::NotCommitted`], or
    /// [`ResizeError::Length`] for a length that is zero, unaligned, larger, or
    /// ends inside a chunk that holds a page at or past it. Nothing changes
    /// then.
    pub fn shrink_region(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        new_len: u64,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> Result<(), ResizeError>
    {
        let (mut node, c) = self.committed_region(rec, reg)?;
        let old_len = node.region().len;
        if new_len == 0 || !new_len.is_multiple_of(PAGE_SIZE) || new_len > old_len
        {
            return Err(ResizeError::Length);
        }
        if new_len == old_len
        {
            return Ok(());
        }
        let new_region = DemandRegion {
            len: new_len,
            ..node.region()
        };
        let keep = chunk_count(&new_region);
        // A chunk the new top cuts stays whole: it may hold no page past it.
        let in_chunk = new_len % crate::CHUNK_BYTES / PAGE_SIZE;
        if in_chunk != 0
        {
            let base = node.region().va_base.saturating_add(new_len);
            let past = u32::try_from(in_chunk).map_or(0, |p| {
                self.chunk_at(reg, base)
                    .backed()
                    .checked_shr(p)
                    .unwrap_or(0)
            });
            if past != 0
            {
                return Err(ResizeError::Length);
            }
        }
        let charged = self.record(rec).ok_or(ResizeError::NoRegion)?.budget;
        let height = chunk::table_height(chunk_count(&node.region()));
        let mut released = Released::default();
        {
            let Self {
                arena,
                pool,
                deferred,
                slots,
                ..
            } = self;
            chunk::truncate(arena, &mut node.table, height, keep, |arena, entry| {
                retire_entry(
                    arena,
                    pool,
                    deferred,
                    slots,
                    entry,
                    charged,
                    &mut quiescent,
                    &mut released,
                );
            });
        }
        self.count_resident(rec, &node, 0, released.resident);
        self.settle(rec, charged, released, Commit::Committed);
        let cut = commit::grow_need(new_len, old_len);
        // The chunks cut lay in the pages cut, so the pages that held data, in
        // runs or in the store, are at most those. The charge of the evicted
        // ones went with them ([`Ledger::settle`]); `promised` held every page
        // cut that held no run, the evicted ones among them.
        let unbacked = cut
            .pages
            .saturating_sub(released.run_pages.saturating_add(released.swapped));
        let unpromised = cut.pages.saturating_sub(released.run_pages);
        let meta = cut.meta.min(c.meta_left);
        node.set_len(new_len);
        self.arena.set_node(reg, Node::Region(node));
        self.set_commitment(
            reg,
            Commitment {
                meta_left: c.meta_left.saturating_sub(meta),
                ..c
            },
        );
        budget::uncharge(&mut self.arena, charged, unbacked);
        *self.promised.get_mut() = self
            .promised()
            .saturating_sub(unpromised.saturating_add(meta));
        Ok(())
    }

    /// Undo [`Ledger::extend_region`] of the committed region `reg` of `rec`
    /// from `old_len` bytes, when the largest length it had before was
    /// `old_high`: cut it back ([`Ledger::shrink_region`]) and release the
    /// page-table reservation the growth added, so a caller that repeats the
    /// growth is charged once. No fault was served since the growth, so no run
    /// lies past `old_len`.
    ///
    /// # Errors
    /// As [`Ledger::shrink_region`]; the reservation then stays.
    pub fn undo_extend(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        old_len: u64,
        old_high: u64,
        quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> Result<(), ResizeError>
    {
        self.shrink_region(rec, reg, old_len, quiescent)?;
        let (_, c) = self.committed_region(rec, reg)?;
        let charged = self.record(rec).ok_or(ResizeError::NoRegion)?.budget;
        let high_len = old_high.min(c.high_len);
        let added = commit::pt_reserve(c.high_len / PAGE_SIZE)
            .saturating_sub(commit::pt_reserve(high_len / PAGE_SIZE))
            .min(c.pt_left);
        self.set_commitment(
            reg,
            Commitment {
                pt_left: c.pt_left.saturating_sub(added),
                high_len,
                ..c
            },
        );
        budget::uncharge(&mut self.arena, charged, added);
        *self.promised.get_mut() = self.promised().saturating_sub(added);
        Ok(())
    }

    /// The region of `rec` that holds the range `[va, va + len)` a
    /// [`Ledger::discard_range`] may clear, with its slot: the range lies in
    /// the region and starts at a whole number of chunks from its base, and its
    /// length is nonzero and a whole number of chunks, or reaches the region's
    /// end.
    ///
    /// # Errors
    /// [`ResizeError::NoRegion`] when `rec` holds no record or no region
    /// holds `va`, and [`ResizeError::Length`] for a range that breaks the
    /// rule above.
    pub fn discard_region(
        &self,
        rec: NodeIdx,
        va: u64,
        len: u64,
    ) -> Result<(NodeIdx, DemandRegion), ResizeError>
    {
        let (reg, region) = self
            .region_for(rec, va)
            .filter(|&(reg, _)| self.region_node(reg).is_some_and(|n| !n.unregistering()))
            .ok_or(ResizeError::NoRegion)?;
        if self.attachment(reg).is_some()
        {
            return Err(ResizeError::Attached);
        }
        let offset = va.saturating_sub(region.va_base);
        let end = offset.checked_add(len).ok_or(ResizeError::Length)?;
        if len == 0
            || !offset.is_multiple_of(crate::CHUNK_BYTES)
            || end > region.len
            || (!len.is_multiple_of(crate::CHUNK_BYTES) && end != region.len)
        {
            return Err(ResizeError::Length);
        }
        Ok((reg, region))
    }

    /// Discard the pages `[va, va + len)` of a demand region of `rec`: clear
    /// their chunks from the region's chunk table ([`chunk::clear`]), taking
    /// each run of theirs back, pooled or deferred as `quiescent` decides, so
    /// the next fault on a page of them backs it afresh. memmgr unmaps the
    /// pages first without reclaiming page tables, so the pages' own mappings
    /// do not keep a run deferred and their page tables stay.
    ///
    /// In an uncommitted region each run retires charged to the budget node of
    /// `rec`, as [`Ledger::remove_region`] retires it. A committed region keeps
    /// its commitment: the region's charge carries the pages whether or not
    /// they hold frames, so its runs retire charged to no node, and `promised`
    /// rises by their pages, which hold no frame again, and by the metadata the
    /// cleared chunks gave back ([`commit::meta_of_chunks`], what is left of
    /// the region's bound rising by it, at most to [`commit::meta_bound`] of
    /// its length). A refault of a discarded page is then admitted from
    /// `promised` as its first touch was, and declined only in the cases
    /// `services/memmgr/docs/ipc-interface.md` § Committed fault declines
    /// lists.
    /// An evicted chunk frees its store to the free pool, and in an
    /// uncommitted region its pages' charge ([`Ledger::settle`]); in a
    /// committed region its pages are in `promised` already.
    /// A range that holds no run changes nothing, so a repeat is safe.
    /// Returns the pages that held data: those of the runs taken back and of
    /// the compressed chunks freed.
    ///
    /// # Errors
    /// As [`Ledger::discard_region`]. Nothing changes then.
    pub fn discard_range(
        &mut self,
        rec: NodeIdx,
        va: u64,
        len: u64,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
        mut cuts: impl WindowCuts<S>,
    ) -> Result<u64, ResizeError>
    {
        let budget = self.record(rec).ok_or(ResizeError::NoRegion)?.budget;
        let (reg, region) = self.discard_region(rec, va, len)?;
        let offset = va.saturating_sub(region.va_base);
        let end = offset.saturating_add(len);
        self.release_window_across(reg, offset / crate::CHUNK_BYTES, &mut cuts);
        self.release_window_across(reg, end.div_ceil(crate::CHUNK_BYTES), &mut cuts);
        let mut node = self.region_node(reg).ok_or(ResizeError::NoRegion)?;
        let committed = self.commit_at(node.commit);
        // A committed region's charge carries its pages, so its runs retire
        // charged to no node.
        let charged = if committed.is_some()
        {
            NODE_NULL
        }
        else
        {
            budget
        };
        let height = chunk::table_height(chunk_count(&region));
        let mut released = Released::default();
        let cleared = {
            let Self {
                arena,
                pool,
                deferred,
                slots,
                ..
            } = self;
            chunk::clear(
                arena,
                &mut node.table,
                height,
                offset / crate::CHUNK_BYTES,
                end.div_ceil(crate::CHUNK_BYTES),
                |arena, entry| {
                    retire_entry(
                        arena,
                        pool,
                        deferred,
                        slots,
                        entry,
                        charged,
                        &mut quiescent,
                        &mut released,
                    );
                },
            )
        };
        released.window.flush(
            &mut self.arena,
            &mut self.pool,
            &mut self.deferred,
            &mut quiescent,
        );
        self.arena.set_node(reg, Node::Region(node));
        self.count_resident(rec, &node, 0, released.resident);
        self.settle(rec, charged, released, Commit::of(committed));
        let run_pages = released.run_pages.saturating_add(released.swapped);
        if let Some(c) = committed
        {
            let meta_left = c
                .meta_left
                .saturating_add(commit::meta_of_chunks(cleared))
                .min(commit::meta_bound(region.len))
                .max(c.meta_left);
            self.set_commitment(reg, Commitment { meta_left, ..c });
            *self.promised.get_mut() = self
                .promised()
                .saturating_add(released.run_pages)
                .saturating_add(meta_left.saturating_sub(c.meta_left));
        }
        Ok(run_pages)
    }

    /// Whether the region in slot `reg` is committed.
    #[must_use]
    pub fn is_committed(&self, reg: NodeIdx) -> bool
    {
        self.commitment(reg).is_some()
    }

    /// The pages left of the page-table reservation of region `reg`: 0 for an
    /// uncommitted region, or a slot that holds no region.
    #[must_use]
    pub fn pt_reserve(&self, reg: NodeIdx) -> u64
    {
        self.commitment(reg).map_or(0, |c| c.pt_left)
    }

    /// Draw `pages` from the page-table reservation of the committed region
    /// `reg` of `rec`, for a page-table donation of that many pages memmgr
    /// accounted to `rec` ([`Ledger::push_frame`], which charged it): the
    /// reservation and `promised` fall by `pages`, and so does the charge of
    /// the budget node of `rec`, which the commitment already carried, so the
    /// donation is charged once. Returns `false`, changing nothing, when the
    /// reservation holds fewer than `pages`, the region is not committed, or a
    /// slot holds no record or region.
    pub fn draw_pt_reserve(&mut self, rec: NodeIdx, reg: NodeIdx, pages: u64) -> bool
    {
        let (Some(r), Some(c)) = (self.record(rec), self.commitment(reg))
        else
        {
            return false;
        };
        let Some(pt_left) = c.pt_left.checked_sub(pages)
        else
        {
            return false;
        };
        self.set_commitment(reg, Commitment { pt_left, ..c });
        budget::uncharge(&mut self.arena, r.budget, pages);
        *self.promised.get_mut() = self.promised().saturating_sub(pages);
        true
    }

    /// Draw `pages` from the metadata bound of the committed region `reg`, for
    /// pool pages the arena's growth took to record one of its faults: what is
    /// left of the bound and `promised` fall by `pages`, or by what is left of
    /// the bound when that is less, so the free pages outside `promised` do
    /// not fall for metadata the commitment already promised. An uncommitted
    /// region, or a slot that holds no region, draws nothing.
    fn draw_meta(&mut self, reg: NodeIdx, pages: u64)
    {
        let Some(c) = self.commitment(reg)
        else
        {
            return;
        };
        let drawn = pages.min(c.meta_left);
        self.set_commitment(
            reg,
            Commitment {
                meta_left: c.meta_left.saturating_sub(drawn),
                ..c
            },
        );
        *self.promised.get_mut() = self.promised().saturating_sub(drawn);
    }

    /// Grow the arena with `grow` until `n` slots outside its reserve are
    /// free, and, when `committed` names the committed region whose fault the
    /// slots record, draw the pool pages the growth took from its metadata
    /// bound ([`Ledger::draw_meta`]). `grow` adds one arena page, taking its
    /// page and any page tables its map needs from the pool, and returns
    /// `false` when it cannot. Pages a selection of the growth donated to
    /// memmgr's own `CSpace` ([`Ledger::add_cspace_pages`]) are not the
    /// region's and are not drawn. Returns `false` when `grow` fails first;
    /// the pages taken before are drawn all the same.
    pub fn ensure_slots(
        &mut self,
        n: u64,
        committed: Option<NodeIdx>,
        mut grow: impl FnMut(&mut Self) -> bool,
    ) -> bool
    {
        let free = self.pool.free_pages();
        let donated = self.cspace_pages;
        let mut grown = true;
        while self.arena.available() < n
        {
            if !grow(self)
            {
                grown = false;
                break;
            }
        }
        if let Some(reg) = committed
        {
            // The growth's own selections can pool deferred runs, so the pool
            // falls by at most what the growth took; the rest came from those
            // runs.
            let donated = self.cspace_pages.saturating_sub(donated);
            let fell = free.saturating_sub(self.pool.free_pages());
            self.draw_meta(reg, fell.saturating_sub(donated));
        }
        grown
    }

    /// The region of `rec` containing `va`, with its slot, which names it to
    /// the chunk-table operations.
    #[must_use]
    pub fn region_for(&self, rec: NodeIdx, va: u64) -> Option<(NodeIdx, DemandRegion)>
    {
        let root = self.record(rec)?.region_root;
        // Regions do not overlap, so only the last one based at or below `va`
        // can hold it.
        let reg = aa::at_or_below::<RegionNode, _>(&self.arena, root, va)?;
        let region = self.region_node(reg)?.region();
        region_contains(region.va_base, region.len, va).then_some((reg, region))
    }

    /// The region in slot `reg`, or `None` when the slot holds no region.
    #[must_use]
    pub fn region(&self, reg: NodeIdx) -> Option<DemandRegion>
    {
        self.region_node(reg).map(|node| node.region())
    }

    /// The slot of the region of `rec` an `UNREGISTER_REGION` of `[va_base,
    /// va_base + len)` names, with its length: the region exactly matching
    /// the range, or the region based at `va_base` that an earlier call of the
    /// same unregistration cut to a length within `len`
    /// ([`Self::mark_unregistering`]).
    #[must_use]
    pub fn region_to_unregister(
        &self,
        rec: NodeIdx,
        va_base: u64,
        len: u64,
    ) -> Option<(NodeIdx, u64)>
    {
        self.region_based(rec, va_base)
            .filter(|(_, have)| {
                have.region().len == len || (have.unregistering() && have.region().len <= len)
            })
            .map(|(reg, have)| (reg, have.region().len))
    }

    /// Mark the region in slot `reg` as one an `UNREGISTER_REGION` has begun
    /// to cut ([`RegionNode::unregistering`]): from then on it takes no
    /// resize and no discard, and the calls after the first find it by its base
    /// within the length they name ([`Self::region_to_unregister`]).
    pub fn mark_unregistering(&mut self, reg: NodeIdx)
    {
        if let Some(mut node) = self.region_node(reg)
        {
            node.mark_unregistering();
            self.arena.set_node(reg, Node::Region(node));
        }
    }

    /// The slot of the region of `rec` exactly matching `[va_base, va_base +
    /// len)`.
    #[must_use]
    pub fn region_exact(&self, rec: NodeIdx, va_base: u64, len: u64) -> Option<NodeIdx>
    {
        self.region_based(rec, va_base)
            .filter(|(_, have)| have.region().len == len)
            .map(|(reg, _)| reg)
    }

    /// The entry of the chunk of region `reg` holding `page_base`, which lies
    /// in the region: [`ChunkEntry::UNBACKED`] when the chunk has no entry, or
    /// when `reg` holds no region. Reads the region's slot and the chunk's
    /// path in its table, never a run.
    #[must_use]
    pub fn chunk_at(&self, reg: NodeIdx, page_base: u64) -> ChunkEntry
    {
        self.region_node(reg).map_or(ChunkEntry::UNBACKED, |node| {
            chunk::entry(
                &self.arena,
                node.table,
                chunk::table_height(chunk_count(&node.region())),
                chunk_index(&node.region(), page_base),
            )
        })
    }

    /// Whether the chunk of region `reg` holding `page_base`, which lies in
    /// the region, is reserved for its superpage window
    /// ([`ChunkState::Reserved`]): read from the chunk's entry
    /// ([`Ledger::chunk_at`]) only in a region a window has opened in
    /// ([`RegionNode::windowed`]), since no other holds a reserved chunk.
    #[must_use]
    pub fn reserved_at(&self, reg: NodeIdx, page_base: u64) -> bool
    {
        self.region_node(reg).is_some_and(|node| node.windowed())
            && self.chunk_at(reg, page_base).state() == ChunkState::Reserved
    }

    /// Whether the chunk of region `reg` holding `page_base` is reserved
    /// for its superpage window, as [`Ledger::reserved_at`] says: `read`,
    /// what the chunk's entry said ([`ChunkEntry::reserved`]) when the caller
    /// read it ([`Ledger::chunk_at`]) in the hold it asks in, with no further
    /// read of the table, else read from the table, as for a caller that has
    /// released the hold since and whose chunk may have changed in between.
    #[must_use]
    pub fn reserved_as_read(&self, reg: NodeIdx, page_base: u64, read: Option<bool>) -> bool
    {
        read.unwrap_or_else(|| self.reserved_at(reg, page_base))
    }

    /// Whether the superpage window at `win`, a [`SUPERPAGE_BYTES`]-aligned
    /// address, lies whole in region `reg`, whose chunks tile its windows
    /// ([`chunks_tile_windows`]), and no chunk of it has an entry: a window a
    /// fault may reserve (`services/memmgr/docs/memory-pool.md` § Superpage
    /// windows). Reads the region's slot and the table's nodes
    /// above the window's first chunk with an entry
    /// ([`Ledger::next_chunk_with_entry`]).
    #[must_use]
    pub fn window_clear(&self, reg: NodeIdx, win: u64) -> bool
    {
        let Some(region) = self.region(reg)
        else
        {
            return false;
        };
        let Some(end) = win.checked_add(SUPERPAGE_BYTES)
        else
        {
            return false;
        };
        win.is_multiple_of(SUPERPAGE_BYTES)
            && chunks_tile_windows(&region)
            && win >= region.va_base
            && end <= region.va_base.saturating_add(region.len)
            && self
                .next_chunk_with_entry(reg, win)
                .is_none_or(|base| base >= end)
    }

    /// Arena slots opening the window at `win` of region `reg` takes at most
    /// ([`Ledger::reserve_window`]): its record, the faulting chunk's frame
    /// record, and the nodes of its chunks' paths in the table that do not
    /// exist yet. `0` when `reg` holds no region.
    #[must_use]
    pub fn window_slots(&self, reg: NodeIdx, win: u64) -> u64
    {
        let Some(node) = self.region_node(reg)
        else
        {
            return 0;
        };
        let region = node.region();
        let height = chunk::table_height(chunk_count(&region));
        let first = chunk_index(&region, win);
        let last = first.saturating_add(u64::from(SUPERPAGE_CHUNKS).saturating_sub(1));
        chunk::missing_slots_span(&self.arena, node.table, height, first, last).saturating_add(2)
    }

    /// Open the superpage window holding `va` in region `reg` on `run`, its
    /// run `W` (`services/memmgr/docs/memory-pool.md` § Superpage windows), a
    /// run of [`SUPERPAGE_PAGES`] pages at a [`SUPERPAGE_BYTES`]-aligned
    /// physical address off the pool ([`FreePool::take_superpage`]), for the
    /// fault on the window's chunk `k` that holds `va`, the caller having
    /// checked the window lies whole in the region with no chunk entry
    /// ([`Ledger::window_clear`]). `W` is kept whole under its one cap: the
    /// window's record holds it, every chunk of the window but `k` becomes
    /// [`ChunkState::Reserved`] on the record, one walk of the table for each
    /// directory above the window's leaves ([`chunk::set_span`]), and their
    /// pages are reserved. Returns chunk `k`'s part of `W`, a frame of the
    /// chunk's pages on `W`'s cap at its offset ([`FrameDesc::window`]), for
    /// the fault to record as its chunk's run. `None` when the arena has
    /// fewer free slots than [`Ledger::window_slots`], or the chain of
    /// windows holds [`RESERVING_WINDOWS_MAX`] already
    /// ([`Ledger::window_room`]): then `run` is back in the pool and nothing
    /// else changed.
    pub fn reserve_window(&mut self, reg: NodeIdx, va: u64, run: FreeRun) -> Option<FrameDesc>
    {
        let win = va & !(SUPERPAGE_BYTES - 1);
        let placed = self.region_node(reg).map(|node| {
            let region = node.region();
            let first = chunk_index(&region, win);
            (node, first, chunk_index(&region, va).saturating_sub(first))
        });
        let Some((mut node, first, k)) = placed.filter(|&(_, _, k)| {
            k < u64::from(SUPERPAGE_CHUNKS)
                && run.page_count == u64::from(SUPERPAGE_PAGES)
                && self.pool.chained_windows() < RESERVING_WINDOWS_MAX
                && self.arena.available() >= self.window_slots(reg, win)
        })
        else
        {
            let _ = self.pool.push(&mut self.arena, run);
            return None;
        };
        let Some(w) = self
            .pool
            .open_window(&mut self.arena, (reg, first), run, !window_bit(k))
        else
        {
            let _ = self.pool.push(&mut self.arena, run);
            return None;
        };
        if window_slot(w).is_none()
        {
            // A frame record names its window's record in 32 bits
            // ([`FrameDesc::window`]): a record past them opens no window,
            // its run back in the pool.
            self.pool.return_window(&mut self.arena, w);
            return None;
        }
        let height = chunk::table_height(chunk_count(&node.region()));
        let last = first.saturating_add(u64::from(SUPERPAGE_CHUNKS).saturating_sub(1));
        let mut no_slots = SlotCache::EMPTY;
        let written = chunk::set_span(
            &mut self.arena,
            &mut no_slots,
            &mut node.table,
            height,
            (first, last),
            first.saturating_add(k),
            // `index` lies in the window, so its offset in it is below 32.
            |index| {
                ChunkEntry::reserving(w, u8::try_from(index.saturating_sub(first)).unwrap_or(0))
            },
        );
        node.mark_windowed();
        self.arena.set_node(reg, Node::Region(node));
        let record = crate::pool::window_record(&self.arena, w)?;
        if !written
        {
            // The slots were counted free above, so this is never taken: the
            // chunks written go back unbacked with the record's run.
            self.unreserve_written(&node, w, first);
            self.pool.return_window(&mut self.arena, w);
            return None;
        }
        Some(window_frame(
            w,
            &record,
            k,
            window_chunk_va(&node.region(), first, k),
        ))
    }

    /// Unback each chunk of the window whose first chunk is `first` in the
    /// region `node` that is reserved on the record `w`.
    fn unreserve_written(&mut self, node: &RegionNode, w: NodeIdx, first: u64)
    {
        let leaves = self.window_leaves(node, first);
        unreserve_leaves(&mut self.arena, &leaves, w);
    }

    /// The leaves of the [`SUPERPAGE_CHUNKS`] chunks of the window whose first
    /// chunk is `first` in the region `node`, read through one
    /// [`chunk::EntryReader`]: each chunk's leaf and entry, `None` for a chunk
    /// with no leaf.
    fn window_leaves(&self, node: &RegionNode, first: u64) -> WindowLeaves
    {
        let height = chunk::table_height(chunk_count(&node.region()));
        let mut leaves = [None; SUPERPAGE_CHUNKS as usize];
        let mut entries = chunk::EntryReader::new(&self.arena, node.table, height);
        for (index, leaf) in (first..).zip(leaves.iter_mut())
        {
            if let Some(chunk::Probe::Leaf(at, entry)) = entries.probe(index)
            {
                *leaf = Some((at, entry));
            }
        }
        leaves
    }

    /// Take the part of its window's run `W` that backs the reserved chunk of
    /// region `reg` holding `va` (`services/memmgr/docs/memory-pool.md` §
    /// Superpage windows), for the chunk's fault under an exclusive hold,
    /// which records it as its chunk's run as it records a selected one: the
    /// chunk's bit leaves the record's, the record counts it held, its entry
    /// is unbacked again, and its pages leave the reserved ones. The take of a
    /// window's last reserved chunk takes the record off the pool's chain,
    /// and counts the window filled when every chunk of it is held on `W`
    /// ([`window_fills`]). The faulting thread's node does not enter: a
    /// window lies whole on the node it was opened from. `None`, changing
    /// nothing, when the chunk is not reserved.
    pub fn take_reserved_chunk(&mut self, reg: NodeIdx, va: u64) -> Option<FrameDesc>
    {
        let node = self.region_node(reg)?;
        let region = node.region();
        let height = chunk::table_height(chunk_count(&region));
        let index = chunk_index(&region, va);
        let chunk::Probe::Leaf(leaf, entry) = chunk::probe(&self.arena, node.table, height, index)
        else
        {
            return None;
        };
        let w = entry.reserved()?;
        let mut record = crate::pool::window_record(&self.arena, w)?;
        let k = index.checked_sub(record.first)?;
        let bit = window_bit(k);
        if record.free & bit == 0
        {
            return None;
        }
        record.free &= !bit;
        record.held = record.held.saturating_add(1);
        self.arena.set_node(w, Node::Reserve(record));
        chunk::set_leaf(&mut self.arena, leaf, ChunkEntry::UNBACKED);
        self.pool.take_reserved(u64::from(DEMAND_CHUNK_PAGES));
        if record.free == 0
        {
            if window_fills(&record)
            {
                self.pool.count_window_filled();
            }
            self.pool.unchain(&mut self.arena, w);
        }
        Some(window_frame(
            w,
            &record,
            k,
            window_chunk_va(&region, record.first, k),
        ))
    }

    /// The superpage window of region `reg` holding its chunk `index`, as its
    /// entries stand (`services/memmgr/docs/memory-pool.md` § Superpage
    /// windows): its first chunk, its leaves, its record and what the record
    /// holds, and which of its chunks a frame record holds on its run `W`,
    /// each named by the slot of its frame record. The record is read from a
    /// reserved chunk's entry, else from the frame record of a chunk held on
    /// `W` ([`FrameDesc::window`]). `None` when the region tiles no
    /// windows, or no chunk of the window is reserved or held on `W`.
    fn window_at(&self, reg: NodeIdx, index: u64) -> Option<WindowAt>
    {
        let node = self.region_node(reg)?;
        let region = node.region();
        if !chunks_tile_windows(&region)
        {
            return None;
        }
        let va = region
            .va_base
            .saturating_add(index.saturating_mul(CHUNK_BYTES));
        let first = chunk_index(&region, va & !(SUPERPAGE_BYTES - 1));
        let leaves = self.window_leaves(&node, first);
        let head_frame = |entry: &ChunkEntry| {
            let head = entry.runs();
            match (head != NODE_NULL).then(|| self.arena.get(head).node)
            {
                Some(Node::Frame(f)) => Some((head, f)),
                _ => None,
            }
        };
        let w = leaves.iter().flatten().find_map(|(_, e)| {
            e.reserved()
                .or_else(|| head_frame(e).and_then(|(_, f)| f.window_record()))
        })?;
        let record = crate::pool::window_record(&self.arena, w)
            .filter(|r| r.reg == reg && r.first == first)?;
        let mut at = WindowAt {
            first,
            leaves,
            record: w,
            cap_slot: record.cap_slot,
            phys_base: record.phys_base,
            span: record.span,
            free: record.free,
            held: [NODE_NULL; SUPERPAGE_CHUNKS as usize],
        };
        for (leaf, slot) in leaves.iter().zip(at.held.iter_mut())
        {
            if let Some((head, f)) = leaf.and_then(|(_, e)| head_frame(&e))
                && f.window_record() == Some(w)
            {
                *slot = head;
            }
        }
        Some(at)
    }

    /// Demote the superpage window of region `reg` holding its chunk `index`
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows): its run
    /// `W` is cut from the top with `split` (the kernel's `memory_split`) at
    /// the edges of each chunk a frame record holds on it, each such chunk's
    /// record moving to the cap of its own part, and each run of its reserved
    /// chunks between them going to the pool, their entries unbacked; once
    /// nothing is held on what is left of `W`, it goes back whole, with no
    /// split, any part no owner holds with it, and the record is closed.
    /// `departing`, when given, is a chunk of the window whose record leaves
    /// next, which may be pinned: a split is refused while any other chunk
    /// held on `W` is pinned, a fill or a map of it in flight on `W`'s cap,
    /// or while a fault holds a chunk's part of `W` it has taken and not yet
    /// recorded, and then nothing changes. A refused split stops the demotion
    /// there: the chunks below it stay on `W`, the record keeping them
    /// ([`ReserveNode::span`]). Returns whether the window is demoted whole,
    /// `true` too for a chunk in no window.
    pub fn demote_window(
        &mut self,
        reg: NodeIdx,
        index: u64,
        departing: Option<u64>,
        mut cuts: impl WindowCuts<S>,
    ) -> bool
    {
        self.demote_with(reg, index, departing, &mut cuts)
    }

    /// [`Ledger::demote_window`] with the cuts borrowed, for a caller that
    /// demotes more than one window with them.
    fn demote_with(
        &mut self,
        reg: NodeIdx,
        index: u64,
        departing: Option<u64>,
        cuts: &mut impl WindowCuts<S>,
    ) -> bool
    {
        let Some(mut at) = self.window_at(reg, index)
        else
        {
            return true;
        };
        let pinned = (0u64..).zip(at.leaves.iter()).any(|(i, leaf)| {
            let k = usize::try_from(i).unwrap_or(usize::MAX);
            leaf.is_some_and(|(_, e)| e.pinned())
                && at.held.get(k).is_some_and(|&h| h != NODE_NULL)
                && departing != Some(at.first.saturating_add(i))
        });
        if pinned
        {
            return false;
        }
        // A fault holds the part of `W` of a chunk it has taken and not yet
        // recorded on the chunk ([`Ledger::take_reserved_chunk`],
        // [`Ledger::reserve_window`]): the record counts it held, the table
        // does not show it, so no cut may give it away.
        let recorded = at.held.iter().filter(|&&h| h != NODE_NULL).count();
        if crate::pool::window_record(&self.arena, at.record)
            .is_some_and(|r| usize::from(r.held) > recorded)
        {
            return false;
        }
        while at.span > 0 && self.cut_off_top(&mut at, cuts)
        {}
        let w = at.record;
        if at.span == 0
        {
            self.pool.close_window(&mut self.arena, w);
            return true;
        }
        let held = at
            .held
            .iter()
            .take(usize::from(at.span))
            .filter(|&&h| h != NODE_NULL)
            .count();
        let Some(mut record) = crate::pool::window_record(&self.arena, w)
        else
        {
            return true;
        };
        record.span = at.span;
        record.free = at.free & window_mask(at.span);
        // At most `SUPERPAGE_CHUNKS` chunks are held.
        record.held = u8::try_from(held).unwrap_or(u8::MAX);
        self.arena.set_node(w, Node::Reserve(record));
        if held == 0
        {
            // Nothing is held on what is left of `W`: it goes back whole, its
            // reserved chunks unbacked, with any part no owner holds.
            unreserve_leaves(&mut self.arena, &at.leaves, w);
            self.pool.return_window(&mut self.arena, w);
            return true;
        }
        if record.free == 0
        {
            // A refused split left chunks held on `W` and none reserved.
            self.pool.unchain(&mut self.arena, w);
        }
        false
    }

    /// Cut the top part off what is left of the run `W` of the window `at`
    /// ([`Ledger::demote_window`]) and give it to its owner
    /// ([`Ledger::give_part`]): the held chunk at the top alone, or the
    /// chunks down from the top to the next held one, none held. Returns
    /// whether the demotion goes on: `false` once no chunk below the top is
    /// held, or when `split` refuses the cut.
    fn cut_off_top(&mut self, at: &mut WindowAt, cuts: &mut impl WindowCuts<S>) -> bool
    {
        let end = u64::from(at.span);
        let top = end.saturating_sub(1);
        let held = at.held;
        let held_at = |k: u64| {
            usize::try_from(k)
                .ok()
                .and_then(|i| held.get(i))
                .is_some_and(|&h| h != NODE_NULL)
        };
        if !(0..end).any(held_at)
        {
            return false;
        }
        let start = if held_at(top)
        {
            top
        }
        else
        {
            (0..top)
                .rev()
                .find(|&j| held_at(j))
                .map_or(0, |j| j.saturating_add(1))
        };
        let cap = if start == 0
        {
            at.cap_slot
        }
        else
        {
            let Some(cap) = cuts.split(at.cap_slot, start.saturating_mul(CHUNK_BYTES))
            else
            {
                return false;
            };
            cap
        };
        let part = FreeRun {
            cap_slot: cap,
            page_count: end
                .saturating_sub(start)
                .saturating_mul(u64::from(DEMAND_CHUNK_PAGES)),
            phys_base: at
                .phys_base
                .saturating_add(start.saturating_mul(CHUNK_BYTES)),
        };
        self.give_part(at, (start, end), part, cuts);
        true
    }

    /// Give `part`, the chunks `[start, end)` of the window `at` cut off its
    /// run with a cap of their own, to its owner ([`Ledger::demote_window`]):
    /// a held chunk's frame record moves to it, or the reserved chunks'
    /// entries are unbacked and it goes to the pool ([`Ledger::file_part`]).
    fn give_part(
        &mut self,
        at: &mut WindowAt,
        (start, end): (u64, u64),
        part: FreeRun,
        cuts: &mut impl WindowCuts<S>,
    )
    {
        let held = usize::try_from(start)
            .ok()
            .and_then(|i| at.held.get(i))
            .copied()
            .unwrap_or(NODE_NULL);
        if held == NODE_NULL
        {
            // The part's reserved chunks leave the reserved pages; a chunk of
            // it neither held nor reserved holds pages no count names, which
            // the push counts free.
            let mut reserved: u32 = 0;
            for k in start..end
            {
                let leaf = usize::try_from(k)
                    .ok()
                    .and_then(|i| at.leaves.get(i))
                    .copied()
                    .flatten();
                if let Some((leaf, entry)) = leaf
                    && entry.reserved() == Some(at.record)
                {
                    chunk::set_leaf(&mut self.arena, leaf, ChunkEntry::UNBACKED);
                    at.free &= !window_bit(k);
                    reserved |= window_bit(k);
                }
            }
            self.pool.take_reserved(chunk_pages_of(reserved));
            self.file_part(part, cuts);
        }
        else if let Node::Frame(mut f) = self.arena.get(held).node
        {
            f.cap_slot = part.cap_slot;
            f.window = OWN_CAP;
            self.arena.set_node(held, Node::Frame(f));
        }
        // `start` is below 32.
        at.span = u8::try_from(start).unwrap_or(0);
    }

    /// File `part`, a released window's run of reserved chunks
    /// ([`Ledger::give_part`]), in the pool with no selection, since a release
    /// can run inside a selection's pass (`services/memmgr/docs/memory-pool.md`
    /// § Superpage windows, Demotion): merged into a neighbour, or in a free
    /// slot outside the arena's reserve; with no such slot, the arena grows by
    /// the part's own first page ([`WindowCuts::map_arena_page`]), which
    /// leaves the pool as an arena page does, and the rest is filed in a slot
    /// of it. When the head cannot be split off or mapped, the part goes
    /// through the reserve, the rest before the head, which merges back into
    /// it when the kernel accepts ([`Ledger::file_last`]).
    fn file_part(&mut self, part: FreeRun, cuts: &mut impl WindowCuts<S>)
    {
        let Err(part) = self.pool.push(&mut self.arena, part)
        else
        {
            return;
        };
        let rest = (part.page_count > 1)
            .then(|| cuts.split(part.cap_slot, PAGE_SIZE))
            .flatten()
            .map(|cap_slot| FreeRun {
                cap_slot,
                page_count: part.page_count.saturating_sub(1),
                phys_base: part.phys_base.saturating_add(PAGE_SIZE),
            });
        let Some(rest) = rest
        else
        {
            self.file_last(part);
            return;
        };
        let head = FreeRun {
            page_count: 1,
            ..part
        };
        if cuts.map_arena_page(&self.arena, head.cap_slot)
        {
            // SAFETY: `map_arena_page` returned `true`, so page `pages()` of
            // the arena's store is mapped writable for the arena alone, for
            // its life (the contract of [`WindowCuts`]).
            unsafe { self.arena.add_page() };
            if let Err(rest) = self.pool.push(&mut self.arena, rest)
            {
                self.file_last(rest);
            }
        }
        else
        {
            self.file_last(rest);
            self.file_last(head);
        }
    }

    /// File `run` through the arena's reserve ([`FreePool::push_reserved`]),
    /// the last resort once no other slot can be had. With the reserve spent
    /// and no neighbour to merge into, the run stays owned, counted in the
    /// pool's total and out of circulation, and is counted stranded
    /// ([`FreePool::stranded_pages`]).
    pub fn file_last(&mut self, run: FreeRun)
    {
        if let Err(run) = self.pool.push_reserved(&mut self.arena, run)
        {
            self.pool.strand(&run);
        }
    }

    /// Release the superpage window whose record is `w` to the pool
    /// ([`Ledger::demote_window`]): back whole when no chunk is held on its
    /// run, else cut around the chunks held. Returns the pages its reserved
    /// chunks gave the pool.
    pub fn release_window(&mut self, w: NodeIdx, mut cuts: impl WindowCuts<S>) -> u64
    {
        self.release_window_with(w, &mut cuts)
    }

    /// [`Ledger::release_window`] with the cuts borrowed.
    fn release_window_with(&mut self, w: NodeIdx, cuts: &mut impl WindowCuts<S>) -> u64
    {
        let Some(record) = crate::pool::window_record(&self.arena, w)
        else
        {
            return 0;
        };
        let before = self.pool.reserved_pages();
        self.demote_with(record.reg, record.first, None, cuts);
        before.saturating_sub(self.pool.reserved_pages())
    }

    /// Release the superpage window of the chunk of region `reg` holding
    /// `va` ([`Ledger::release_window`]) when the chunk is reserved:
    /// before any path but a fault on a whole chunk of the window acts on the
    /// chunk. Returns whether the chunk was reserved.
    pub fn release_reserved_chunk(
        &mut self,
        reg: NodeIdx,
        va: u64,
        cuts: impl WindowCuts<S>,
    ) -> bool
    {
        let Some(w) = self.chunk_at(reg, va).reserved()
        else
        {
            return false;
        };
        self.release_window(w, cuts);
        true
    }

    /// Demote the superpage window of the chunk of region `reg` holding `va`
    /// ([`Ledger::demote_window`]) before the chunk's first run leaves it
    /// alone, the chunk itself being the one leaving, which may be pinned, so
    /// that run is on a cap of its own. Returns the run's record then, as it
    /// stands after the demotion; `None` when the demotion was refused or the
    /// chunk records no run.
    pub fn demote_chunk(
        &mut self,
        reg: NodeIdx,
        va: u64,
        cuts: impl WindowCuts<S>,
    ) -> Option<FrameDesc>
    {
        let region = self.region(reg)?;
        let head = |l: &Self| {
            let at = l.chunk_at(reg, va).runs();
            match (at != NODE_NULL).then(|| l.arena.get(at).node)
            {
                Some(Node::Frame(frame)) => Some(frame),
                _ => None,
            }
        };
        if !head(self)?.in_window()
        {
            return head(self);
        }
        let index = chunk_index(&region, va);
        self.demote_window(reg, index, Some(index), cuts);
        head(self).filter(|frame| !frame.in_window())
    }

    /// Give the chunk `frame` backed back to its superpage window, after
    /// [`Ledger::unback_chunk`] took back its record, for a fault that did
    /// not map it (`services/memmgr/docs/memory-pool.md` § Superpage
    /// windows): the record counts one chunk fewer held on `W`, and the chunk
    /// is reserved again on it, its pages reserved again, so its part of `W`
    /// stays in `W`. A chunk whose entry no longer allows that (it has a run
    /// or a backed page), or whose window is off the chain while the chain
    /// holds [`RESERVING_WINDOWS_MAX`] windows, leaves its part of `W` to no
    /// owner, which goes back to the pool with `W`: at once when nothing else
    /// holds a part of it.
    /// Needs no fresh slot. Returns whether the chunk is reserved again;
    /// `false`, changing nothing, for a frame on a cap of its own or on no
    /// window of `reg`, or a chunk reserved already.
    pub fn return_window_chunk(&mut self, reg: NodeIdx, frame: &FrameDesc) -> bool
    {
        let Some(node) = self.region_node(reg)
        else
        {
            return false;
        };
        let region = node.region();
        let index = chunk_index(&region, frame.va);
        let k = window_chunk_of(frame);
        let Some((w, mut record)) = frame.window_record().and_then(|w| {
            crate::pool::window_record(&self.arena, w)
                .filter(|r| r.reg == reg && index.checked_sub(k) == Some(r.first))
                .map(|r| (w, r))
        })
        else
        {
            return false;
        };
        let height = chunk::table_height(chunk_count(&region));
        let leaf = match chunk::probe(&self.arena, node.table, height, index)
        {
            // Reserved already: the chunk was given back.
            chunk::Probe::Leaf(_, entry) if entry.reserved().is_some() => return false,
            chunk::Probe::Leaf(leaf, entry)
                if entry.state() == ChunkState::Unbacked
                    && entry.backed() == 0
                    && entry.runs() == NODE_NULL
                    && k < u64::from(record.span) =>
            {
                Some(leaf)
            }
            chunk::Probe::Leaf(..) | chunk::Probe::Absent(_) | chunk::Probe::Missing(_) => None,
        };
        record.held = record.held.saturating_sub(1);
        // The chain stays within its bound: a window off it goes back on only
        // while it has room.
        let room = record.chained || self.pool.chained_windows() < RESERVING_WINDOWS_MAX;
        let leaf = leaf.filter(|_| room);
        if let Some(leaf) = leaf
        {
            record.free |= window_bit(k);
            self.pool.add_reserved(u64::from(DEMAND_CHUNK_PAGES));
            // `k` is below 32.
            chunk::set_leaf(
                &mut self.arena,
                leaf,
                ChunkEntry::reserving(w, u8::try_from(k).unwrap_or(0)),
            );
        }
        self.arena.set_node(w, Node::Reserve(record));
        if record.free != 0
        {
            self.pool.chain(&mut self.arena, w);
        }
        else if record.held == 0
        {
            self.pool.return_window(&mut self.arena, w);
        }
        leaf.is_some()
    }

    /// Release the superpage window of region `reg` that a change of the
    /// chunks from `at` on, and not those below, would divide: the window
    /// holding both chunk `at - 1` and chunk `at` ([`Ledger::demote_window`]).
    /// A cut or a discard of the chunk table calls it at each end of its span
    /// first, so it retires whole windows alone ([`WindowRetire`]).
    fn release_window_across(&mut self, reg: NodeIdx, at: u64, cuts: &mut impl WindowCuts<S>)
    {
        let Some(region) = self.region(reg).filter(|_| at > 0)
        else
        {
            return;
        };
        let va = region
            .va_base
            .saturating_add(at.saturating_mul(CHUNK_BYTES));
        let win = va & !(SUPERPAGE_BYTES - 1);
        if !chunks_tile_windows(&region) || win == va || win < region.va_base
        {
            return;
        }
        self.demote_with(reg, at, None, cuts);
    }

    /// Release the `windows` oldest superpage windows that hold a reserved
    /// chunk to the pool, each as [`Ledger::release_window`] releases one:
    /// the oldest first, since a window whose chunks stay reserved longest is
    /// the one its process touches least
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows). Each
    /// window costs a lookup of each of its [`SUPERPAGE_CHUNKS`] chunks, and a
    /// split for each edge of a chunk held on its run. A window whose release
    /// stops with a chunk still reserved, a split refused or a chunk on its
    /// run pinned, moves to the end of the chain and the pass goes on, each
    /// window on the chain looked at once at most, so one such window never
    /// keeps the others' reservations. The chain holds at most
    /// [`RESERVING_WINDOWS_MAX`] windows, so a call looks at that many at
    /// most. Returns the pages released.
    pub fn release_windows(&mut self, windows: u32, mut cuts: impl WindowCuts<S>) -> u64
    {
        self.pool.prune_filled(&mut self.arena);
        let left = self.pool.chained_windows();
        self.release_oldest(windows, left, &mut cuts).0
    }

    /// Release up to `windows` of the oldest windows on the chain, as
    /// [`Ledger::release_windows`] does, looking at `left` windows at most,
    /// each passed over going to the chain's end. Returns the pages released
    /// and the windows looked at.
    fn release_oldest(
        &mut self,
        windows: u32,
        mut left: u64,
        cuts: &mut impl WindowCuts<S>,
    ) -> (u64, u64)
    {
        let mut released: u64 = 0;
        let mut done: u32 = 0;
        let mut looked: u64 = 0;
        while done < windows && left > 0
        {
            let Some((w, _)) = self.pool.oldest_window(&self.arena)
            else
            {
                break;
            };
            left = left.saturating_sub(1);
            looked = looked.saturating_add(1);
            released = released.saturating_add(self.release_window_with(w, cuts));
            if crate::pool::window_record(&self.arena, w).is_some_and(|r| r.free != 0)
            {
                self.pool.unchain(&mut self.arena, w);
                self.pool.chain(&mut self.arena, w);
            }
            else
            {
                done = done.saturating_add(1);
            }
        }
        (released, looked)
    }

    /// Make room on the chain of windows for one more
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows, Bound),
    /// for a fault about to open one: with [`RESERVING_WINDOWS_MAX`] windows
    /// holding a reserved chunk, the oldest that can be released is
    /// ([`Ledger::release_windows`]), each window looked at once at most.
    /// Returns whether the chain has room, the window to open none when it
    /// has not: every window on it passed over, a chunk on its run pinned or
    /// a split refused.
    pub fn window_room(&mut self, cuts: impl WindowCuts<S>) -> bool
    {
        self.pool.prune_filled(&mut self.arena);
        if self.pool.chained_windows() < RESERVING_WINDOWS_MAX
        {
            return true;
        }
        self.release_windows(1, cuts);
        self.pool.chained_windows() < RESERVING_WINDOWS_MAX
    }

    /// The cap of a run backing the superpage window at `win` of region
    /// `reg` when the window is one translation but for the size of its
    /// leaves: every chunk of it resident with every page backed, by runs
    /// whose frames lie at one offset from their addresses, a multiple of
    /// [`SUPERPAGE_BYTES`], so its frames are contiguous from an aligned one
    /// and a same-rights protect of it makes it one large leaf
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows,
    /// Re-promotion). `None` otherwise. Reads each chunk's entry and runs.
    #[must_use]
    pub fn window_promotable(&self, reg: NodeIdx, win: u64) -> Option<u64>
    {
        let mut offset = None;
        let mut cap = 0;
        for i in 0..u64::from(SUPERPAGE_CHUNKS)
        {
            let entry = self.chunk_at(reg, win.saturating_add(i.saturating_mul(CHUNK_BYTES)));
            if entry.state() != ChunkState::Resident || entry.backed() != u16::MAX
            {
                return None;
            }
            let mut same = true;
            self.for_each_run(entry, |run| {
                let at = run.phys_base.wrapping_sub(run.va);
                same &= *offset.get_or_insert(at) == at;
                cap = run.cap_slot;
            });
            if !same
            {
                return None;
            }
        }
        offset
            .filter(|at| at.is_multiple_of(SUPERPAGE_BYTES))
            .map(|_| cap)
    }

    /// Find, from `hand`, the superpage windows a same-rights protect makes
    /// one large leaf ([`Ledger::window_promotable`]): windows whole in a
    /// region whose chunks tile its windows ([`chunks_tile_windows`]), of a
    /// process that has an address-space cap, from the window of
    /// each region's next chunk with an entry. Writes them to `out`, up to
    /// its length, in record order and address order, taking a step for each
    /// region and each window looked at, `budget` steps at most, and leaves
    /// `hand` past the last window looked at. Returns the windows written
    /// and whether the pass is done: past the last record, the hand goes back
    /// to the start.
    pub fn promotable_windows(
        &self,
        hand: &mut ClockHand,
        budget: u64,
        out: &mut [Promotable],
    ) -> (usize, bool)
    {
        let Some(mut rec) = self.resume(hand)
        else
        {
            *hand = ClockHand::START;
            return (0, true);
        };
        let (mut found, mut left) = (0, budget);
        while left > 0 && found < out.len()
        {
            left = left.saturating_sub(1);
            let aspace = self.aspace_cap(rec);
            let next = (aspace != 0)
                .then(|| self.region_from(rec, hand.va))
                .flatten();
            let Some((reg, node)) = next
            else
            {
                hand.va = 0;
                if let Some(after) = self.record_after(rec)
                {
                    rec = after;
                    continue;
                }
                *hand = ClockHand::START;
                return (found, true);
            };
            let region = node.region();
            let end = region.va_base.saturating_add(region.len);
            let Some(base) = self.next_chunk_with_entry(reg, hand.va.max(region.va_base))
            else
            {
                hand.va = end;
                continue;
            };
            let win = base & !(SUPERPAGE_BYTES - 1);
            let win_end = win.saturating_add(SUPERPAGE_BYTES);
            if chunks_tile_windows(&region)
                && win >= region.va_base
                && win_end <= end
                && let Some(cap) = self.window_promotable(reg, win)
                && let Some(slot) = out.get_mut(found)
            {
                *slot = Promotable {
                    aspace,
                    va: win,
                    prot: region.prot,
                    cap,
                };
                found = found.saturating_add(1);
            }
            hand.va = win_end.min(end);
        }
        hand.badge = self.record(rec).map(|r| r.badge);
        (found, false)
    }

    /// Release the windows' reserved chunks to the pool in one pass over the
    /// chain, `batch` windows at a time, the oldest first
    /// ([`Ledger::release_windows`]), running the selection `pick` again
    /// after each batch that released a page, until it is met: no reservation
    /// fails a draw the pool could meet with it released
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows). The pass
    /// looks at each window on the chain once, at most
    /// [`RESERVING_WINDOWS_MAX`], a window passed over going to the chain's
    /// end, so it releases every window that can be released within one
    /// bounded hold of the ledger lock. The caller's own selection came up
    /// short before the call. `restock` runs before every batch, so the caller
    /// can make good what its earlier splits spent: a split refused for want
    /// of it leaves a window's chunks reserved. `None` once the pass ends with
    /// `pick` unmet.
    pub fn select_releasing<T, E>(
        &mut self,
        batch: u32,
        mut pick: impl FnMut(&mut Self) -> Result<T, E>,
        mut restock: impl FnMut(&mut Self),
        mut cuts: impl WindowCuts<S>,
    ) -> Option<T>
    {
        self.pool.prune_filled(&mut self.arena);
        let mut left = self.pool.chained_windows();
        while left > 0 && self.pool.reserved_pages() > 0
        {
            restock(self);
            let (released, looked) = self.release_oldest(batch.max(1), left, &mut cuts);
            if looked == 0
            {
                break;
            }
            left = left.saturating_sub(looked);
            if released > 0
                && let Ok(found) = pick(self)
            {
                return Some(found);
            }
        }
        None
    }

    /// The base of the first chunk of region `reg` that has an entry, at or
    /// past the chunk holding `va`, which lies in the region: `None` when no
    /// chunk from there has one, or when `reg` holds no region. The walk
    /// visits the table's nodes above the chunks that have an entry, and skips
    /// every subtree with none ([`chunk::next_entry`]), so its cost follows
    /// the chunks the process touched, not the VA the region spans.
    #[must_use]
    pub fn next_chunk_with_entry(&self, reg: NodeIdx, va: u64) -> Option<u64>
    {
        let node = self.region_node(reg)?;
        let (i, _) = chunk::next_entry(
            &self.arena,
            node.table,
            chunk::table_height(chunk_count(&node.region())),
            chunk_index(&node.region(), va),
        )?;
        Some(
            node.region()
                .va_base
                .saturating_add(i.saturating_mul(CHUNK_BYTES)),
        )
    }

    /// Record on the resident chunk of region `reg` holding `page_base` the
    /// accessed bits `accessed` read from its pages since the last sweep (one
    /// bit per page of the chunk, as [`ChunkEntry::sweep`] takes them): when
    /// one is set for a page the chunk holds, its age resets to 0. Returns
    /// whether one was; `false`, changing nothing, otherwise, and for a
    /// chunk in another state or a `reg` that holds no region.
    pub fn record_access(&mut self, reg: NodeIdx, page_base: u64, accessed: u16) -> bool
    {
        let Some(node) = self.region_node(reg)
        else
        {
            return false;
        };
        let entry = self.chunk_at(reg, page_base);
        if entry.state() != ChunkState::Resident || accessed & entry.backed() == 0
        {
            return false;
        }
        let mut table = node.table;
        chunk::set_entry(
            &mut self.arena,
            &mut table,
            chunk::table_height(chunk_count(&node.region())),
            chunk_index(&node.region(), page_base),
            entry.sweep(accessed),
        );
        true
    }

    /// Free slots outside the arena's reserve that [`Ledger::back_chunk`]
    /// needs for a run of the chunk of region `reg` holding `page_base`: one
    /// for the run's descriptor, and one for each node of the chunk's path in
    /// the table that does not exist yet.
    #[must_use]
    pub fn back_slots(&self, reg: NodeIdx, page_base: u64) -> u64
    {
        let path = self.region_node(reg).map_or(0, |node| {
            chunk::missing_slots(
                &self.arena,
                node.table,
                chunk::table_height(chunk_count(&node.region())),
                chunk_index(&node.region(), page_base),
            )
        });
        path.saturating_add(1)
    }

    /// The slots of [`Ledger::back_slots`] that `cache` does not hold: those a
    /// record from it ([`Ledger::back_chunk_pinned`]) still takes from the
    /// free list.
    #[must_use]
    pub fn back_slots_beyond(&self, reg: NodeIdx, page_base: u64, cache: &SlotCache) -> u64
    {
        self.back_slots(reg, page_base).saturating_sub(cache.len())
    }

    /// Record `frame`, a run memmgr mapped at `frame.va` in region `reg` of
    /// `rec`, on the run list of the chunk holding it, mark its pages backed in
    /// the chunk's entry ([`ChunkEntry::back`]), and charge it to the budget
    /// node of `rec`, or, in a committed region, whose commitment carries its
    /// charge already, take its pages off `promised`. Either all of it is
    /// recorded or nothing changes.
    ///
    /// # Errors
    /// [`BackError::NoRecord`] when `rec` holds no record,
    /// [`BackError::NoRegion`] when `reg` holds no region,
    /// [`BackError::Outside`] when the run is unaligned or leaves the region,
    /// [`BackError::Chunk`] when the chunk's entry refuses the run (it leaves
    /// the chunk, covers a backed page, or the chunk is evicting or compressed),
    /// and [`BackError::NoSlot`] when the arena has fewer free slots than
    /// [`Ledger::back_slots`].
    pub fn back_chunk(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        frame: FrameDesc,
    ) -> Result<(), BackError>
    {
        let mut no_slots = SlotCache::EMPTY;
        self.back_chunk_as(rec, reg, frame, Backing::Mapped, &mut no_slots)
    }

    /// Record `frame` as [`Ledger::back_chunk`] does, before memmgr maps
    /// it, and pin its chunk ([`ChunkEntry::pin`]), so no eviction takes the
    /// chunk while the run is written and mapped with G released
    /// (`services/memmgr/docs/memory-pool.md` § Demand faults). The slots of
    /// the record, the run's descriptor and the missing nodes of the chunk's
    /// path, come from `cache` first, then from the free list
    /// ([`Arena::take`]). The chunk's pages count in no evictable resident
    /// total while it is pinned. The fault ends with [`Ledger::unpin_chunk`]
    /// once the run is mapped, or with [`Ledger::unback_chunk`] when it is
    /// not.
    ///
    /// # Errors
    /// As [`Ledger::back_chunk`]'s, [`BackError::NoSlot`] when `cache` and
    /// the free list together hold fewer slots than [`Ledger::back_slots`].
    pub fn back_chunk_pinned(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        frame: FrameDesc,
        cache: &mut SlotCache,
    ) -> Result<(), BackError>
    {
        self.back_chunk_as(rec, reg, frame, Backing::Pinned, cache)
    }

    /// [`Ledger::back_chunk`], pinning the chunk for [`Backing::Pinned`] and
    /// taking its slots from `cache` first.
    fn back_chunk_as(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        frame: FrameDesc,
        backing: Backing,
        cache: &mut SlotCache,
    ) -> Result<(), BackError>
    {
        let charged = self.record(rec).ok_or(BackError::NoRecord)?.budget;
        let mut node = self.region_node(reg).ok_or(BackError::NoRegion)?;
        let region = node.region();
        let end = u64::from(frame.page_count)
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| frame.va.checked_add(bytes))
            .ok_or(BackError::Outside)?;
        if !frame.va.is_multiple_of(PAGE_SIZE)
            || frame.va < region.va_base
            || end > region.va_base.saturating_add(region.len)
        {
            return Err(BackError::Outside);
        }
        let (chunk_base, _) = chunk_for(&region, frame.va);
        // The run starts in its chunk, so its page offset is below the chunk's
        // `DEMAND_CHUNK_PAGES` pages.
        let first = u32::try_from(frame.va.saturating_sub(chunk_base) / PAGE_SIZE)
            .map_err(|_| BackError::Outside)?;
        let height = chunk::table_height(chunk_count(&region));
        let index = chunk_index(&region, frame.va);
        let entry = chunk::entry(&self.arena, node.table, height, index);
        // Refuse the run before taking any slot, so a refusal changes nothing.
        entry
            .back(first, frame.page_count, NODE_NULL)
            .map_err(BackError::Chunk)?;
        let path = chunk::missing_slots(&self.arena, node.table, height, index);
        if self.arena.available_with(cache) < path.saturating_add(1)
        {
            return Err(BackError::NoSlot);
        }
        let run = self
            .arena
            .take(cache, Node::Frame(frame), entry.runs())
            .ok_or(BackError::NoSlot)?;
        let backed = entry
            .back(first, frame.page_count, run)
            .map_err(BackError::Chunk)?;
        let backed = match backing
        {
            Backing::Pinned => backed.pin(),
            Backing::Mapped => backed,
        };
        if !chunk::set_entry_from(
            &mut self.arena,
            cache,
            &mut node.table,
            height,
            index,
            backed,
        )
        {
            self.arena.free(run);
            return Err(BackError::NoSlot);
        }
        self.arena.set_node(reg, Node::Region(node));
        self.count_entry(rec, &node, entry, backed);
        if self.commit_at(node.commit).is_some()
        {
            *self.promised.get_mut() = self.promised().saturating_sub(u64::from(frame.page_count));
        }
        else
        {
            budget::charge(&mut self.arena, charged, u64::from(frame.page_count));
        }
        Ok(())
    }

    /// Unpin the chunk of region `reg` holding `va`, which
    /// [`Ledger::back_chunk_pinned`] pinned, once its run is mapped: its pages
    /// count in its evictable resident total again, and eviction may take it.
    /// Nothing for a region slot that holds no region.
    pub fn unpin_chunk(&mut self, rec: NodeIdx, reg: NodeIdx, va: u64)
    {
        let Some(mut node) = self.region_node(reg)
        else
        {
            return;
        };
        let height = chunk::table_height(chunk_count(&node.region()));
        let index = chunk_index(&node.region(), va);
        let entry = chunk::entry(&self.arena, node.table, height, index);
        let unpinned = entry.unpin();
        if unpinned == entry
            || !chunk::set_entry(&mut self.arena, &mut node.table, height, index, unpinned)
        {
            return;
        }
        self.arena.set_node(reg, Node::Region(node));
        self.count_entry(rec, &node, entry, unpinned);
    }

    /// Record a run for a demand fault on the chunk of region `reg` of `rec`
    /// holding `page_base` with the ledger lock G held shared, as
    /// [`Ledger::back_chunk_pinned`] records a run selected under an exclusive
    /// hold: the first run of the calling thread's run cache `cache` becomes
    /// the chunk's one run, charged to the budget node of `rec`, the chunk
    /// pinned (`services/memmgr/docs/memory-pool.md` § Demand faults,
    /// § Concurrency). Only the common fault is served: in an uncommitted
    /// region, on an unbacked chunk of [`DEMAND_CHUNK_PAGES`] pages, the run
    /// from the cache, the missing nodes of the chunk's path in the table from
    /// `slots`, and a charge that both the max of every node of the record's
    /// chain and the free pages outside `promised` admit, of which a charge
    /// to a node outside the system reserve must leave `reserve`
    /// ([`Self::growth_floor`]; [`Ledger::admit`]).
    ///
    /// The admission is all or nothing, each part one compare-and-swap that
    /// checks its bound: the charge raises the chain's counts
    /// ([`budget::reserve`]), and the run's pages leave the selectable pages
    /// ([`FreePool::reserve_listed`]); a refusal of the second takes back the
    /// first. Shared faults admitted at once thus never pass a max or the
    /// floor together. The run's slot on the cache becomes its frame
    /// descriptor, so the record takes no slot of the free list. Returns the
    /// run's descriptor; the fault ends with [`Ledger::unpin_shared`] once
    /// the run is mapped, or, under an exclusive hold, with
    /// [`Ledger::unback_chunk`] when it is not.
    ///
    /// # Safety
    /// The caller holds G, shared or exclusive, and the stripe of `rec`, so
    /// no other thread reaches the record's region, chunk table or run lists;
    /// `cache` is the calling thread's run cache and `slots` its slot cache,
    /// which no other thread uses meanwhile. Every other write of the ledger
    /// (a counters slot whole, a budget node, the pool's lists, another
    /// thread's cache) is made only under an exclusive hold of G.
    ///
    /// # Errors
    /// The [`Escalate`] that sends the fault to an exclusive hold; nothing
    /// changes then.
    pub unsafe fn fault_shared(
        &self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        cache: NodeIdx,
        slots: &mut SlotCache,
        reserve: u64,
    ) -> Result<FrameDesc, Escalate>
    {
        // SAFETY: the caller's contract.
        unsafe {
            self.fault_shared_probed(
                rec,
                reg,
                page_base,
                cache,
                slots,
                reserve,
                None,
                Superpages::Unserved,
            )
        }
    }

    /// [`Ledger::fault_shared`], given the faulting chunk as [`chunk::probe`]
    /// found it within the same hold, or `None` to probe it here. With
    /// [`Superpages::Served`], a reserved chunk is backed with its part of
    /// its window's run ([`Ledger::take_reserved_shared`]); the caller serves
    /// it so at `NORMAL` alone. Otherwise its fault goes to an exclusive hold.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s, and `probe`, when given, read under
    /// the hold the caller holds now, with no write of the table since.
    #[expect(
        clippy::too_many_arguments,
        reason = "fault_shared's arguments, the faulting chunk's probe and whether windows are served"
    )]
    unsafe fn fault_shared_probed(
        &self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        cache: NodeIdx,
        slots: &mut SlotCache,
        reserve: u64,
        probe: Option<chunk::Probe>,
        windows: Superpages,
    ) -> Result<FrameDesc, Escalate>
    {
        const PAGES: u64 = DEMAND_CHUNK_PAGES as u64;
        let charged = self.record(rec).ok_or(Escalate::Path)?.budget;
        let mut node = self.region_node(reg).ok_or(Escalate::Path)?;
        let region = node.region();
        if node.commit != NODE_NULL || !region_contains(region.va_base, region.len, page_base)
        {
            return Err(Escalate::Path);
        }
        let (chunk_base, chunk_pages) = chunk_for(&region, page_base);
        let height = chunk::table_height(chunk_count(&region));
        let index = chunk_index(&region, page_base);
        let probe = probe.unwrap_or_else(|| chunk::probe(&self.arena, node.table, height, index));
        let entry = probe.entry();
        if chunk_pages == DEMAND_CHUNK_PAGES && entry.state() == ChunkState::Reserved
        {
            if windows != Superpages::Served
            {
                return Err(Escalate::Window);
            }
            let at = Placed {
                rec,
                charged,
                node,
                index,
                va: chunk_base,
            };
            // SAFETY: the caller's contract.
            return unsafe { self.take_reserved_shared(&at, probe, slots, reserve) };
        }
        if chunk_pages != DEMAND_CHUNK_PAGES
            || entry.state() != ChunkState::Unbacked
            || entry.back(0, DEMAND_CHUNK_PAGES, NODE_NULL).is_err()
        {
            return Err(Escalate::Path);
        }
        if slots.len() < probe.missing()
        {
            return Err(Escalate::Slots);
        }
        let (run, slot) = self
            .pool
            .cache_first(&self.arena, cache)
            .ok_or(Escalate::Cache)?;
        // SAFETY: the caller's contract: every other write of the chain's
        // counters, max and links is made under an exclusive hold of G.
        unsafe { budget::reserve(&self.arena, charged, PAGES) }.map_err(|_| Escalate::Limit)?;
        let floor = budget::floor(&self.arena, charged, reserve);
        if !self.pool.reserve_listed(PAGES, |selectable| {
            self.uncommitted_free_at(selectable).saturating_sub(floor)
        })
        {
            // SAFETY: as above; the pages were reserved just now.
            unsafe { budget::unreserve(&self.arena, charged, PAGES) };
            return Err(Escalate::Reserve);
        }
        // SAFETY: the caller's contract makes every slot written below the
        // calling thread's alone: those of `slots`, the run's slot and the
        // cache node of its own run cache, and the region node, the chunk
        // table and the run list of `rec`, whose stripe it holds.
        let mut owned = unsafe { self.arena.owned() };
        let backed = entry
            .back(0, DEMAND_CHUNK_PAGES, slot)
            .map_err(|_| Escalate::Path)
            .map(ChunkEntry::pin);
        // The checks above make both the entry and the path's slots certain;
        // a refusal all the same takes the admission back.
        let Ok(backed) = backed
        else
        {
            self.pool.unreserve_listed(PAGES);
            // SAFETY: as above.
            unsafe { budget::unreserve(&self.arena, charged, PAGES) };
            return Err(Escalate::Path);
        };
        let written = chunk::set_probed(
            &mut owned,
            slots,
            &mut node.table,
            height,
            index,
            backed,
            probe,
        );
        if !written
        {
            self.pool.unreserve_listed(PAGES);
            // SAFETY: as above.
            unsafe { budget::unreserve(&self.arena, charged, PAGES) };
            return Err(Escalate::Slots);
        }
        // Only this thread pops its cache, so the pop takes the run
        // `cache_first` found.
        let popped = self.pool.cache_pop_owned(&owned, cache);
        debug_assert_eq!(popped, Some((run, slot)));
        let frame = FrameDesc {
            cap_slot: run.cap_slot,
            page_count: DEMAND_CHUNK_PAGES,
            phys_base: run.phys_base,
            va: chunk_base,
            ..FrameDesc::EMPTY
        };
        owned.set(
            slot,
            Slot {
                node: Node::Frame(frame),
                next: entry.runs(),
            },
        );
        owned.set_node(reg, Node::Region(node));
        // SAFETY: as above.
        unsafe { self.count_entry_shared(rec, &node, entry, backed) };
        Ok(frame)
    }

    /// [`Ledger::fault_shared`] of the reserved chunk `at`, as `probe` found
    /// it, with the ledger lock G held shared
    /// (`services/memmgr/docs/memory-pool.md` § Superpage windows): the chunk
    /// is backed with its part of its window's run `W`, a frame record on
    /// `W`'s cap at the chunk's offset ([`FrameDesc::window`]) in a slot of
    /// the thread's slot cache `slots`, as [`Ledger::take_reserved_chunk`]
    /// backs one under an exclusive hold, with no split, whatever node the
    /// faulting thread is on. The admission is the cached run's, all or nothing: the charge raises the chain's counts
    /// ([`budget::reserve`]) and the chunk's pages leave the selectable and
    /// the reserved ones ([`FreePool::reserve_reserved`]). The take of the
    /// window's last reserved chunk counts the window filled when every chunk
    /// of it is held on `W`, and leaves its record, which then reserves no
    /// chunk, on the chain for the next exclusive holder to unlink
    /// ([`FreePool::prune_filled`]). The chunk is pinned; the fault ends
    /// as one on a cached run does.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s. The window's record is named only by
    /// the entries of its region's chunk table, which the stripe of `at.rec`
    /// keeps the calling thread's, and by the pool's chain of records, whose
    /// links only an exclusive holder of G walks or writes; this take writes
    /// the record's reserved chunks alone.
    ///
    /// # Errors
    /// [`Escalate::Window`] for a chunk its window's record does not hold
    /// reserved, [`Escalate::Slots`] when `slots` is empty, and
    /// [`Escalate::Limit`] and [`Escalate::Reserve`] for the admission.
    /// Nothing changes then.
    unsafe fn take_reserved_shared(
        &self,
        at: &Placed,
        probe: chunk::Probe,
        slots: &mut SlotCache,
        reserve: u64,
    ) -> Result<FrameDesc, Escalate>
    {
        const PAGES: u64 = DEMAND_CHUNK_PAGES as u64;
        let chunk::Probe::Leaf(leaf, entry) = probe
        else
        {
            return Err(Escalate::Path);
        };
        let w = entry.reserved().ok_or(Escalate::Path)?;
        let mut record = crate::pool::window_record(&self.arena, w).ok_or(Escalate::Path)?;
        let k = at.index.checked_sub(record.first).ok_or(Escalate::Path)?;
        let bit = window_bit(k);
        if record.free & bit == 0
        {
            return Err(Escalate::Window);
        }
        if slots.is_empty()
        {
            return Err(Escalate::Slots);
        }
        // SAFETY: the caller's contract: every other write of the chain's
        // counters, max and links is made under an exclusive hold of G.
        unsafe { budget::reserve(&self.arena, at.charged, PAGES) }.map_err(|_| Escalate::Limit)?;
        let floor = budget::floor(&self.arena, at.charged, reserve);
        if !self.pool.reserve_reserved(PAGES, |selectable| {
            self.uncommitted_free_at(selectable).saturating_sub(floor)
        })
        {
            // SAFETY: as above; the pages were reserved just now.
            unsafe { budget::unreserve(&self.arena, at.charged, PAGES) };
            return Err(Escalate::Reserve);
        }
        // SAFETY: the caller's contract makes every slot written below the
        // calling thread's alone: those of `slots`, the chunk table of
        // `at.rec`, whose stripe it holds, and the window's record, which
        // that table's entries name.
        let mut owned = unsafe { self.arena.owned() };
        let frame = window_frame(w, &record, k, at.va);
        let Some(frame_at) = owned.take(slots, Node::Frame(frame), NODE_NULL)
        else
        {
            self.pool.unreserve_reserved(PAGES);
            // SAFETY: as above.
            unsafe { budget::unreserve(&self.arena, at.charged, PAGES) };
            return Err(Escalate::Slots);
        };
        record.free &= !bit;
        record.held = record.held.saturating_add(1);
        owned.set_node(w, Node::Reserve(record));
        // An unbacked entry takes a whole chunk's run.
        let backed = ChunkEntry::UNBACKED
            .back(0, DEMAND_CHUNK_PAGES, frame_at)
            .map_or(ChunkEntry::UNBACKED, ChunkEntry::pin);
        chunk::set_leaf(&mut owned, leaf, backed);
        if record.free == 0
        {
            if window_fills(&record)
            {
                self.pool.count_window_filled();
            }
            self.pool.note_shared_last_take();
        }
        // SAFETY: as above.
        unsafe { self.count_entry_shared(at.rec, &at.node, entry, backed) };
        Ok(frame)
    }

    /// [`Ledger::unpin_chunk`] with the ledger lock G held shared, for a run
    /// [`Ledger::fault_shared`] recorded once it is mapped.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s.
    pub unsafe fn unpin_shared(&self, rec: NodeIdx, reg: NodeIdx, va: u64)
    {
        let Some(node) = self.region_node(reg)
        else
        {
            return;
        };
        let height = chunk::table_height(chunk_count(&node.region()));
        let index = chunk_index(&node.region(), va);
        // The fault's record gave the chunk its leaf, so the write takes no
        // slot and leaves the table's root as it is.
        let chunk::Probe::Leaf(leaf, entry) = chunk::probe(&self.arena, node.table, height, index)
        else
        {
            return;
        };
        let unpinned = entry.unpin();
        if unpinned == entry
        {
            return;
        }
        // SAFETY: the caller's contract makes the region node and the chunk
        // table of `rec` the calling thread's alone.
        let mut owned = unsafe { self.arena.owned() };
        chunk::set_leaf(&mut owned, leaf, unpinned);
        // SAFETY: as above.
        unsafe { self.count_entry_shared(rec, &node, entry, unpinned) };
    }

    /// [`Ledger::unpin_shared`] of each of `runs`, the runs of one window
    /// [`Ledger::fault_shared_window`] recorded, their chunks' leaves read
    /// through one [`chunk::EntryReader`], so a chunk under the directory of
    /// the one before it walks no path.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s.
    pub unsafe fn unpin_shared_runs(&self, rec: NodeIdx, reg: NodeIdx, runs: &WindowRuns)
    {
        let Some(node) = self.region_node(reg)
        else
        {
            return;
        };
        let region = node.region();
        let mut leaves = [None; window::WINDOW_CHUNKS];
        {
            let height = chunk::table_height(chunk_count(&region));
            let mut entries = chunk::EntryReader::new(&self.arena, node.table, height);
            for (leaf, frame) in leaves.iter_mut().zip(runs.frames())
            {
                // The fault's record gave the chunk its leaf, so the write
                // takes no slot and leaves the table's root as it is.
                if let Some(chunk::Probe::Leaf(at, entry)) =
                    entries.probe(chunk_index(&region, frame.va))
                {
                    *leaf = Some((at, entry));
                }
            }
        }
        // SAFETY: the caller's contract makes the region node and the chunk
        // table of `rec` the calling thread's alone.
        let mut owned = unsafe { self.arena.owned() };
        for (at, entry) in leaves.into_iter().flatten()
        {
            let unpinned = entry.unpin();
            if unpinned != entry
            {
                chunk::set_leaf(&mut owned, at, unpinned);
                // SAFETY: as above.
                unsafe { self.count_entry_shared(rec, &node, entry, unpinned) };
            }
        }
    }

    /// The window a demand fault on `page_base` of region `reg` backs
    /// ([`window::fault_span`]), from the backed masks of the region's chunks
    /// and its isolation score ([`RegionNode::fault_score`]): `None` when
    /// `reg` holds no region, or the page lies outside it or is backed. It
    /// reads at most [`window::SPAN_READS`] chunk entries, through one
    /// [`chunk::EntryReader`], so an entry under the directory of the last
    /// one read costs its leaf's slot alone, and never a run.
    #[must_use]
    pub fn demand_window(&self, reg: NodeIdx, page_base: u64) -> Option<FaultSpan>
    {
        self.demand_window_probed(reg, page_base, &mut WindowProbes::around(0))
    }

    /// [`Self::demand_window`], which records in `probes` the faulting
    /// page's chunk and each chunk near it whose mask the window read, as
    /// [`chunk::EntryReader::probe`] finds them through the reader that reads
    /// the masks, so the window's records within the same hold
    /// ([`Ledger::fault_shared_window`]) walk no path the read walked.
    fn demand_window_probed(
        &self,
        reg: NodeIdx,
        page_base: u64,
        probes: &mut WindowProbes,
    ) -> Option<FaultSpan>
    {
        let node = self.region_node(reg)?;
        let region = node.region();
        if !region_contains(region.va_base, region.len, page_base)
        {
            return None;
        }
        let height = chunk::table_height(chunk_count(&region));
        let page = page_base.saturating_sub(region.va_base) / PAGE_SIZE;
        let mut entries = chunk::EntryReader::new(&self.arena, node.table, height);
        *probes =
            WindowProbes::around(page.checked_div(u64::from(DEMAND_CHUNK_PAGES)).unwrap_or(0));
        window::fault_span(
            page,
            region.len.div_ceil(PAGE_SIZE),
            node.fault_score(),
            |index| {
                let entry = if probes.holds(index)
                {
                    let found = entries.probe(index);
                    probes.set(index, found);
                    found.map_or(ChunkEntry::UNBACKED, chunk::Probe::entry)
                }
                else
                {
                    entries.entry(index)
                };
                // A chunk in any state but unbacked with no backed page holds
                // data somewhere, or is declined: no window covers it.
                // A reserved chunk holds no data: its run is the window's.
                if entry.backed() == 0
                    && !matches!(entry.state(), ChunkState::Unbacked | ChunkState::Reserved)
                {
                    u16::MAX
                }
                else
                {
                    entry.backed()
                }
            },
        )
    }

    /// Set the isolation score of region `reg` to `score`, the one the
    /// window of its demand fault left ([`Self::demand_window`]). Nothing
    /// for a slot that holds no region.
    pub fn set_fault_score(&mut self, reg: NodeIdx, score: u8)
    {
        if let Some(mut node) = self.region_node(reg)
            && node.fault_score() != score
        {
            node.set_fault_score(score);
            self.arena.set_node(reg, Node::Region(node));
        }
    }

    /// [`Ledger::set_fault_score`] with the ledger lock G held shared.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s, `reg` a region of its `rec`.
    unsafe fn set_fault_score_shared(&self, reg: NodeIdx, score: u8)
    {
        let Some(mut node) = self.region_node(reg)
        else
        {
            return;
        };
        if node.fault_score() == score
        {
            return;
        }
        node.set_fault_score(score);
        // SAFETY: the caller's contract makes the region node of `rec` the
        // calling thread's alone: every other writer of it holds G exclusive
        // or the stripe of `rec`, and the node is read and written back here
        // within one hold.
        let owned = unsafe { self.arena.owned() };
        owned.set_node(reg, Node::Region(node));
    }

    /// Whether a demand fault's window takes chunks past the faulting one: only
    /// while the pressure level is `Normal` ([`Self::pressure_state`], from
    /// `last`, the state the last turn recorded, of a pool of `pool_total`
    /// pages), since a further chunk is a prefetch
    /// (`services/memmgr/docs/memory-pool.md` § Demand faults).
    #[must_use]
    pub fn window_extends(&self, last: PressureState, pool_total: u64) -> bool
    {
        self.pressure_state(last, pool_total).level == PressureLevel::Normal
    }

    /// Record the window of a demand fault on `page_base` of region `reg` of
    /// `rec` ([`Self::demand_window`]) with the ledger lock G held shared: the
    /// faulting page's chunk, which the window must cover whole, as
    /// [`Ledger::fault_shared`] records it; the region's isolation score the
    /// window left; and, while [`Self::window_extends`] (from `last` and
    /// `pool_total`), each further chunk of the window, nearest first
    /// ([`FaultSpan::further`]), by a [`Ledger::fault_shared`] of its own,
    /// until one is not admitted. The thread's caches must hold what the whole
    /// window takes ([`Self::shared_window_room`]), or the fault goes to an
    /// exclusive hold, which takes runs and slots from the pool and the arena,
    /// so a window is never cut short for want of the caches. A further chunk
    /// is a prefetch, so its refusal changes nothing of its own and ends the
    /// window, the chunks before it recorded. Writes the runs to `runs`, the
    /// faulting chunk's first, in place of the runs it held, so a window is
    /// not copied on its way to the caller; each ends as one
    /// [`Ledger::fault_shared`] recorded does. With [`Superpages::Served`],
    /// the caller serves superpage windows: at NORMAL, a reserved chunk of the
    /// window is backed with its part of its window's run, with no split
    /// ([`Ledger::take_reserved_shared`]), and a fault that would open its
    /// superpage window, or whose further chunks cross into one that would
    /// open, goes to an exclusive hold, read from the chunks the window read
    /// before any walk ([`Ledger::window_opens`]). With
    /// [`Superpages::Unserved`], a reserved chunk's fault goes to an
    /// exclusive hold, and a fault is served as though no superpage window
    /// opened.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s.
    ///
    /// # Errors
    /// The [`Escalate`] that sends the fault to an exclusive hold, nothing
    /// changed: [`Escalate::Path`] when the window does not cover the
    /// faulting page's chunk whole, [`Escalate::Window`] when the fault opens
    /// its superpage window, [`Self::shared_window_room`]'s, and
    /// [`Ledger::fault_shared`]'s for that chunk; `runs` is unchanged then.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fault's record, region and page, the thread's run and slot caches, the \
                  reserve, the pressure state and pool size its further chunks read, the runs \
                  it writes, and whether superpage windows are served"
    )]
    pub unsafe fn fault_shared_window(
        &self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        cache: NodeIdx,
        slots: &mut SlotCache,
        reserve: u64,
        last: PressureState,
        pool_total: u64,
        runs: &mut WindowRuns,
        windows: Superpages,
    ) -> Result<(), Escalate>
    {
        let mut probes = WindowProbes::around(0);
        let span = self
            .demand_window_probed(reg, page_base, &mut probes)
            .ok_or(Escalate::Path)?;
        let region = self.region(reg).ok_or(Escalate::Path)?;
        let page = page_base.saturating_sub(region.va_base) / PAGE_SIZE;
        let (first, end) = span.in_chunk(page);
        if end.saturating_sub(first) != u64::from(DEMAND_CHUNK_PAGES)
        {
            return Err(Escalate::Path);
        }
        let probe = probes.get(page.checked_div(u64::from(DEMAND_CHUNK_PAGES)).unwrap_or(0));
        // A window is opened, and a reserved chunk's part of it taken, at
        // NORMAL alone, where a window is completed; the caches are checked for a
        // window that may extend. Whether it does is read again once the
        // faulting chunk's charge is taken. A window of the faulting chunk
        // alone, in an open superpage window or none, reads neither.
        let served = windows != Superpages::Unserved;
        if served
            && probe.is_none_or(|found| found.entry() == ChunkEntry::UNBACKED)
            && self.window_opens(reg, &region, page, &probes)
            && self.window_extends(last, pool_total)
        {
            return Err(Escalate::Window);
        }
        let reserved = probe.is_some_and(|found| found.entry().state() == ChunkState::Reserved);
        let further = span.further(page).next().is_some();
        let normal = (reserved || further) && self.window_extends(last, pool_total);
        let extends = further && normal;
        // A window whose further chunks cross into the next superpage window
        // while that one would open goes to an exclusive hold, which opens it
        // (`services/memmgr/docs/memory-pool.md` § Superpage windows), so a
        // stream keeps its windows whole across the edge.
        if served && extends && self.crosses_opening(reg, &region, page, &span, &probes)
        {
            return Err(Escalate::Window);
        }
        if extends
        {
            self.shared_window_room(reg, page, &span, cache, slots, &probes)?;
        }
        let superpages = if served && normal
        {
            windows
        }
        else
        {
            Superpages::Unserved
        };
        // SAFETY: the caller's contract; the probe was read within this hold,
        // and nothing has written the table since.
        let frame = unsafe {
            self.fault_shared_probed(
                rec, reg, page_base, cache, slots, reserve, probe, superpages,
            )
        }?;
        // SAFETY: as above.
        unsafe { self.set_fault_score_shared(reg, span.score) };
        runs.start(frame);
        if !extends || !self.window_extends(last, pool_total)
        {
            return Ok(());
        }
        for index in span.further(page)
        {
            if runs.is_full()
            {
                break;
            }
            let va = region
                .va_base
                .saturating_add(index.saturating_mul(CHUNK_BYTES));
            // A further chunk's leaf, or the directory above it, read within
            // this hold, holds across the records of the window's chunks
            // before it, which write other chunks' entries alone; a count of
            // missing nodes does not (`chunk::set_probed`).
            let probe = probes
                .get(index)
                .filter(|found| !matches!(found, chunk::Probe::Missing(_)));
            // SAFETY: as above.
            let Ok(frame) = (unsafe {
                self.fault_shared_probed(rec, reg, va, cache, slots, reserve, probe, superpages)
            })
            else
            {
                break;
            };
            runs.push(frame);
        }
        Ok(())
    }

    /// Whether a demand fault on the unbacked page `page` of region `reg`
    /// (`region`), uncommitted and with no attachment, opens its superpage
    /// window ([`Ledger::window_clear`]),
    /// read first from `probes`, the chunks near it the fault's window read:
    /// a chunk of the superpage window among them with an entry settles it
    /// with no walk of the table, so a fault in a window its process has begun
    /// to fill walks none.
    fn window_opens(
        &self,
        reg: NodeIdx,
        region: &DemandRegion,
        page: u64,
        probes: &WindowProbes,
    ) -> bool
    {
        let va = region
            .va_base
            .saturating_add(page.saturating_mul(PAGE_SIZE));
        let win = va & !(SUPERPAGE_BYTES - 1);
        let whole_in = win >= region.va_base
            && win
                .checked_add(SUPERPAGE_BYTES)
                .is_some_and(|end| end <= region.va_base.saturating_add(region.len));
        if !whole_in || !chunks_tile_windows(region) || self.attachment(reg).is_some()
        {
            return false;
        }
        let first = chunk_index(region, win);
        let faulting = page.checked_div(u64::from(DEMAND_CHUNK_PAGES)).unwrap_or(0);
        let reach = u64::try_from(window::WINDOW_CHUNKS.saturating_sub(1)).unwrap_or(0);
        let low = first.max(faulting.saturating_sub(reach));
        let high = first
            .saturating_add(u64::from(SUPERPAGE_CHUNKS).saturating_sub(1))
            .min(faulting.saturating_add(reach));
        let entered = (low..=high).any(|index| {
            probes
                .get(index)
                .is_some_and(|found| found.entry() != ChunkEntry::UNBACKED)
        });
        !entered && self.window_clear(reg, win)
    }

    /// Whether a further chunk of the window `span` of a fault on the page
    /// `page` of region `reg` (`region`) lies in the superpage window past
    /// the faulting page's, and that window would open
    /// ([`Ledger::window_opens`]): a window holds fewer chunks than a
    /// superpage window, so it reaches into one other at most.
    fn crosses_opening(
        &self,
        reg: NodeIdx,
        region: &DemandRegion,
        page: u64,
        span: &FaultSpan,
        probes: &WindowProbes,
    ) -> bool
    {
        let chunk = u64::from(DEMAND_CHUNK_PAGES);
        let superpage = |p: u64| {
            region.va_base.saturating_add(p.saturating_mul(PAGE_SIZE)) & !(SUPERPAGE_BYTES - 1)
        };
        let home = superpage(page);
        span.further(page)
            .map(|index| index.saturating_mul(chunk))
            .find(|&p| superpage(p) != home)
            .is_some_and(|p| self.window_opens(reg, region, p, probes))
    }

    /// Whether the caches of the faulting thread hold what the window `span`
    /// of a fault on the page `page` of region `reg` takes with G held
    /// shared ([`Ledger::fault_shared_window`]): a run of the run cache
    /// `cache` for each of its chunks, and in `slots` each node of their
    /// paths the chunk table lacks: the sum of what the window's chunks'
    /// `probes` count when each further chunk has its leaf or the directory
    /// above it, whose missing nodes no other chunk of the window shares, and
    /// otherwise [`chunk::missing_slots_span`]'s walk. Read under either hold
    /// of G, as only the calling thread takes from its caches.
    ///
    /// # Errors
    /// [`Escalate::Cache`] or [`Escalate::Slots`] for the cache short of
    /// the window, [`Escalate::Path`] for a region slot that holds no region.
    fn shared_window_room(
        &self,
        reg: NodeIdx,
        page: u64,
        span: &FaultSpan,
        cache: NodeIdx,
        slots: &SlotCache,
        probes: &WindowProbes,
    ) -> Result<(), Escalate>
    {
        const PAGES: u64 = DEMAND_CHUNK_PAGES as u64;
        let faulting = page / PAGES;
        let (mut low, mut high, mut chunks) = (faulting, faulting, 1u64);
        let mut counted = probes.get(faulting).map(chunk::Probe::missing);
        for index in span
            .further(page)
            .take(window::WINDOW_CHUNKS.saturating_sub(1))
        {
            low = low.min(index);
            high = high.max(index);
            chunks = chunks.saturating_add(1);
            counted = match probes.get(index)
            {
                Some(found @ (chunk::Probe::Leaf(..) | chunk::Probe::Absent(_))) =>
                {
                    counted.map(|sum| sum.saturating_add(found.missing()))
                }
                Some(chunk::Probe::Missing(_)) | None => None,
            };
        }
        if chunks == 1
        {
            return Ok(());
        }
        if u64::from(self.pool.cache_len(&self.arena, cache)) < chunks
        {
            return Err(Escalate::Cache);
        }
        let missing = if let Some(sum) = counted
        {
            sum
        }
        else
        {
            let node = self.region_node(reg).ok_or(Escalate::Path)?;
            let height = chunk::table_height(chunk_count(&node.region()));
            chunk::missing_slots_span(&self.arena, node.table, height, low, high)
        };
        if slots.len() < missing
        {
            return Err(Escalate::Slots);
        }
        Ok(())
    }

    /// Take back the record of `frame` that [`Ledger::back_chunk_pinned`]
    /// made, for a fault that did not map it: the run leaves the head of its
    /// chunk's run list and its descriptor slot is freed, its pages leave the
    /// chunk's mask ([`ChunkEntry::unback`]), and its charge goes back to the
    /// budget node of `rec`, or, in a committed region, its pages to
    /// `promised`. The chunk is unpinned. The chunk's path in the table stays
    /// until the region is torn down. Either all of it is undone or nothing
    /// changes.
    ///
    /// # Errors
    /// [`BackError::NoRecord`], [`BackError::NoRegion`] and
    /// [`BackError::Outside`] as [`Ledger::back_chunk`]'s, and
    /// [`BackError::Chunk`] when the run is not the head of its chunk's run
    /// list or the chunk's entry refuses the undo.
    pub fn unback_chunk(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        frame: FrameDesc,
    ) -> Result<(), BackError>
    {
        let charged = self.record(rec).ok_or(BackError::NoRecord)?.budget;
        let mut node = self.region_node(reg).ok_or(BackError::NoRegion)?;
        let region = node.region();
        if frame.va < region.va_base || frame.va >= region.va_base.saturating_add(region.len)
        {
            return Err(BackError::Outside);
        }
        let (chunk_base, _) = chunk_for(&region, frame.va);
        let first = u32::try_from(frame.va.saturating_sub(chunk_base) / PAGE_SIZE)
            .map_err(|_| BackError::Outside)?;
        let height = chunk::table_height(chunk_count(&region));
        let index = chunk_index(&region, frame.va);
        let entry = chunk::entry(&self.arena, node.table, height, index);
        let head = entry.runs();
        let recorded = head != NODE_NULL
            && matches!(self.arena.get(head).node, Node::Frame(f)
                if f.cap_slot == frame.cap_slot && f.va == frame.va && f.page_count == frame.page_count);
        if !recorded
        {
            return Err(BackError::Chunk(ChunkError::Window));
        }
        let next = self.arena.get(head).next;
        let unbacked = entry
            .unback(first, frame.page_count, next)
            .map_err(BackError::Chunk)?;
        // The chunk's leaf exists, so the write takes no slot.
        if !chunk::set_entry(&mut self.arena, &mut node.table, height, index, unbacked)
        {
            return Err(BackError::NoSlot);
        }
        self.arena.free(head);
        self.arena.set_node(reg, Node::Region(node));
        self.count_entry(rec, &node, entry, unbacked);
        if self.commit_at(node.commit).is_some()
        {
            *self.promised.get_mut() = self.promised().saturating_add(u64::from(frame.page_count));
        }
        else
        {
            budget::uncharge(&mut self.arena, charged, u64::from(frame.page_count));
        }
        Ok(())
    }

    /// Whether the chunks of region `reg` of the record `rec` may be evicted:
    /// the region is not registered no-evict, it is uncommitted or a swap
    /// service registered slots ([`Self::overcommits`]), it is no
    /// memory-object attachment, whose pages are its object's or a zero
    /// frame's, and the record's budget node is not a reserve node, whose
    /// process frees memory under exhaustion and must not wait on a restore
    /// to do so
    /// (`services/memmgr/docs/memory-pool.md` § Eviction). With no slot
    /// registered a committed chunk is not evicted: its restore would draw from
    /// `promised`, so evicting it frees no page outside it and takes store
    /// pages ([`Ledger::evicting_frees`]).
    #[must_use]
    pub fn evictable(&self, rec: NodeIdx, reg: NodeIdx) -> bool
    {
        self.region_node(reg)
            .and_then(|node| self.resident_class(rec, &node))
            .is_some_and(|(_, commit)| commit == Commit::Uncommitted || self.overcommits())
    }

    /// The budget node whose evictable resident pages the resident chunks of
    /// the region `node` of `rec` count in ([`budget::BudgetCells`]), and whether
    /// they count as committed ([`Commit`]): the record's node, for a region not registered
    /// no-evict and no memory-object attachment, of a record whose node is
    /// outside the system reserve. `None` for a region whose chunks count in
    /// no node, which eviction never takes ([`Ledger::evictable`]).
    fn resident_class(&self, rec: NodeIdx, node: &RegionNode) -> Option<(NodeIdx, Commit)>
    {
        let budget = self.record(rec)?.budget;
        let commitment = self.commit_at(node.commit);
        (commitment.is_none_or(|c| c.source.is_none())
            && node.region().evict == Evict::Allowed
            && budget::node(&self.arena, budget).is_some_and(|b| !b.reserve()))
        .then_some((budget, Commit::of(commitment)))
    }

    /// Count the change of the chunk entry `old` to `new` in the region
    /// `node` of `rec` in the evictable resident pages of the record's node
    /// and its ancestors ([`budget::count_resident`]).
    fn count_entry(&mut self, rec: NodeIdx, node: &RegionNode, old: ChunkEntry, new: ChunkEntry)
    {
        self.count_resident(rec, node, resident_pages(new), resident_pages(old));
    }

    /// [`Ledger::count_entry`] through a shared reference to the ledger.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s.
    unsafe fn count_entry_shared(
        &self,
        rec: NodeIdx,
        node: &RegionNode,
        old: ChunkEntry,
        new: ChunkEntry,
    )
    {
        let (gained, lost) = (resident_pages(new), resident_pages(old));
        if gained == lost
        {
            return;
        }
        if let Some((budget, commit)) = self.resident_class(rec, node)
        {
            // SAFETY: the caller's contract.
            unsafe { budget::count_resident_shared(&self.arena, budget, commit, gained, lost) };
        }
    }

    /// Count `gained` resident pages more and `lost` fewer of the region
    /// `node` of `rec` in the evictable resident pages of the record's node
    /// and its ancestors; nothing for a region whose chunks count in none
    /// ([`Ledger::resident_class`]).
    fn count_resident(&mut self, rec: NodeIdx, node: &RegionNode, gained: u64, lost: u64)
    {
        if gained == lost
        {
            return;
        }
        if let Some((budget, commit)) = self.resident_class(rec, node)
        {
            budget::count_resident(&mut self.arena, budget, commit, gained, lost);
        }
    }

    /// Whether evicting the chunk holding `page_base` in region `reg` of
    /// `rec` leaves every budget node of the record's chain at its floor or
    /// above ([`budget::above_floor`]).
    #[must_use]
    pub fn above_floor(&self, rec: NodeIdx, reg: NodeIdx, page_base: u64) -> bool
    {
        let Some(r) = self.record(rec)
        else
        {
            return false;
        };
        let pages = resident_pages(self.chunk_at(reg, page_base));
        budget::above_floor(&self.arena, r.budget, pages, self.evict_scope())
    }

    /// Whether evicting a chunk raises the free pages outside `promised`
    /// ([`Ledger::uncommitted_free`]). Every eviction frees the chunk's runs
    /// less its store pages. While no swap service has registered slots the
    /// allowance stays 0 and only an uncommitted chunk is evicted, so that is
    /// the rise. While one has, an eviction leaves the pages a commitment may
    /// still promise ([`Ledger::promise_free`]) as they were: an uncommitted
    /// chunk's pages take swap the allowance no longer offers, and a committed
    /// chunk's join `promised` again, its restore drawing from it, while the
    /// allowance counts them again ([`commit::allowance`]). It then raises the
    /// free pages outside `promised` only while the free pool, not the
    /// pages a commitment may still promise, bounds them, which holds while a
    /// chunk's pages more in `promised` stay within the allowance.
    #[must_use]
    pub fn evicting_frees(&self) -> bool
    {
        !self.overcommits()
            || self
                .promised()
                .saturating_add(u64::from(DEMAND_CHUNK_PAGES))
                <= self.allowance()
    }

    /// Whether evicting a chunk of region `reg` raises the free pages above
    /// the committed draws' floor of a pool of `pool_total` pages, which a
    /// committed draw outside the system reserve takes ([`Self::draw_room`]).
    /// A committed chunk's eviction frees its frames and moves no floor. While
    /// a committed draw is short ([`Self::draw_short`]) eviction is made for
    /// it, and an uncommitted chunk's is lent while the headroom the committed
    /// draws leave is short of the reserve ([`Ledger::begin_evict`]), leaving
    /// their floor as it was. Any other uncommitted eviction raises that
    /// headroom by its pages, at least what it frees, until it reaches the
    /// reserve ([`Self::draw_headroom_full`]), so only past that does it free
    /// a page above the floor. A chunk of a record marked no-lend
    /// ([`Self::mark_no_lend`]) is never lent, so its uncommitted eviction
    /// opens the room only past that, short draw or not, and so does any
    /// uncommitted eviction while no swap slot is registered, when nothing is
    /// lent ([`Self::lends`]).
    #[must_use]
    pub fn evicting_opens(&self, rec: NodeIdx, reg: NodeIdx, pool_total: u64) -> bool
    {
        (self.short.latched() && self.overcommits() && !self.no_lend(rec))
            || self.is_committed(reg)
            || self.draw_headroom_full(pool_total)
    }

    /// Whether an eviction of a chunk of region `reg` of `rec` in a pool of
    /// `pool_total` pages, made for a committed draw that found too few,
    /// lends it ([`Ledger::begin_evict`]): a swap service has registered
    /// swap slots ([`Self::overcommits`]), the region is uncommitted, the
    /// record is not marked no-lend ([`Self::mark_no_lend`]), and the
    /// headroom the committed draws leave is short of the reserve. With no
    /// slot registered a committed draw reads no floor ([`Self::draw_room`]),
    /// so a loan would open it nothing, and a lent chunk's restore, a
    /// committed draw, would take any free page, the reserve's and those
    /// `promised` holds for the committed regions included; a registration is
    /// never withdrawn, so no chunk is lent while none is registered.
    #[must_use]
    pub fn lends(&self, rec: NodeIdx, reg: NodeIdx, pool_total: u64) -> bool
    {
        self.overcommits()
            && !self.is_committed(reg)
            && !self.no_lend(rec)
            && !self.draw_headroom_full(pool_total)
    }

    /// Whether the record `rec` is marked no-lend ([`Self::mark_no_lend`]);
    /// `false` when `rec` holds no record.
    #[must_use]
    pub fn no_lend(&self, rec: NodeIdx) -> bool
    {
        self.record(rec).is_some_and(|r| r.region_ids.no_lend())
    }

    /// Mark the record `rec` no-lend, for a process that declared itself
    /// undebuggable: the crash service, whose own faults no hold takes, or one
    /// the crash service can wait on, whose held fault would delay it. From
    /// then on no eviction lends a chunk of it ([`Self::lends`]), and each
    /// chunk of it lent already is lent no more, the pages of those holding no
    /// frame of their own leaving [`Self::lent_pages`], so they count again
    /// in the headroom the committed draws leave and their restores draw on
    /// the restore headroom (`services/memmgr/docs/memory-pool.md` § Eviction,
    /// Lent chunks). The mark is set at once; the walk of the chunks of its
    /// regions that have an entry starts at `from` and visits at most
    /// [`NO_LEND_VISITS`] regions and such chunks, so one step holds the
    /// ledger lock for a bounded walk, and the caller asks again from where a
    /// step stopped until one is done. A chunk the walk passed stays unlent,
    /// since no lend starts once the mark is set; one it has not reached yet
    /// stays lent until it does. Returns `None`, changing nothing, when `rec`
    /// holds no record.
    pub fn mark_no_lend(&mut self, rec: NodeIdx, from: u64) -> Option<NoLendStep>
    {
        let mut r = self.record(rec)?;
        if !r.region_ids.no_lend()
        {
            r.region_ids = r.region_ids.marked();
            self.set_record(rec, r);
        }
        let mut visits = 0u32;
        let mut va = from;
        while let Some((reg, node)) = self.region_from(rec, va)
        {
            let region = node.region();
            va = va.max(region.va_base);
            if visits >= NO_LEND_VISITS
            {
                return Some(NoLendStep::From(va));
            }
            visits = visits.saturating_add(1);
            let end = region.va_base.saturating_add(region.len);
            while va < end
                && let Some(base) = self.next_chunk_with_entry(reg, va)
            {
                if visits >= NO_LEND_VISITS
                {
                    return Some(NoLendStep::From(base));
                }
                visits = visits.saturating_add(1);
                self.unlend_chunk(rec, reg, base);
                va = base.saturating_add(CHUNK_BYTES);
            }
            va = end;
        }
        Some(NoLendStep::Done)
    }

    /// Make the chunk of region `reg` of `rec` at `base` lent no more
    /// ([`Self::mark_no_lend`]): its pages leave [`Self::lent_pages`] when
    /// they are counted there, the chunk evicted with no frame of its own
    /// (compressed, writing from its store, on disk or lost). An evicting or
    /// raw chunk has nothing counted yet.
    fn unlend_chunk(&mut self, rec: NodeIdx, reg: NodeIdx, base: u64)
    {
        let Ok((node, height, index, entry)) = self.swap_chunk(rec, reg, base)
        else
        {
            return;
        };
        if !entry.is_lent()
        {
            return;
        }
        if entry.is_evicted() && entry.runs() == NODE_NULL
        {
            let pages = u64::from(entry.backed().count_ones());
            self.lent_pages = self.lent_pages.saturating_sub(pages);
        }
        self.put_chunk(rec, reg, node, height, index, entry.unlend());
    }

    /// Whether the restore of `entry`, an evicted chunk of region `reg`, is a
    /// committed draw, admitted by the draw room above the committed draws'
    /// floor ([`Self::draw_room`], [`Self::draw_floor`]) rather than by the
    /// free frames over the reserve ([`Self::restore_fits`]): the region is
    /// committed, so the restore draws from `promised`, or the chunk is lent,
    /// its pages outside the headroom the committed draws leave
    /// (`services/memmgr/docs/memory-pool.md` § Eviction, Lent chunks).
    #[must_use]
    pub fn restore_draws(&self, reg: NodeIdx, entry: ChunkEntry) -> bool
    {
        self.is_committed(reg) || entry.is_lent()
    }

    /// Whether background eviction in a pool of `pool_total` pages at pressure
    /// `level` takes a victim of region `reg` of `rec`: at `LOW` one whose eviction
    /// raises the free pages outside `promised` ([`Self::evicting_frees`]),
    /// and while it evicts for frames ([`Self::frames_short`] with the growth
    /// floor and `band`) one whose eviction opens the draw room
    /// ([`Self::evicting_opens`]): any, while a committed draw that found too
    /// few is short, an uncommitted chunk then lent. Outside that, at
    /// `CRITICAL` an uncommitted chunk's eviction short of a full restore
    /// headroom opens no draw room and leaves the free pages its own restore
    /// needs short, so it waits for a direct reclaim.
    #[must_use]
    pub fn evicts_in_background(
        &self,
        rec: NodeIdx,
        reg: NodeIdx,
        pool_total: u64,
        level: PressureLevel,
        band: u64,
    ) -> bool
    {
        (level == PressureLevel::Low && self.evicting_frees())
            || (self.frames_short(self.growth_floor(pool_total), band)
                && self.evicting_opens(rec, reg, pool_total))
    }

    /// The region node `reg` of `rec` and the chunk holding `page_base` in it:
    /// the region, its table's height, the chunk's index and its entry.
    fn swap_chunk(
        &self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
    ) -> Result<(RegionNode, u32, u64, ChunkEntry), SwapError>
    {
        let node = self.own_region(rec, reg).ok_or(SwapError::NoRegion)?;
        if !region_contains(node.region().va_base, node.region().len, page_base)
        {
            return Err(SwapError::NoRegion);
        }
        let height = chunk::table_height(chunk_count(&node.region()));
        let index = chunk_index(&node.region(), page_base);
        Ok((
            node,
            height,
            index,
            chunk::entry(&self.arena, node.table, height, index),
        ))
    }

    /// Write `entry`, the new entry of a chunk that has a leaf, into the table
    /// of the region `reg` of `rec`, whose node is `node`, and count the
    /// change in the record's evictable resident pages
    /// ([`Ledger::count_entry`]). A chunk with a leaf takes no slot, so the
    /// write does not fail.
    fn put_chunk(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        mut node: RegionNode,
        height: u32,
        index: u64,
        entry: ChunkEntry,
    )
    {
        let old = chunk::entry(&self.arena, node.table, height, index);
        let written = chunk::set_entry(&mut self.arena, &mut node.table, height, index, entry);
        debug_assert!(written, "a chunk with a leaf took a slot");
        self.arena.set_node(reg, Node::Region(node));
        self.count_entry(rec, &node, old, entry);
    }

    /// Start evicting the resident chunk holding `page_base` in region `reg` of
    /// `rec` under the job slot `job` ([`ChunkEntry::begin_evict`]), before
    /// the caller unmaps it from the process, so a refusal costs the process no
    /// mapping: its runs stay on its entry until [`Ledger::finish_evict`]
    /// stores it or a fault, or the caller's own map back when a later step
    /// fails, cancels it ([`Ledger::cancel_evict`]). `lend` says the
    /// eviction is made for a committed draw that found too few free pages,
    /// in a pool of `pool_total` pages when it is `Some`: a chunk it then
    /// lends ([`Self::lends`]) stays lent until it is resident again or freed,
    /// its swapped pages counted in [`Self::lent_pages`] and its restore a
    /// committed draw (`services/memmgr/docs/memory-pool.md` § Eviction, Lent
    /// chunks). Returns the evicting entry, whose runs the caller hands the
    /// compression worker.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], [`SwapError::Ineligible`] when the region's
    /// chunks may not be evicted ([`Ledger::evictable`]) or the eviction would
    /// take a budget node of the record's chain below its floor
    /// ([`Ledger::above_floor`]), and
    /// [`SwapError::Chunk`] for a chunk that is not resident, or is pinned.
    /// Nothing changes then.
    pub fn begin_evict(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        job: u8,
        lend: Option<u64>,
    ) -> Result<ChunkEntry, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        if !self.evictable(rec, reg) || !self.above_floor(rec, reg, page_base)
        {
            return Err(SwapError::Ineligible);
        }
        let mut evicting = entry.begin_evict(job).map_err(SwapError::Chunk)?;
        if lend.is_some_and(|pool_total| self.lends(rec, reg, pool_total))
        {
            evicting = evicting.lend().map_err(SwapError::Chunk)?;
        }
        self.put_chunk(rec, reg, node, height, index, evicting);
        self.evictions = self.evictions.wrapping_add(1);
        Ok(evicting)
    }

    /// A fault on the evicting chunk holding `page_base` in region `reg` of
    /// `rec`, whose runs the caller mapped into the process again: the chunk is
    /// resident, and its eviction's job, when it completes, is stale
    /// ([`Ledger::finish_evict`]). Returns the resident entry.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], and [`SwapError::Chunk`] for a chunk that is
    /// not evicting. Nothing changes then.
    pub fn cancel_evict(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
    ) -> Result<ChunkEntry, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        let resident = entry.cancel_evict().map_err(SwapError::Chunk)?;
        self.put_chunk(rec, reg, node, height, index, resident);
        Ok(resident)
    }

    /// Finish the eviction the job slot `job` holds of the chunk holding
    /// `page_base` in region `reg` of `rec`, whose stream the caller wrote into
    /// the pool runs `store`, in order: the chunk is compressed with `store` as
    /// its store runs (none for the empty stream), and each of its runs, which
    /// the caller has unmapped everywhere, is taken back, pooled or deferred as
    /// `quiescent` decides, charged to no node, since the record's budget node
    /// stays charged for the chunk's pages. `store_pages` rises by the store
    /// runs' pages, and `swapped_pages` and the record's swapped count by the
    /// chunk's backed pages, and, for a chunk of a committed region, whose
    /// restore draws from `promised` as its first touch did, so does
    /// `promised`; for a lent chunk, so does `lent_pages`. Returns the pages
    /// of the runs taken back.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], [`SwapError::Stale`] when the chunk is not
    /// evicting under `job` (a fault cancelled the eviction, or a teardown
    /// freed the chunk), and [`SwapError::NoSlot`] when the arena has fewer
    /// free slots outside its reserve than `store` has runs. Nothing changes
    /// then, and `store` stays the caller's.
    pub fn finish_evict(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        job: u8,
        store: &[FreeRun],
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> Result<u64, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        if entry.job() != Some(job)
        {
            return Err(SwapError::Stale);
        }
        let count = u64::try_from(store.len()).map_err(|_| SwapError::NoSlot)?;
        if self.arena.available() < count
        {
            return Err(SwapError::NoSlot);
        }
        let mut head = NODE_NULL;
        let mut store_pages: u64 = 0;
        for run in store.iter().rev()
        {
            // The check above left a free slot for every run.
            head = self
                .arena
                .alloc(Node::Run(*run), head)
                .ok_or(SwapError::NoSlot)?;
            store_pages = store_pages.saturating_add(run.page_count);
        }
        let compressed = entry.finish_evict(head).map_err(SwapError::Chunk)?;
        let mut run_pages: u64 = 0;
        {
            let Self {
                arena,
                pool,
                deferred,
                ..
            } = self;
            chunk::take_runs(arena, entry, |arena, idx, frame| {
                run_pages = run_pages.saturating_add(u64::from(frame.page_count));
                retire(
                    arena,
                    pool,
                    deferred,
                    idx,
                    &frame,
                    NODE_NULL,
                    &mut quiescent,
                );
            });
        }
        self.put_chunk(rec, reg, node, height, index, compressed);
        let pages = u64::from(entry.backed().count_ones());
        if self.commit_at(node.commit).is_some()
        {
            *self.promised.get_mut() = self.promised().saturating_add(pages);
            self.committed_swapped = self.committed_swapped.saturating_add(pages);
        }
        if entry.is_lent()
        {
            self.lent_pages = self.lent_pages.saturating_add(pages);
        }
        self.store_pages = self.store_pages.saturating_add(store_pages);
        self.swapped_pages = self.swapped_pages.saturating_add(pages);
        self.update_caps(rec, |c| c.swapped = c.swapped.saturating_add(pages));
        Ok(run_pages)
    }

    /// Finish the eviction the job slot `job` holds of the chunk holding
    /// `page_base` in region `reg` of `rec`, whose stream gains nothing, while
    /// a swap slot is free: the chunk is raw, its runs, which the caller has
    /// unmapped everywhere, kept on its entry until the swap service writes its
    /// pages ([`Ledger::finish_write`]) or a fault maps them back
    /// ([`Ledger::remap_raw`]). `raw_chunks` rises by one. Nothing else
    /// moves: the chunk keeps its frames and their charge, so mapping them
    /// back draws nothing, and its pages count as swapped only once its write
    /// ends.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], and [`SwapError::Stale`] when the chunk is
    /// not evicting under `job`. Nothing changes then.
    pub fn finish_raw(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        job: u8,
    ) -> Result<(), SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        if entry.job() != Some(job)
        {
            return Err(SwapError::Stale);
        }
        let raw = entry.finish_raw().map_err(SwapError::Chunk)?;
        self.put_chunk(rec, reg, node, height, index, raw);
        self.raw_chunks = self.raw_chunks.saturating_add(1);
        Ok(())
    }

    /// A fault on the raw chunk holding `page_base` in region `reg` of `rec`,
    /// raw or writing, whose runs the caller mapped into the process again: the
    /// chunk is resident on them, and a write in flight is cancelled, its slot
    /// kept until the swap service ends the write ([`Ledger::finish_write`]).
    /// Returns the resident entry.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], and [`SwapError::Chunk`] for a chunk that is
    /// neither raw nor writing raw. Nothing changes then.
    pub fn remap_raw(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
    ) -> Result<ChunkEntry, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        if !entry.is_raw() || !matches!(entry.state(), ChunkState::Raw | ChunkState::Writing)
        {
            return Err(SwapError::Chunk(ChunkError::State));
        }
        let waiting = entry.state() == ChunkState::Raw;
        let resident = entry.remap().map_err(SwapError::Chunk)?;
        if let Some(disk) = entry.disk()
        {
            self.drop_disk(disk, u64::from(entry.backed().count_ones()));
        }
        self.put_chunk(rec, reg, node, height, index, resident);
        if waiting
        {
            self.raw_chunks = self.raw_chunks.saturating_sub(1);
        }
        Ok(resident)
    }

    /// Call `f` with each run of the chunk `entry` holds, resident,
    /// evicting or raw, in list order: the runs a cancelled eviction maps again, and
    /// the compression worker reads.
    pub fn for_each_run(&self, entry: ChunkEntry, mut f: impl FnMut(&FrameDesc))
    {
        let mut run = entry.runs();
        while let Node::Frame(frame) = self.arena.get(run).node
        {
            f(&frame);
            run = self.arena.get(run).next;
        }
    }

    /// Call `f` with each store run of the compressed chunk `entry`, or of a
    /// compressed chunk writing, in the order its stream fills them: the runs a
    /// restore reads.
    pub fn for_each_store_run(&self, entry: ChunkEntry, mut f: impl FnMut(&FreeRun))
    {
        let mut run = entry.store().unwrap_or(NODE_NULL);
        while let Node::Run(r) = self.arena.get(run).node
        {
            f(&r);
            run = self.arena.get(run).next;
        }
    }

    /// The disk node in arena slot `idx`.
    #[must_use]
    pub fn disk_node(&self, idx: NodeIdx) -> Option<DiskNode>
    {
        if let Node::Disk(n) = self.arena.get(idx).node
        {
            Some(n)
        }
        else
        {
            None
        }
    }

    /// The disk node swap slot `slot` holds, with its arena slot.
    #[must_use]
    pub fn disk_at(&self, slot: u32) -> Option<(NodeIdx, DiskNode)>
    {
        let idx = self.slots.node(slot)?;
        self.disk_node(idx).map(|n| (idx, n))
    }

    /// The on-disk chunk the slot word `word` names
    /// ([`crate::disk::slot_word`]): its slot's disk node, when the slot holds
    /// a chunk on disk whose seal the word was made for. `None` when the slot
    /// holds no chunk on disk, or holds one under a seal of another
    /// generation: a word made for an earlier use of the slot, freed and
    /// taken again since.
    #[must_use]
    pub fn on_disk_named(&self, word: u64) -> Option<DiskNode>
    {
        let slot = crate::disk::word_slot(word);
        let (_, n) = self.disk_at(slot)?;
        (n.state == DiskState::OnDisk && crate::disk::slot_word(slot, n.len, n.nonce) == word)
            .then_some(n)
    }

    /// Leave `code`, which a restore of the on-disk chunk the slot word `word`
    /// names was declined with for want of memory, for the chunk's next fault
    /// ([`Ledger::take_decline`]), over one left before. `false`, with nothing
    /// changed, when the word names no such chunk ([`Ledger::on_disk_named`]),
    /// and for a restore `asked` for no held fault: no thread faults again on
    /// its account, so its code would answer a fault that comes at any later
    /// time, whatever memory is free then.
    pub fn leave_decline(&mut self, word: u64, asked: RestoreFor, code: NonZeroU16) -> bool
    {
        if asked == RestoreFor::Ahead
        {
            return false;
        }
        let Some((idx, n)) = self.on_disk_named(word).and_then(|n| self.disk_at(n.slot))
        else
        {
            return false;
        };
        self.arena.set_node(
            idx,
            Node::Disk(DiskNode {
                declined: Some(code),
                ..n
            }),
        );
        true
    }

    /// Take the code [`Ledger::leave_decline`] left on the disk node `idx`, so
    /// one fault alone is answered with it.
    pub fn take_decline(&mut self, idx: NodeIdx) -> Option<NonZeroU16>
    {
        let n = self.disk_node(idx)?;
        let code = n.declined?;
        self.arena.set_node(
            idx,
            Node::Disk(DiskNode {
                declined: None,
                ..n
            }),
        );
        Some(code)
    }

    /// Begin the restore of the compressed, writing or on-disk chunk holding
    /// `page_base` in region `reg` of `rec` onto `runs`, a raw chunk's on
    /// disk included (one raw or writing raw keeps its runs and is mapped back
    /// instead, [`Ledger::remap_raw`]): the chunk is restoring
    /// ([`ChunkEntry::begin_restore`]), `runs` its run list, which the caller
    /// fills and maps into the process with the ledger lock released, and its
    /// source stays on its entry until [`Ledger::complete_restore`] frees it
    /// or [`Ledger::undo_restore`] keeps it. The chunk's pages leave the
    /// swapped accounts now, as the runs hold them: `swapped_pages` and the
    /// record's swapped count fall; a chunk of a committed region takes its
    /// pages off `promised`, as a fault's run does ([`Ledger::back_chunk`]),
    /// and a lent chunk off `lent_pages`. The runs are charged nothing: the
    /// budget node stayed charged for the chunk's pages while they were
    /// evicted. A writing chunk's write is cancelled, its slot kept until the
    /// swap service ends the write ([`Ledger::finish_write`]). Returns the
    /// restoring entry.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], [`SwapError::Chunk`] for a chunk in another
    /// state, or that holds its own runs, [`SwapError::Runs`] when `runs` do
    /// not cover exactly the chunk's backed pages, each inside the chunk and
    /// none over another, and [`SwapError::NoSlot`] when the arena has fewer
    /// free slots outside its reserve than `runs`. Nothing changes then, and
    /// `runs` stay the caller's.
    pub fn begin_restore(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        runs: &[FrameDesc],
    ) -> Result<ChunkEntry, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        entry.begin_restore(NODE_NULL).map_err(SwapError::Chunk)?;
        let (chunk_base, _) = chunk_for(&node.region(), page_base);
        // The runs back the chunk's pages exactly when backing an empty chunk
        // with each in turn accepts every one and yields the chunk's mask.
        let mut cover = ChunkEntry::UNBACKED;
        for run in runs
        {
            let offset = run
                .va
                .checked_sub(chunk_base)
                .filter(|o| o.is_multiple_of(PAGE_SIZE))
                .ok_or(SwapError::Runs)?;
            let first = u32::try_from(offset / PAGE_SIZE).map_err(|_| SwapError::Runs)?;
            cover = cover
                .back(first, run.page_count, NODE_NULL)
                .map_err(|_| SwapError::Runs)?;
        }
        if cover.backed() != entry.backed()
        {
            return Err(SwapError::Runs);
        }
        let count = u64::try_from(runs.len()).map_err(|_| SwapError::NoSlot)?;
        if self.arena.available() < count
        {
            return Err(SwapError::NoSlot);
        }
        let mut head = NODE_NULL;
        for run in runs.iter().rev()
        {
            // The check above left a free slot for every run.
            head = self
                .arena
                .alloc(Node::Frame(*run), head)
                .ok_or(SwapError::NoSlot)?;
        }
        let restoring = entry.begin_restore(head).map_err(SwapError::Chunk)?;
        let pages = u64::from(entry.backed().count_ones());
        if entry.state() == ChunkState::Writing
            && let Some(disk) = entry.disk()
        {
            self.drop_disk(disk, pages);
        }
        self.put_chunk(rec, reg, node, height, index, restoring);
        if self.commit_at(node.commit).is_some()
        {
            *self.promised.get_mut() = self.promised().saturating_sub(pages);
            self.committed_swapped = self.committed_swapped.saturating_sub(pages);
        }
        if entry.is_lent()
        {
            self.lent_pages = self.lent_pages.saturating_sub(pages);
        }
        self.swapped_pages = self.swapped_pages.saturating_sub(pages);
        self.update_caps(rec, |c| c.swapped = c.swapped.saturating_sub(pages));
        Ok(restoring)
    }

    /// Complete the restore of the restoring chunk holding `page_base` in
    /// region `reg` of `rec`, whose runs the caller filled and mapped into
    /// the process: the chunk is resident on them, lent no more, and its
    /// source is freed: its store runs return to the free pool, `store_pages`
    /// falling, or its slot and disk node are freed, `disk_pages` falling.
    /// Returns the store pages freed.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], and [`SwapError::Chunk`] for a chunk that is
    /// not restoring. Nothing changes then.
    pub fn complete_restore(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
    ) -> Result<u64, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        let resident = entry.complete_restore().map_err(SwapError::Chunk)?;
        let store_pages = self.free_store(entry.store().unwrap_or(NODE_NULL));
        if let Some(disk) = entry.disk()
        {
            self.drop_disk(disk, u64::from(entry.backed().count_ones()));
        }
        self.put_chunk(rec, reg, node, height, index, resident);
        self.store_pages = self.store_pages.saturating_sub(store_pages);
        Ok(store_pages)
    }

    /// Undo the restore of the restoring chunk holding `page_base` in region
    /// `reg` of `rec`, whose runs the caller failed to fill or map and holds
    /// unmapped: the chunk is compressed or on disk again on the source it
    /// kept ([`ChunkEntry::undo_restore`]), its runs' slots are freed and
    /// the runs are the caller's again, and every account
    /// [`Ledger::begin_restore`] moved moves back. A write cancelled when the
    /// restore began stays cancelled. Returns the entry undone.
    ///
    /// # Errors
    /// [`SwapError::NoRegion`], and [`SwapError::Chunk`] for a chunk that is
    /// not restoring. Nothing changes then.
    pub fn undo_restore(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
    ) -> Result<ChunkEntry, SwapError>
    {
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        let undone = entry.undo_restore().map_err(SwapError::Chunk)?;
        let mut run = entry.runs();
        while let Node::Frame(_) = self.arena.get(run).node
        {
            let next = self.arena.get(run).next;
            self.arena.free(run);
            run = next;
        }
        self.put_chunk(rec, reg, node, height, index, undone);
        let pages = u64::from(entry.backed().count_ones());
        if self.commit_at(node.commit).is_some()
        {
            *self.promised.get_mut() = self.promised().saturating_add(pages);
            self.committed_swapped = self.committed_swapped.saturating_add(pages);
        }
        if undone.is_lent()
        {
            self.lent_pages = self.lent_pages.saturating_add(pages);
        }
        self.swapped_pages = self.swapped_pages.saturating_add(pages);
        self.update_caps(rec, |c| c.swapped = c.swapped.saturating_add(pages));
        Ok(undone)
    }

    /// Return each store run of the list at `head` to the free pool, its slot
    /// becoming the run's. Returns their pages.
    fn free_store(&mut self, head: NodeIdx) -> u64
    {
        let mut pages: u64 = 0;
        let mut run = head;
        while let Node::Run(r) = self.arena.get(run).node
        {
            let next = self.arena.get(run).next;
            pages = pages.saturating_add(r.page_count);
            self.pool.push_node(&mut self.arena, run);
            run = next;
        }
        pages
    }

    /// The chunk of `pages` pages whose disk node is `disk` left the swap
    /// tier: a write in flight is cancelled, its slot kept until the swap
    /// service ends the write; an on-disk chunk's slot
    /// and node are freed, and `disk_pages` falls.
    fn drop_disk(&mut self, disk: NodeIdx, pages: u64)
    {
        let Some(n) = self.disk_node(disk)
        else
        {
            return;
        };
        match n.state
        {
            DiskState::Writing =>
            {
                self.arena.set_node(
                    disk,
                    Node::Disk(DiskNode {
                        state: DiskState::Cancelled,
                        ..n
                    }),
                );
            }
            DiskState::OnDisk =>
            {
                self.slots.release(n.slot);
                self.arena.free(disk);
                self.disk_pages = self.disk_pages.saturating_sub(pages);
            }
            DiskState::Cancelled =>
            {}
        }
    }

    /// The next compressed or raw chunk from `hand` for the swap service
    /// (`SWAP_TAKE`): a walk over the chunks with an entry of every record's
    /// regions, in record order and, within a record, in address order, of at
    /// most `budget` steps, a step being a chunk visited or a region or record
    /// passed. A dying record ([`Self::begin_teardown`]) is passed as one
    /// holding no region. Leaves the hand past the chunk found, or where the
    /// walk stopped; a walk that reaches the last record goes on from the
    /// first, once. `None` when it finds none within the budget.
    pub fn next_to_write(&self, hand: &mut ClockHand, budget: u64) -> Option<Victim>
    {
        // A hand whose process was the last and is gone has reached the end:
        // its walk goes on from the first, as one past the last does.
        let resumed = self.resume(hand);
        let mut wrapped = resumed.is_none() && hand.badge.is_some();
        let mut rec = resumed.or_else(|| self.next_record(None))?;
        let mut left = budget;
        while left > 0
        {
            left = left.saturating_sub(1);
            // A dying record's chunks go with its teardown, not to swap.
            let found = self
                .record(rec)
                .filter(|r| !r.region_ids.dying())
                .and_then(|_| self.region_from(rec, hand.va));
            let Some((reg, node)) = found
            else
            {
                hand.va = 0;
                let after = self.record_after(rec);
                rec = match after
                {
                    Some(next) => next,
                    None if !wrapped =>
                    {
                        wrapped = true;
                        self.next_record(None)?
                    }
                    None => break,
                };
                continue;
            };
            let height = chunk::table_height(chunk_count(&node.region()));
            let chunk_va = |i: u64| {
                node.region()
                    .va_base
                    .saturating_add(i.saturating_mul(CHUNK_BYTES))
            };
            let mut index = chunk_index(&node.region(), hand.va.max(node.region().va_base));
            hand.va = node.region().va_base.saturating_add(node.region().len);
            while left > 0
                && let Some((i, entry)) = chunk::next_entry(&self.arena, node.table, height, index)
                && i < chunk_count(&node.region())
            {
                left = left.saturating_sub(1);
                index = i.saturating_add(1);
                if matches!(entry.state(), ChunkState::Compressed | ChunkState::Raw)
                {
                    hand.va = chunk_va(index);
                    hand.badge = self.record(rec).map(|r| r.badge);
                    return Some(Victim {
                        rec,
                        reg,
                        page_base: chunk_va(i),
                    });
                }
                if left == 0
                {
                    hand.va = chunk_va(index);
                }
            }
        }
        hand.badge = self.record(rec).map(|r| r.badge);
        None
    }

    /// The swap service takes the compressed or raw chunk holding `page_base`
    /// in region `reg` of `rec`, whose stream or pages the caller sealed under
    /// the nonce `nonce` into `len` bytes, with `tag` the tag of a raw
    /// chunk's seal, which its slot has no room for, and `None` for a
    /// compressed chunk's: a disk node and a swap slot are taken for it, and
    /// the chunk is writing, its store runs or its runs kept on its entry until
    /// the write ends. A raw chunk leaves `raw_chunks`. One write is in flight
    /// at most, so [`Ledger::end_write`] ends all of them in one step whatever
    /// the slot map holds. Returns the slot.
    ///
    /// # Errors
    /// [`SwapError::WriteInFlight`] while a write is, [`SwapError::NoRegion`],
    /// [`SwapError::Chunk`] for a chunk that is neither compressed nor raw, or
    /// a tag that does not match it,
    /// [`SwapError::NoSlot`] when the arena has no free slot outside its
    /// reserve for the node, and [`SwapError::NoSwapSlot`] when no swap slot can
    /// be taken. Nothing changes then.
    pub fn begin_write(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        page_base: u64,
        nonce: u64,
        len: u32,
        tag: Option<SealTag>,
    ) -> Result<u32, SwapError>
    {
        if self.writing.is_some()
        {
            return Err(SwapError::WriteInFlight);
        }
        let (node, height, index, entry) = self.swap_chunk(rec, reg, page_base)?;
        // Checked before a slot is taken; the transition below is then never
        // refused.
        entry
            .begin_write(NODE_NULL, tag)
            .map_err(SwapError::Chunk)?;
        let (chunk_base, _) = chunk_for(&node.region(), page_base);
        let disk = DiskNode {
            rec,
            reg,
            page_base: chunk_base,
            nonce,
            slot: 0,
            len,
            state: DiskState::Writing,
            declined: None,
        };
        let idx = self
            .arena
            .alloc(Node::Disk(disk), NODE_NULL)
            .ok_or(SwapError::NoSlot)?;
        let Some(slot) = self.slots.take(idx)
        else
        {
            self.arena.free(idx);
            return Err(SwapError::NoSwapSlot);
        };
        let Ok(writing) = entry.begin_write(idx, tag)
        else
        {
            self.slots.release(slot);
            self.arena.free(idx);
            return Err(SwapError::Chunk(ChunkError::State));
        };
        self.arena
            .set_node(idx, Node::Disk(DiskNode { slot, ..disk }));
        self.put_chunk(rec, reg, node, height, index, writing);
        if entry.is_raw()
        {
            self.raw_chunks = self.raw_chunks.saturating_sub(1);
        }
        self.writing = Some(slot);
        Ok(slot)
    }

    /// The swap service wrote swap slot `slot`: a writing chunk is on disk,
    /// and `disk_pages` rises by its pages. A compressed chunk's store runs
    /// return to the free pool, `store_pages` falling. A raw chunk's runs,
    /// which no process maps, are taken back, pooled or deferred as
    /// `quiescent` decides, charged to no node, since the record's budget node
    /// stays charged for the chunk's pages, which now count as swapped:
    /// `swapped_pages` and the record's swapped count rise by them, and, for a
    /// chunk of a committed region, whose restore now draws from `promised` as
    /// its first touch did, so does `promised`, and for a lent chunk
    /// `lent_pages`. A write the chunk's restore or teardown
    /// cancelled frees the slot and its node. Returns the pages freed.
    ///
    /// # Errors
    /// [`SwapError::NotWriting`] when the slot holds no write in flight. Nothing
    /// changes then.
    pub fn finish_write(
        &mut self,
        slot: u32,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> Result<u64, SwapError>
    {
        let (idx, n) = self.disk_at(slot).ok_or(SwapError::NotWriting)?;
        match n.state
        {
            DiskState::Writing =>
            {}
            DiskState::Cancelled =>
            {
                self.slots.release(slot);
                self.arena.free(idx);
                self.writing = None;
                return Ok(0);
            }
            DiskState::OnDisk => return Err(SwapError::NotWriting),
        }
        let (node, height, index, entry) = self
            .swap_chunk(n.rec, n.reg, n.page_base)
            .map_err(|_| SwapError::NotWriting)?;
        if entry.disk() != Some(idx)
        {
            return Err(SwapError::NotWriting);
        }
        let on_disk = entry.finish_write().map_err(SwapError::Chunk)?;
        let pages = u64::from(entry.backed().count_ones());
        let mut freed: u64 = 0;
        if entry.is_raw()
        {
            let Self {
                arena,
                pool,
                deferred,
                ..
            } = self;
            chunk::take_runs(arena, entry, |arena, idx, frame| {
                freed = freed.saturating_add(u64::from(frame.page_count));
                retire(
                    arena,
                    pool,
                    deferred,
                    idx,
                    &frame,
                    NODE_NULL,
                    &mut quiescent,
                );
            });
            if self.commit_at(node.commit).is_some()
            {
                *self.promised.get_mut() = self.promised().saturating_add(pages);
                self.committed_swapped = self.committed_swapped.saturating_add(pages);
            }
            if entry.is_lent()
            {
                self.lent_pages = self.lent_pages.saturating_add(pages);
            }
            self.swapped_pages = self.swapped_pages.saturating_add(pages);
            self.update_caps(n.rec, |c| c.swapped = c.swapped.saturating_add(pages));
        }
        else
        {
            freed = self.free_store(entry.store().unwrap_or(NODE_NULL));
            self.store_pages = self.store_pages.saturating_sub(freed);
        }
        self.arena.set_node(
            idx,
            Node::Disk(DiskNode {
                state: DiskState::OnDisk,
                ..n
            }),
        );
        self.put_chunk(n.rec, n.reg, node, height, index, on_disk);
        self.writing = None;
        self.disk_pages = self.disk_pages.saturating_add(pages);
        Ok(freed)
    }

    /// The swap service did not write swap slot `slot`: a writing chunk is
    /// compressed again on its store runs, or raw again on its runs, back in
    /// `raw_chunks`, and the slot and node are freed, as they are for a
    /// cancelled write.
    ///
    /// # Errors
    /// [`SwapError::NotWriting`] when the slot holds no write in flight. Nothing
    /// changes then.
    pub fn abandon_write(&mut self, slot: u32) -> Result<(), SwapError>
    {
        let (idx, n) = self.disk_at(slot).ok_or(SwapError::NotWriting)?;
        match n.state
        {
            DiskState::Writing =>
            {
                let (node, height, index, entry) = self
                    .swap_chunk(n.rec, n.reg, n.page_base)
                    .map_err(|_| SwapError::NotWriting)?;
                if entry.disk() != Some(idx)
                {
                    return Err(SwapError::NotWriting);
                }
                let again = entry.cancel_write().map_err(SwapError::Chunk)?;
                self.put_chunk(n.rec, n.reg, node, height, index, again);
                if again.state() == ChunkState::Raw
                {
                    self.raw_chunks = self.raw_chunks.saturating_add(1);
                }
            }
            DiskState::Cancelled =>
            {}
            DiskState::OnDisk => return Err(SwapError::NotWriting),
        }
        self.slots.release(slot);
        self.arena.free(idx);
        self.writing = None;
        Ok(())
    }

    /// Swap slot `slot`'s bytes failed authentication: its on-disk chunk is
    /// lost, the slot and node freed and `disk_pages` falling. The chunk stays
    /// charged and counted in `swapped_pages` until its teardown.
    ///
    /// # Errors
    /// [`SwapError::NotWriting`] when the slot holds no on-disk chunk. Nothing
    /// changes then.
    pub fn lose_chunk(&mut self, slot: u32) -> Result<(), SwapError>
    {
        let (idx, n) = self.disk_at(slot).ok_or(SwapError::NotWriting)?;
        if n.state != DiskState::OnDisk
        {
            return Err(SwapError::NotWriting);
        }
        let (node, height, index, entry) = self
            .swap_chunk(n.rec, n.reg, n.page_base)
            .map_err(|_| SwapError::NotWriting)?;
        if entry.disk() != Some(idx)
        {
            return Err(SwapError::NotWriting);
        }
        let lost = entry.lose().map_err(SwapError::Chunk)?;
        self.put_chunk(n.rec, n.reg, node, height, index, lost);
        self.slots.release(slot);
        self.arena.free(idx);
        self.disk_pages = self
            .disk_pages
            .saturating_sub(u64::from(entry.backed().count_ones()));
        Ok(())
    }

    /// The swap slot of the write in flight, a cancelled one included, which
    /// keeps its slot until the swap service ends it.
    #[must_use]
    pub const fn writing(&self) -> Option<u32>
    {
        self.writing
    }

    /// End the write in flight, if one is, for a swap service that registered
    /// anew and knows nothing of its predecessor's: its chunk is compressed or
    /// raw again, or the slot of a cancelled write freed
    /// ([`Ledger::abandon_write`]). On-disk chunks stay.
    pub fn end_write(&mut self)
    {
        if let Some(slot) = self.writing.take()
        {
            // The slot holds a write, so the abandon is not refused.
            let _ = self.abandon_write(slot);
        }
    }

    /// Account what a teardown of chunks of the record `rec` released
    /// ([`retire_entry`]): the swapped pages' charge on the budget node
    /// `charged`, which no run carried, the store's, disk's and raw counts, and
    /// the swapped counts, those of the committed regions too when the chunks
    /// were of a committed region (`commit`), and those of the lent chunks.
    fn settle(&mut self, rec: NodeIdx, charged: NodeIdx, released: Released, commit: Commit)
    {
        budget::uncharge(&mut self.arena, charged, released.swapped);
        self.store_pages = self.store_pages.saturating_sub(released.store);
        self.disk_pages = self.disk_pages.saturating_sub(released.disk);
        self.swapped_pages = self.swapped_pages.saturating_sub(released.swapped);
        if commit == Commit::Committed
        {
            self.committed_swapped = self.committed_swapped.saturating_sub(released.swapped);
        }
        self.lent_pages = self.lent_pages.saturating_sub(released.lent);
        self.raw_chunks = self.raw_chunks.saturating_sub(released.raw);
        self.update_caps(rec, |c| {
            c.swapped = c.swapped.saturating_sub(released.swapped);
        });
    }

    /// One slice of the eviction clock: from `hand`, sweep at most `budget`
    /// steps over the chunks of the eligible regions ([`Ledger::evictable`])
    /// of every process with a delegated address space whose budget node this
    /// pass sweeps ([`budget::visit`]: none at its floor or below, and each
    /// other in proportion to its reclaim rate), in record order and,
    /// within a record, in address order, and write each chunk found idle for
    /// `idle_sweeps` sweeps ([`ChunkEntry::is_idle`]) into `victims` until it
    /// is full ([`Ledger::sweep_ranked`] with every victim ranked alike). A step
    /// is a chunk swept, or a region or
    /// record passed; a span read is swept whole, so a slice passes `budget`
    /// by at most one span's chunks. Each span of up to [`SWEEP_SPAN_CHUNKS`] chunks from a
    /// chunk that has an entry is read with one call of `harvest(aspace, va,
    /// pages, bitmap)`, which reads and clears the accessed bit of each of the
    /// `pages` pages from `va` into `bitmap` (page `i` is bit `i % 8` of byte
    /// `i / 8`) and returns `false` when it could not, which passes the
    /// region over for this sweep. Each resident chunk of the span with an
    /// entry is aged by it ([`ChunkEntry::sweep`]). Returns the victims
    /// written. A slice ends at the end of a pass, with the hand at the first
    /// record, so no slice sweeps a chunk twice and successive slices visit
    /// every eligible chunk of the nodes each pass sweeps in turn. A pass that
    /// finds a chunk of a node with no page accessed since its sweep before
    /// notes the node's rate, and the greatest it noted scales the next pass's
    /// credit.
    pub fn sweep(
        &mut self,
        hand: &mut ClockHand,
        budget: u64,
        harvest: impl FnMut(u64, u64, u64, &mut [u8]) -> bool,
        victims: &mut [Victim],
        idle_sweeps: u8,
    ) -> usize
    {
        self.sweep_ranked(hand, budget, harvest, victims, idle_sweeps, |_, _| 0)
    }

    /// [`Ledger::sweep`], where once `victims` is full a victim found takes
    /// the place of the first of those of the lowest `rank(self, victim)`
    /// when it ranks higher, so the victims a caller needs most are not
    /// crowded out by those found before them in the slice.
    pub fn sweep_ranked(
        &mut self,
        hand: &mut ClockHand,
        budget: u64,
        harvest: impl FnMut(u64, u64, u64, &mut [u8]) -> bool,
        victims: &mut [Victim],
        idle_sweeps: u8,
        rank: impl Fn(&Self, &Victim) -> u8,
    ) -> usize
    {
        let finds = Finds {
            idle_sweeps,
            rank,
            takes: |_: &Self, _: &Victim| false,
            room: usize::MAX,
        };
        self.sweep_finding(hand, budget, harvest, victims, finds)
    }

    /// [`Ledger::sweep_ranked`] with the victims recorded as `finds` says,
    /// and a stop: at a victim `finds.takes` names once `finds.room` of them
    /// are recorded, the slice ends with the hand at that chunk, so the clock
    /// moves past no chunk background eviction would take until a job slot has
    /// taken it (services/memmgr/docs/memory-pool.md § Eviction, Selection).
    /// The first `finds.room` such victims lead the list, in the order found,
    /// and the rest of it holds the others the slice found, that victim and
    /// those after it in its span among them.
    /// The span the stop lies in is swept whole all the same, since its
    /// harvest cleared the accessed bits of every chunk of it; the hand keeps
    /// its end ([`ClockHand::swept_to`]), and the slice that resumes there
    /// reads those chunks again, an access since resetting a chunk's age and
    /// none leaving it as it was, so no pass ages a chunk twice. A hand whose
    /// process, or whose region, is gone by then goes on as any hand does.
    pub fn sweep_finding(
        &mut self,
        hand: &mut ClockHand,
        budget: u64,
        harvest: impl FnMut(u64, u64, u64, &mut [u8]) -> bool,
        victims: &mut [Victim],
        finds: Finds<impl Fn(&Self, &Victim) -> u8, impl Fn(&Self, &Victim) -> bool>,
    ) -> usize
    {
        let Some(mut rec) = self.resume(hand)
        else
        {
            // Past the last record, a hand whose process is gone ends the pass.
            if hand.badge.is_some()
            {
                self.end_pass();
            }
            *hand = ClockHand::default();
            return 0;
        };
        let mut s = Sweep {
            harvest,
            finds,
            victims,
            found: 0,
            taken: 0,
            low: None,
            stop: None,
            swept_to: hand.swept_to,
            left: budget,
            rec: NODE_NULL,
            swept: false,
            rate: 0,
        };
        while s.left > 0
        {
            s.left = s.left.saturating_sub(1);
            let aspace = self.aspace_cap(rec);
            let reg = (aspace != 0 && self.sweeps(&mut s, rec))
                .then(|| self.region_from(rec, hand.va))
                .flatten();
            let Some((reg, node)) = reg
            else
            {
                // The record is done: on to the next. Past the last, the pass is
                // done and the slice ends with the hand at the first.
                hand.va = 0;
                s.swept_to = None;
                if let Some(next) = self.record_after(rec)
                {
                    rec = next;
                    continue;
                }
                self.end_pass();
                if let Some(first) = self.next_record(None)
                {
                    rec = first;
                }
                break;
            };
            let next = self.sweep_region(&mut s, rec, aspace, reg, node, hand.va);
            if let Some(at) = s.stop
            {
                // The span to `next` is swept; the hand waits at the victim
                // no job slot was left for.
                hand.va = at;
                s.swept_to = Some((reg, next));
                break;
            }
            hand.va = next;
            if s.swept_to.is_some_and(|(r, to)| r != reg || next >= to)
            {
                s.swept_to = None;
            }
        }
        hand.badge = self.record(rec).map(|r| r.badge);
        hand.swept_to = s.swept_to;
        s.found
    }

    /// Whether this pass of the clock sweeps the records of the budget node
    /// of `rec` ([`budget::visit`]), at the node's reclaim rate
    /// ([`budget::rate`]), which `s` keeps for the record's steps.
    fn sweeps<H, P, T>(&mut self, s: &mut Sweep<'_, H, P, T>, rec: NodeIdx) -> bool
    {
        if s.rec != rec
        {
            let node = self.record(rec).map_or(NODE_NULL, |r| r.budget);
            s.rec = rec;
            s.rate = budget::rate(&self.arena, node, self.evict_scope());
            s.swept = budget::visit(&mut self.arena, node, self.pass, s.rate, self.q_max);
        }
        s.swept
    }

    /// One step of [`Ledger::sweep_finding`] in the region `reg` of `rec`,
    /// whose node is `node`, from `va`: pass the region over when its chunks
    /// may not be evicted or none from `va` has an entry, else harvest the
    /// span from the first that has one through `aspace` and sweep each of
    /// its chunks, those below the hand's [`ClockHand::swept_to`] read again
    /// rather than aged. Returns where the sweep goes on: past the span, or
    /// past the region.
    fn sweep_region<
        H: FnMut(u64, u64, u64, &mut [u8]) -> bool,
        P: Fn(&Self, &Victim) -> u8,
        T: Fn(&Self, &Victim) -> bool,
    >(
        &mut self,
        s: &mut Sweep<'_, H, P, T>,
        rec: NodeIdx,
        aspace: u64,
        reg: NodeIdx,
        node: RegionNode,
        va: u64,
    ) -> u64
    {
        let region_end = node.region().va_base.saturating_add(node.region().len);
        let height = chunk::table_height(chunk_count(&node.region()));
        let from = chunk_index(&node.region(), va.max(node.region().va_base));
        let first = if self.evictable(rec, reg)
        {
            chunk::next_entry(&self.arena, node.table, height, from)
        }
        else
        {
            None
        };
        let Some((first, _)) = first
        else
        {
            return region_end;
        };
        let span_end = first
            .saturating_add(SWEEP_SPAN_CHUNKS)
            .min(chunk_count(&node.region()));
        let chunk_va = |i: u64| {
            node.region()
                .va_base
                .saturating_add(i.saturating_mul(CHUNK_BYTES))
        };
        let span_top = chunk_va(span_end).min(region_end);
        let pages = span_top.saturating_sub(chunk_va(first)) / PAGE_SIZE;
        let mut bitmap = [0u8; SPAN_BITMAP_BYTES];
        if !(s.harvest)(aspace, chunk_va(first), pages, &mut bitmap)
        {
            return region_end;
        }
        // The chunks of this region this pass swept already, in a slice that
        // stopped inside their span: read again, not aged.
        let swept_to = s
            .swept_to
            .filter(|&(r, _)| r == reg)
            .map_or(0, |(_, to)| to);
        // The harvest cleared the span's accessed bits, so every chunk of it
        // is swept now, whatever is left of the budget: an access it read
        // and no sweep recorded would be lost.
        let mut index = first;
        while let Some((i, entry)) = chunk::next_entry(&self.arena, node.table, height, index)
            && i < span_end
        {
            s.left = s.left.saturating_sub(1);
            // The chunk lies in the span, whose pages one bitmap holds: its
            // 16 bits start at a whole byte.
            let at = usize::try_from(i.saturating_sub(first))
                .unwrap_or(0)
                .saturating_mul(2);
            let accessed = u16::from_le_bytes([
                bitmap.get(at).copied().unwrap_or(0),
                bitmap.get(at.saturating_add(1)).copied().unwrap_or(0),
            ]);
            let swept = if chunk_va(i) < swept_to
            {
                entry.reread(accessed)
            }
            else
            {
                entry.sweep(accessed)
            };
            if swept != entry
            {
                let mut table = node.table;
                chunk::set_entry(&mut self.arena, &mut table, height, i, swept);
            }
            if swept.is_idle(RECLAIM_IDLE_SWEEPS)
            {
                self.q_next = self.q_next.max(s.rate);
            }
            if swept.is_idle(s.finds.idle_sweeps)
            {
                self.record_victim(
                    s,
                    Victim {
                        rec,
                        reg,
                        page_base: chunk_va(i),
                    },
                );
            }
            index = i.saturating_add(1);
        }
        span_top
    }

    /// Record the victim `victim` a sweep found, as `s.finds` says
    /// ([`Ledger::sweep_finding`]). The first [`Finds::room`] victims
    /// `takes` names go to the front of the list, in the order found, and no
    /// later victim takes their place. At the next it names the hand is to
    /// stop; that victim and every later one go into a free place of the rest
    /// of the list, else in the place of the first there of the lowest rank
    /// when it ranks higher, one `takes` names above every one it does not.
    fn record_victim<H, P: Fn(&Self, &Victim) -> u8, T: Fn(&Self, &Victim) -> bool>(
        &self,
        s: &mut Sweep<'_, H, P, T>,
        victim: Victim,
    )
    {
        let takes = (s.finds.takes)(self, &victim);
        if takes && s.stop.is_none() && s.taken < s.finds.room && s.taken < s.victims.len()
        {
            // Into the front: the victim it displaces from there, if any, goes
            // to a free place, else in the place of the lowest of the rest.
            let to = if s.found < s.victims.len()
            {
                s.found = s.found.saturating_add(1);
                Some(s.found.saturating_sub(1))
            }
            else
            {
                self.lowest(s).map(|(at, _)| at)
            };
            s.low = None;
            if let Some(to) = to
            {
                s.victims.swap(s.taken, to);
            }
            if let Some(v) = s.victims.get_mut(s.taken)
            {
                *v = victim;
            }
            s.taken = s.taken.saturating_add(1);
            return;
        }
        if takes && s.stop.is_none()
        {
            s.stop = Some(victim.page_base);
        }
        if let Some(v) = s.victims.get_mut(s.found)
        {
            *v = victim;
            s.found = s.found.saturating_add(1);
        }
        else if let Some((at, low)) = self.lowest(s)
            && (takes, (s.finds.rank)(self, &victim)) > low
            && let Some(v) = s.victims.get_mut(at)
        {
            *v = victim;
            s.low = None;
        }
    }

    /// The place, past the victims kept for the job slots, of the first of
    /// the lowest rank in `s`'s full victim list ([`Self::record_victim`]);
    /// `None` when the list holds only those. With it its key
    /// ([`Self::victim_key`]), which nothing in a slice changes: the slice
    /// has aged the victim already and evicts none. The answer is kept in
    /// `s.low` until the list changes, so a slice in which every chunk is a
    /// victim weighs each once and not the whole list for each.
    fn lowest<H, P: Fn(&Self, &Victim) -> u8, T: Fn(&Self, &Victim) -> bool>(
        &self,
        s: &mut Sweep<'_, H, P, T>,
    ) -> Option<(usize, (bool, u8))>
    {
        if s.low.is_none()
        {
            s.low = s
                .victims
                .iter()
                .enumerate()
                .skip(s.taken)
                .map(|(at, v)| (at, self.victim_key(s, v)))
                .min_by_key(|&(_, key)| key);
        }
        s.low
    }

    /// The rank of the victim `v` in `s`'s list: whether background eviction
    /// takes it, then its rank ([`Finds`]).
    fn victim_key<H, P: Fn(&Self, &Victim) -> u8, T: Fn(&Self, &Victim) -> bool>(
        &self,
        s: &Sweep<'_, H, P, T>,
        v: &Victim,
    ) -> (bool, u8)
    {
        ((s.finds.takes)(self, v), (s.finds.rank)(self, v))
    }

    /// The end of a pass of the clock: the greatest rate the pass noted
    /// scales the next pass's credit, and the pass count moves on.
    fn end_pass(&mut self)
    {
        self.q_max = self.q_next;
        self.q_next = 0;
        self.pass = self.pass.wrapping_add(1);
    }

    /// The record `hand` resumes at: its process's, else, the process gone,
    /// the record of the next badge with the hand at its first address, or
    /// the first record for a hand at the start; `None` past the last.
    fn resume(&self, hand: &mut ClockHand) -> Option<NodeIdx>
    {
        if let Some(rec) = hand.badge.and_then(|b| self.find(b))
        {
            return Some(rec);
        }
        hand.va = 0;
        hand.swept_to = None;
        self.next_record(hand.badge)
    }

    /// The record after `rec` in record order ([`ClockHand`]); `None` past
    /// the last, or when `rec` holds no record.
    fn record_after(&self, rec: NodeIdx) -> Option<NodeIdx>
    {
        self.record(rec)
            .and_then(|r| self.next_record(Some(r.badge)))
    }

    /// The record of the least badge above `after`, or of the least badge
    /// for `None`: record order ([`ClockHand`]), a descent of the record
    /// tree.
    fn next_record(&self, after: Option<u64>) -> Option<NodeIdx>
    {
        self.record_link_after(after).map(|(_, link)| link.record())
    }

    /// The badge and the record slot of the least badge above `after`, or of
    /// the least badge for `None`, from the record tree; `None` past the
    /// last.
    fn record_link_after(&self, after: Option<u64>) -> Option<(u64, BadgeLink)>
    {
        let at = match after
        {
            Some(badge) => aa::above::<BadgeLink, _>(&self.arena, self.records, badge),
            None => aa::first::<BadgeLink, _>(&self.arena, self.records),
        }?;
        aa::read::<BadgeLink, _>(&self.arena, at).map(|(link, _, _)| (link.badge(), link))
    }

    /// Take the node of the process `badge` out of the record tree and free
    /// its slot.
    fn unlink_record(&mut self, badge: u64)
    {
        if let Some(link) = aa::find::<BadgeLink, _>(&self.arena, self.records, badge)
        {
            self.records = aa::remove::<BadgeLink, _>(&mut self.arena, self.records, link);
            self.arena.free(link);
        }
    }

    /// The region of `rec` that holds `va`, else the lowest-based one above
    /// it, with its slot.
    #[must_use]
    pub fn region_from(&self, rec: NodeIdx, va: u64) -> Option<(NodeIdx, RegionNode)>
    {
        let root = self.record(rec)?.region_root;
        // Regions do not overlap, so only the last one based at or below `va`
        // can hold it; else the first one based above it is the answer.
        if let Some(reg) = aa::at_or_below::<RegionNode, _>(&self.arena, root, va)
            && let Some(have) = self.region_node(reg)
            && have.region().va_base.saturating_add(have.region().len) > va
        {
            return Some((reg, have));
        }
        let reg = aa::above::<RegionNode, _>(&self.arena, root, va)?;
        self.region_node(reg).map(|have| (reg, have))
    }

    /// Take the region in slot `reg` out of `rec`'s region tree and free its
    /// slot and its chunk table, taking each run of the table back, pooled or
    /// deferred as `quiescent` decides. memmgr unmaps the region first, so the
    /// region's own mappings do not keep a run deferred. Returns the region,
    /// or `None`, changing nothing, when `reg` is not one of `rec`'s regions.
    pub fn remove_region(
        &mut self,
        rec: NodeIdx,
        reg: NodeIdx,
        quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> Option<DemandRegion>
    {
        let mut r = self.record(rec)?;
        let have = self.own_region(rec, reg)?;
        r.region_root = aa::remove::<RegionNode, _>(&mut self.arena, r.region_root, reg);
        self.set_record(rec, r);
        let slots = region_slots(Commit::of(self.commit_at(have.commit)));
        self.release_region(&have, rec, r.budget, quiescent);
        self.arena.free(reg);
        budget::uncharge_meta(&mut self.arena, r.budget, slots);
        Some(have.region())
    }

    /// Free every node of the chunk table of the region `node` of the record
    /// `rec`, taking each run back, pooled or deferred as `quiescent` decides,
    /// its charge on the budget node `charged` ([`retire`]), and each compressed
    /// chunk's store, its charge released ([`Ledger::settle`]), and, for a
    /// committed region,
    /// release the rest of its commitment: the charge of its pages that hold no
    /// run and of what is left of its page-table reservation, and its part of
    /// `promised`, what is left of its metadata bound with them; its
    /// commitment's slot is freed.
    fn release_region(
        &mut self,
        node: &RegionNode,
        rec: NodeIdx,
        charged: NodeIdx,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    )
    {
        let mut released = Released::default();
        {
            let Self {
                arena,
                pool,
                deferred,
                slots,
                ..
            } = self;
            chunk::release(arena, node.table, |arena, entry| {
                retire_entry(
                    arena,
                    pool,
                    deferred,
                    slots,
                    entry,
                    charged,
                    &mut quiescent,
                    &mut released,
                );
            });
        }
        released.window.flush(
            &mut self.arena,
            &mut self.pool,
            &mut self.deferred,
            &mut quiescent,
        );
        self.count_resident(rec, node, 0, released.resident);
        let commitment = self.commit_at(node.commit);
        self.settle(rec, charged, released, Commit::of(commitment));
        if let Some(c) = commitment
        {
            // The chunks lay in the region, so the pages that held data, in
            // runs or in the store, are at most its own. `promised` held every
            // page that held no run, the evicted ones among them, whose charge
            // went with them.
            let pages = node.region().len / PAGE_SIZE;
            let unbacked =
                pages.saturating_sub(released.run_pages.saturating_add(released.swapped));
            let held = unbacked.saturating_add(c.pt_left);
            budget::uncharge(&mut self.arena, charged, held);
            // A shared attachment promised no data page: it never takes one.
            let unpromised = match c.source
            {
                Some(Attachment {
                    share: Share::Shared,
                    ..
                }) => 0,
                Some(Attachment {
                    share: Share::Private,
                    ..
                })
                | None => pages.saturating_sub(released.run_pages),
            };
            *self.promised.get_mut() = self.promised().saturating_sub(
                unpromised
                    .saturating_add(c.pt_left)
                    .saturating_add(c.meta_left),
            );
            self.arena.free(node.commit);
            if let Some(source) = c.source
            {
                // An attachment is never resized, so its pages are those it
                // added to its zero frame's span.
                if let Some(z) = self.zero_frame(source.object)
                {
                    let span = z.span.saturating_sub(pages);
                    self.arena
                        .set_node(source.object, Node::ZeroFrame(ZeroFrame { span, ..z }));
                }
                else
                {
                    self.detach(source.object);
                }
            }
        }
    }

    /// Undo the [`Ledger::push_grant`] on `rec` that gave `region_id`, wherever
    /// its frame lies on the frame list by now, releasing its charge and its
    /// link, and return the descriptor. The frame's cap is the caller's to
    /// return to the pool. `None`, changing nothing, for an id
    /// [`Ledger::release_frame_by_region`] would match no grant to: the run is
    /// then not the caller's to return.
    #[must_use]
    pub fn withdraw_grant(&mut self, rec: NodeIdx, region_id: u64) -> Option<FrameDesc>
    {
        let (idx, f, charged) = self.take_grant(rec, region_id)?;
        self.arena.free(idx);
        budget::uncharge(&mut self.arena, charged, u64::from(f.page_count));
        Some(f)
    }

    /// Take the grant `region_id` of `rec` off its frame list, its grant tree
    /// and its holder count, still charged. Returns the frame's slot, off the
    /// list, the frame, and the node it is charged to; `None` for an id that
    /// names no unsealed grant of `rec`.
    fn take_grant(&mut self, rec: NodeIdx, region_id: u64)
    -> Option<(NodeIdx, FrameDesc, NodeIdx)>
    {
        let r = self.record(rec)?;
        let link = self.grant_link(&r, region_id)?;
        let g = self.link(link)?;
        self.drop_link(&r, link);
        let idx = self.detach_frame(rec, g.frame);
        let Node::Frame(f) = self.arena.get(idx).node
        else
        {
            return None;
        };
        let charged = self.unhold(&r, &f);
        Some((idx, f, charged))
    }

    /// Take back the grant of `rec` that [`Ledger::push_grant`] gave
    /// `region_id`, found in the record's grant tree and taken off the frame
    /// list in constant time ([`Self::detach_frame`]), pooled or deferred as
    /// `quiescent` decides. Returns whether one matched; [`NO_REGION_ID`], an
    /// id of another process and a sealed grant's id match none.
    pub fn release_frame_by_region(
        &mut self,
        rec: NodeIdx,
        region_id: u64,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> bool
    {
        let Some((idx, f, charged)) = self.take_grant(rec, region_id)
        else
        {
            return false;
        };
        retire(
            &mut self.arena,
            &mut self.pool,
            &mut self.deferred,
            idx,
            &f,
            charged,
            &mut quiescent,
        );
        true
    }

    /// Decide where a donated `run` goes: a run that passes the quiescence check
    /// ([`quiescent`]) is returned, for the caller to put in the free pool. Any
    /// other is parked on the deferred list, charged to no budget node, until a
    /// recheck finds it quiescent, and `None` is returned. The parked run takes
    /// a slot of the reserve when no other is free; with none at all it stays
    /// out of circulation.
    #[must_use = "a quiescent run is in no list until the caller pools it"]
    pub fn defer_reachable(&mut self, run: FreeRun, probe: &impl RunProbe) -> Option<FreeRun>
    {
        if quiescent(probe, &run)
        {
            return Some(run);
        }
        let node = Node::Deferred(DeferredRun {
            run,
            budget: NODE_NULL,
        });
        if let Some(idx) = self.arena.alloc_reserved(node, NODE_NULL)
        {
            self.deferred.park(&mut self.arena, idx);
        }
        None
    }

    /// Check deferred runs within `budget`, charging each `cost`, and move
    /// each `quiescent` accepts to the free pool ([`DeferredList::recheck`]).
    /// Returns the pages moved.
    pub fn recheck_deferred(
        &mut self,
        budget: RecheckBudget,
        cost: impl Fn(&FreeRun) -> u64,
        quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> u64
    {
        self.deferred
            .recheck(&mut self.arena, &mut self.pool, budget, cost, quiescent)
    }
}

/// Rewrite the frame slot `idx`, holding `frame` charged to the budget node
/// `charged`, in place: into a run slot moved into `pool`, its charge
/// released, when `quiescent` accepts the run, else into a deferred run slot
/// parked on `deferred`, still charged. The move needs no fresh slot, so it
/// cannot fail.
fn retire<S: SlotStore>(
    arena: &mut Arena<S>,
    pool: &mut FreePool,
    deferred: &mut DeferredList,
    idx: NodeIdx,
    frame: &FrameDesc,
    charged: NodeIdx,
    quiescent: &mut impl FnMut(&FreeRun) -> bool,
)
{
    let run = FreeRun {
        cap_slot: frame.cap_slot,
        page_count: u64::from(frame.page_count),
        phys_base: frame.phys_base,
    };
    if quiescent(&run)
    {
        budget::uncharge(arena, charged, run.page_count);
        arena.set(
            idx,
            Slot {
                node: Node::Run(run),
                next: NODE_NULL,
            },
        );
        pool.push_node(arena, idx);
    }
    else
    {
        arena.set(
            idx,
            Slot {
                node: Node::Deferred(DeferredRun {
                    run,
                    budget: charged,
                }),
                next: NODE_NULL,
            },
        );
        deferred.park(arena, idx);
    }
}

/// The pages of the chunk `entry` that count in its budget node's evictable
/// resident pages ([`budget::BudgetCells`]), when its region's chunks count in
/// one: its backed pages while it is resident and not pinned, else none.
fn resident_pages(entry: ChunkEntry) -> u64
{
    if entry.state() == ChunkState::Resident && !entry.pinned()
    {
        u64::from(entry.backed().count_ones())
    }
    else
    {
        0
    }
}

/// Mark the write in flight of the writing chunk `entry` cancelled, its slot
/// kept until the swap service ends the write ([`Ledger::finish_write`]);
/// nothing for a chunk in another state.
fn cancel_write<S: SlotStore>(arena: &mut Arena<S>, entry: ChunkEntry)
{
    if entry.state() != ChunkState::Writing
    {
        return;
    }
    let disk = entry.disk().unwrap_or(NODE_NULL);
    if let Node::Disk(n) = arena.get(disk).node
    {
        arena.set_node(
            disk,
            Node::Disk(DiskNode {
                state: DiskState::Cancelled,
                ..n
            }),
        );
    }
}

/// The superpage window a teardown, a cut or a discard is retiring
/// (`services/memmgr/docs/memory-pool.md` § Superpage windows): each chunk
/// of it held on its run `W`, or reserved on its record, that the walk of
/// the chunk table has handed [`retire_entry`] so far. Such a walk covers
/// whole windows alone ([`Ledger::release_window_across`] at each end of its
/// span), so once every chunk of a window is handed, nothing holds a part of
/// `W`, and it goes back to the pool whole, with no split and no merge
/// ([`WindowRetire::flush`]). A window's chunks reach the walk one after
/// another, so the window is flushed when a chunk of another arrives, and at
/// the walk's end.
#[derive(Clone, Copy)]
struct WindowRetire
{
    /// The window's record; [`NODE_NULL`] while no window is open.
    record: NodeIdx,
    /// The chunks handed that a frame record held on `W`, bit `k` for the
    /// window's chunk `k`.
    held: u32,
    /// The reserved chunks handed, bit `k` for the window's chunk `k`.
    reserved: u32,
}

impl Default for WindowRetire
{
    fn default() -> Self
    {
        Self::NONE
    }
}

impl WindowRetire
{
    /// No window open.
    const NONE: Self = Self {
        record: NODE_NULL,
        held: 0,
        reserved: 0,
    };

    /// Whether the walk may stop after the chunk it handed last: no window
    /// is open, or the walk has handed every chunk of the open window that
    /// its record names held or reserved ([`WindowRetire::handed_whole`]).
    fn whole<S: SlotStore>(&self, arena: &Arena<S>) -> bool
    {
        crate::pool::window_record(arena, self.record).is_none_or(|r| self.handed_whole(&r))
    }

    /// Whether the walk has handed every chunk the window's record `record`
    /// names held on `W` or reserved; a part of `W` no owner holds needs no
    /// handing.
    fn handed_whole(&self, record: &ReserveNode) -> bool
    {
        self.held.count_ones() == u32::from(record.held) && self.reserved == record.free
    }

    /// Open the window whose record is `w` for a chunk handed, flushing the
    /// one open before when it is another.
    fn open<S: SlotStore>(
        &mut self,
        (arena, pool, deferred): (&mut Arena<S>, &mut FreePool, &mut DeferredList),
        w: NodeIdx,
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
    )
    {
        if self.record != w
        {
            self.flush(arena, pool, deferred, quiescent);
            *self = Self {
                record: w,
                ..Self::NONE
            };
        }
    }

    /// Hand the reserved chunk `k` of the window whose record is `w`,
    /// opening the window ([`WindowRetire::open`]).
    fn hand_reserved<S: SlotStore>(
        &mut self,
        (arena, pool, deferred): (&mut Arena<S>, &mut FreePool, &mut DeferredList),
        (w, k): (NodeIdx, u8),
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
    )
    {
        self.open((arena, pool, deferred), w, quiescent);
        self.reserved |= window_bit(u64::from(k));
    }

    /// Hand the held chunk whose frame record `frame`, on its window's run,
    /// is in slot `idx`, opening its window ([`WindowRetire::open`]); the
    /// slot is freed, `W`'s run going back in the record's.
    fn hand_held<S: SlotStore>(
        &mut self,
        (arena, pool, deferred): (&mut Arena<S>, &mut FreePool, &mut DeferredList),
        idx: NodeIdx,
        frame: &FrameDesc,
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
    )
    {
        if let Some(w) = frame.window_record()
        {
            self.open((arena, pool, deferred), w, quiescent);
            self.held |= window_bit(window_chunk_of(frame));
        }
        arena.free(idx);
    }

    /// Take the chunks handed off the open window's record: its reserved
    /// pages leave the reserved ones, and the record counts the held ones no
    /// more. Once nothing holds a part of `W`, it goes back in the record's
    /// slot, to the pool when `quiescent` accepts it, else to `deferred`
    /// charged to no node, its held pages' charge released already. A walk
    /// hands part of a window only when the demotion at an end of its span
    /// was refused ([`Ledger::release_window_across`]): then the parts of
    /// the chunks handed stay on `W`, out of circulation and counted in
    /// `pool_total`, the record naming the chunks still held or reserved,
    /// until `W` goes back with the window's last holder, at its retirement
    /// or its demotion ([`Ledger::demote_window`]). Nothing for no window
    /// open.
    fn flush<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        pool: &mut FreePool,
        deferred: &mut DeferredList,
        quiescent: &mut impl FnMut(&FreeRun) -> bool,
    )
    {
        let open = core::mem::replace(self, Self::NONE);
        let Some(mut record) = crate::pool::window_record(arena, open.record)
        else
        {
            return;
        };
        // The reserved chunks handed have left the table.
        record.free &= !open.reserved;
        pool.take_reserved(chunk_pages_of(open.reserved));
        // At most 32 chunks are held.
        let handed = u8::try_from(open.held.count_ones()).unwrap_or(u8::MAX);
        record.held = record.held.saturating_sub(handed);
        if record.held != 0 || record.free != 0
        {
            arena.set_node(open.record, Node::Reserve(record));
            if record.free == 0
            {
                pool.unchain(arena, open.record);
            }
            return;
        }
        pool.unchain(arena, open.record);
        let run = FreeRun {
            cap_slot: record.cap_slot,
            page_count: u64::from(record.span).saturating_mul(u64::from(DEMAND_CHUNK_PAGES)),
            phys_base: record.phys_base,
        };
        if quiescent(&run)
        {
            arena.set(
                open.record,
                Slot {
                    node: Node::Run(run),
                    next: NODE_NULL,
                },
            );
            pool.push_node(arena, open.record);
        }
        else
        {
            arena.set(
                open.record,
                Slot {
                    node: Node::Deferred(DeferredRun {
                        run,
                        budget: NODE_NULL,
                    }),
                    next: NODE_NULL,
                },
            );
            deferred.park(arena, open.record);
        }
    }
}

/// The pages of the window chunks whose bits `mask` sets.
fn chunk_pages_of(mask: u32) -> u64
{
    u64::from(mask.count_ones()).saturating_mul(u64::from(DEMAND_CHUNK_PAGES))
}

/// Take back what the entry `entry` of a chunk being freed holds, adding it to
/// `released` with its resident pages ([`resident_pages`]): each run of a resident, evicting or raw chunk, a raw chunk
/// writing included, as [`retire`] does with its charge on the budget node
/// `charged`, or each store run of a compressed chunk,
/// writing or not, which no process ever reached, to `pool`, the chunk's
/// pages counted as swapped for [`Ledger::settle`] to release their charge,
/// as are an on-disk or lost chunk's. A writing chunk's write is
/// cancelled, its swap slot kept until the swap service ends the write; an
/// on-disk chunk's slot in `slots` and its disk node are freed. The moves need
/// no fresh slot, so they cannot fail.
#[expect(
    clippy::too_many_arguments,
    reason = "a teardown moves what the chunk held into the pool, the deferred list and the swap \
              slot map, each borrowed apart from the arena the table walk holds, with the charge \
              and the quiescence check it moves runs under and the tally it reports"
)]
fn retire_entry<S: SlotStore, W: WordStore>(
    arena: &mut Arena<S>,
    pool: &mut FreePool,
    deferred: &mut DeferredList,
    slots: &mut SwapSlots<W>,
    entry: ChunkEntry,
    charged: NodeIdx,
    quiescent: &mut impl FnMut(&FreeRun) -> bool,
    released: &mut Released,
)
{
    let pages = u64::from(entry.backed().count_ones());
    // The pages a swapped chunk adds to `released.swapped` count as lent too
    // when it is lent.
    let lent = if entry.is_lent() { pages } else { 0 };
    released.resident = released.resident.saturating_add(resident_pages(entry));
    match entry.state()
    {
        ChunkState::Compressed | ChunkState::Raw | ChunkState::Writing =>
        {
            if entry.is_raw()
            {
                if entry.state() == ChunkState::Raw
                {
                    released.raw = released.raw.saturating_add(1);
                }
                chunk::take_runs(arena, entry, |arena, idx, frame| {
                    released.run_pages = released
                        .run_pages
                        .saturating_add(u64::from(frame.page_count));
                    retire(arena, pool, deferred, idx, &frame, charged, quiescent);
                });
            }
            else
            {
                released.swapped = released.swapped.saturating_add(pages);
                released.lent = released.lent.saturating_add(lent);
                chunk::take_store(arena, entry, |arena, idx, run| {
                    released.store = released.store.saturating_add(run.page_count);
                    pool.push_node(arena, idx);
                });
            }
            cancel_write(arena, entry);
        }
        ChunkState::OnDisk =>
        {
            released.swapped = released.swapped.saturating_add(pages);
            released.lent = released.lent.saturating_add(lent);
            released.disk = released.disk.saturating_add(pages);
            let disk = entry.disk().unwrap_or(NODE_NULL);
            if let Node::Disk(n) = arena.get(disk).node
            {
                slots.release(n.slot);
                arena.free(disk);
            }
        }
        ChunkState::Lost =>
        {
            released.swapped = released.swapped.saturating_add(pages);
            released.lent = released.lent.saturating_add(lent);
        }
        // A reserved chunk's part of its window's run was never the
        // process's: it goes back uncharged with the run whole, once the walk
        // has handed every chunk of the window (`WindowRetire`). A cut or a
        // discard first demotes each window that straddles an end of its span
        // (`Ledger::release_window_across`), so it retires whole windows alone.
        ChunkState::Reserved =>
        {
            if let Some(w) = entry.reserved()
            {
                released.window.hand_reserved(
                    (arena, pool, deferred),
                    (w, entry.window_chunk()),
                    quiescent,
                );
            }
        }
        ChunkState::Unbacked | ChunkState::Resident | ChunkState::Evicting =>
        {
            chunk::take_runs(arena, entry, |arena, idx, frame| {
                released.run_pages = released
                    .run_pages
                    .saturating_add(u64::from(frame.page_count));
                if frame.in_window()
                {
                    // The chunk's part of its window's run goes back with
                    // the run whole ([`WindowRetire`]); its charge goes now.
                    budget::uncharge(arena, charged, u64::from(frame.page_count));
                    released
                        .window
                        .hand_held((arena, pool, deferred), idx, &frame, quiescent);
                }
                else
                {
                    retire(arena, pool, deferred, idx, &frame, charged, quiescent);
                }
            });
        }
        // The chunk's pages are on its runs since its restore began, so they
        // count as a resident chunk's; its source still holds a copy of them,
        // released as a compressed or on-disk chunk's is. Every restore holds
        // its process's stripe, which keeps the teardown off it, so none is
        // met but through a defect.
        ChunkState::Restoring =>
        {
            chunk::take_runs(arena, entry, |arena, idx, frame| {
                released.run_pages = released
                    .run_pages
                    .saturating_add(u64::from(frame.page_count));
                retire(arena, pool, deferred, idx, &frame, charged, quiescent);
            });
            chunk::take_store(arena, entry, |arena, idx, run| {
                released.store = released.store.saturating_add(run.page_count);
                pool.push_node(arena, idx);
            });
            if let Some(disk) = entry.disk()
                && let Node::Disk(n) = arena.get(disk).node
            {
                released.disk = released.disk.saturating_add(pages);
                slots.release(n.slot);
                arena.free(disk);
            }
        }
    }
}

/// The reserved chunk a fault takes with the ledger lock held shared
/// ([`Ledger::take_reserved_shared`]).
struct Placed
{
    /// The faulting process's record.
    rec: NodeIdx,
    /// Its budget node, which the chunk's pages are charged to.
    charged: NodeIdx,
    /// The region's node.
    node: RegionNode,
    /// The chunk's index in the region.
    index: u64,
    /// The chunk's base.
    va: u64,
}

/// The leaves of a superpage window's chunks, in order: each chunk's leaf
/// and entry, `None` for a chunk with no leaf ([`Ledger::window_leaves`]).
type WindowLeaves = [Option<(NodeIdx, ChunkEntry)>; SUPERPAGE_CHUNKS as usize];

/// A superpage window as its entries stand ([`Ledger::window_at`]).
struct WindowAt
{
    /// The window's first chunk in its region.
    first: u64,
    /// Its chunks' leaves.
    leaves: WindowLeaves,
    /// Its record's slot.
    record: NodeIdx,
    /// The cap of its run `W`.
    cap_slot: u64,
    /// The physical base of `W`.
    phys_base: u64,
    /// The chunks `W` covers from the window's first ([`ReserveNode::span`]).
    span: u8,
    /// Its reserved chunks ([`ReserveNode::free`]).
    free: u32,
    /// For each chunk a frame record holds on `W`, that record's slot;
    /// [`NODE_NULL`] for every other chunk.
    held: [NodeIdx; SUPERPAGE_CHUNKS as usize],
}

/// Unback each chunk of `leaves` reserved on the window record `w`.
fn unreserve_leaves<S: SlotStore>(arena: &mut Arena<S>, leaves: &WindowLeaves, w: NodeIdx)
{
    for (at, entry) in leaves.iter().flatten()
    {
        if entry.reserved() == Some(w)
        {
            chunk::set_leaf(arena, *at, ChunkEntry::UNBACKED);
        }
    }
}

/// The bit of a window's chunk `k` in its record's masks
/// ([`ReserveNode::free`]); `0` for an index past the window.
fn window_bit(k: u64) -> u32
{
    u32::try_from(k)
        .ok()
        .and_then(|k| 1u32.checked_shl(k))
        .unwrap_or(0)
}

/// The chunk of its window the frame `frame`, on its window's run, backs:
/// its offset in the run in chunks ([`FrameDesc::cap_offset`]).
fn window_chunk_of(frame: &FrameDesc) -> u64
{
    frame
        .cap_offset()
        .checked_div(u64::from(DEMAND_CHUNK_PAGES))
        .unwrap_or(0)
}

/// The bits of a window's first `span` chunks.
fn window_mask(span: u8) -> u32
{
    1u32.checked_shl(u32::from(span))
        .map_or(u32::MAX, |bit| bit.wrapping_sub(1))
}

/// The frame of a window's chunk `k`, at `va`, on the run of the window
/// whose record `record` is in slot `w`: its cap, at the chunk's offset,
/// naming the record ([`FrameDesc::window`]), which a window opens only in a
/// slot [`window_slot`] reads.
fn window_frame(w: NodeIdx, record: &ReserveNode, k: u64, va: u64) -> FrameDesc
{
    FrameDesc {
        cap_slot: record.cap_slot,
        page_count: DEMAND_CHUNK_PAGES,
        phys_base: record
            .phys_base
            .saturating_add(k.saturating_mul(CHUNK_BYTES)),
        va,
        window: window_slot(w).unwrap_or(OWN_CAP),
        ..FrameDesc::EMPTY
    }
}

/// The slot `w` of a window record as [`FrameDesc::window`] holds it;
/// `None` past its 32 bits.
fn window_slot(w: NodeIdx) -> Option<u32>
{
    u32::try_from(w).ok().filter(|&slot| slot != OWN_CAP)
}

/// Whether the window whose record is `record` is filled: every chunk of it
/// held on its whole run `W`.
fn window_fills(record: &ReserveNode) -> bool
{
    record.span == crate::SUPERPAGE_SPAN && u32::from(record.held) == SUPERPAGE_CHUNKS
}

/// The base of chunk `k` of the window whose first chunk is `first` in
/// `region`.
fn window_chunk_va(region: &DemandRegion, first: u64, k: u64) -> u64
{
    region
        .va_base
        .saturating_add(first.saturating_add(k).saturating_mul(CHUNK_BYTES))
}

/// The chunks of a demand fault's window as one [`chunk::EntryReader`]
/// found them while [`Ledger::demand_window_probed`] read their masks: the
/// faulting chunk and each within [`window::WINDOW_CHUNKS`] - 1 chunks of
/// it, a chunk not read, or whose directory the table lacks, `None`.
struct WindowProbes
{
    /// The faulting chunk's index in its region.
    faulting: u64,
    /// The probe of the chunk `faulting - (WINDOW_CHUNKS - 1) + i` at `i`.
    probes: [Option<chunk::Probe>; WINDOW_SPREAD],
}

/// The chunks [`WindowProbes`] holds: the faulting one and
/// [`window::WINDOW_CHUNKS`] - 1 on each side of it, the most a window
/// reaches past it either way.
const WINDOW_SPREAD: usize = window::WINDOW_CHUNKS.saturating_mul(2).saturating_sub(1);

impl WindowProbes
{
    /// No probe, for a fault on the chunk `faulting`.
    const fn around(faulting: u64) -> Self
    {
        Self {
            faulting,
            probes: [None; WINDOW_SPREAD],
        }
    }

    /// The position in [`Self::probes`] of the chunk `index`, `None` past
    /// them.
    fn at(&self, index: u64) -> Option<usize>
    {
        let reach = u64::try_from(window::WINDOW_CHUNKS.saturating_sub(1)).ok()?;
        let at = index.checked_add(reach)?.checked_sub(self.faulting)?;
        usize::try_from(at).ok().filter(|&at| at < WINDOW_SPREAD)
    }

    /// Whether the chunk `index` is one the probes hold.
    fn holds(&self, index: u64) -> bool
    {
        self.at(index).is_some()
    }

    /// The chunk `index` as the reader found it.
    fn get(&self, index: u64) -> Option<chunk::Probe>
    {
        self.probes.get(self.at(index)?).copied().flatten()
    }

    /// Keep `found`, the chunk `index` as the reader found it.
    fn set(&mut self, index: u64, found: Option<chunk::Probe>)
    {
        if let Some(slot) = self.at(index).and_then(|at| self.probes.get_mut(at))
        {
            *slot = found;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arena::DiskState;
    use crate::arena::test_store::VecStore;
    use crate::budget::{NO_MAX, reserve_pages};
    use crate::chunk::{COLD_SWEEPS, ChunkState};
    use crate::pool::Fit;
    use crate::quiescence::run_windows;
    use crate::quiescence::tests::Region;

    const UNMAPPED: u64 = u64::MAX;

    /// A quiescence check that accepts every run.
    /// A split the kernel refuses, for a test in which no superpage window
    /// opens.
    fn no_split(_: u64, _: u64) -> Option<u64>
    {
        None
    }

    fn pool_all(_: &FreeRun) -> bool
    {
        true
    }

    /// A whole teardown, as memmgr makes it over its `PROCESS_DIED` calls
    /// and the retire steps after them, with no budget:
    /// [`Ledger::begin_teardown`], [`Ledger::teardown`] until the record is
    /// gone, or left for a grant being zeroed ([`Teardown::Zeroing`]), then
    /// [`Ledger::retire_released`], its sends dropped. Returns
    /// the record and its caps as they stood, or `None` for a badge no live
    /// record has.
    trait Remove
    {
        fn remove_process(
            &mut self,
            badge: u64,
            quiescent: impl FnMut(&FreeRun) -> bool,
            release: impl FnMut(u64),
        ) -> Option<(ProcessRecord, ProcessCaps)>;
    }

    impl Remove for Ledger<VecStore, VecWords>
    {
        fn remove_process(
            &mut self,
            badge: u64,
            mut quiescent: impl FnMut(&FreeRun) -> bool,
            mut release: impl FnMut(u64),
        ) -> Option<(ProcessRecord, ProcessCaps)>
        {
            let rec = self.find(badge)?;
            let before = (self.record(rec)?, self.caps(rec)?);
            let _ = self.begin_teardown(rec);
            while self.teardown(
                badge,
                TeardownBudget::UNBOUNDED,
                |_| 0,
                &mut quiescent,
                &mut release,
            ) == Teardown::More
            {}
            let _ = self.retire_released(u64::MAX, |_, _| {});
            Some(before)
        }
    }

    /// A whole restore, as a fault makes it with nothing failing between its
    /// sections: [`Ledger::begin_restore`], then
    /// [`Ledger::complete_restore`]. Returns the store pages freed.
    trait Restore
    {
        fn restore_chunk(
            &mut self,
            rec: NodeIdx,
            reg: NodeIdx,
            page_base: u64,
            runs: &[FrameDesc],
        ) -> Result<u64, SwapError>;
    }

    impl Restore for Ledger<VecStore, VecWords>
    {
        fn restore_chunk(
            &mut self,
            rec: NodeIdx,
            reg: NodeIdx,
            page_base: u64,
            runs: &[FrameDesc],
        ) -> Result<u64, SwapError>
        {
            self.begin_restore(rec, reg, page_base, runs)?;
            self.complete_restore(rec, reg, page_base)
        }
    }

    #[derive(Default)]
    struct VecWords(Vec<u64>);

    impl WordStore for VecWords
    {
        unsafe fn read(&self, i: u64) -> u64
        {
            self.0[usize::try_from(i).unwrap()]
        }

        unsafe fn write(&mut self, i: u64, v: u64)
        {
            let i = usize::try_from(i).unwrap();
            if self.0.len() <= i
            {
                self.0.resize(i + 1, NODE_NULL);
            }
            self.0[i] = v;
        }
    }

    /// The test ledgers' merge: every merge refused, so a run the ledger
    /// returns to the pool stays a run of its own there.
    const fn refuse_merge(_parent: u64, _tail: u64) -> bool
    {
        false
    }

    fn ledger() -> Ledger<VecStore, VecWords>
    {
        let mut l = Ledger::new(
            VecStore::default(),
            VecWords::default(),
            VecWords::default(),
            refuse_merge,
        );
        // SAFETY: the test slot store grows on write, so it accepts every
        // index of the page.
        unsafe { l.arena.add_page() };
        // SAFETY: the test word store grows on write, so it accepts every
        // word of the page.
        unsafe { l.index.add_page(&mut l.arena) };
        l
    }

    /// A test ledger whose arena has `pages` pages of slots.
    fn ledger_with_arena_pages(pages: u32) -> Ledger<VecStore, VecWords>
    {
        let mut l = ledger();
        for _ in 1..pages
        {
            // SAFETY: as in `ledger`.
            unsafe { l.arena.add_page() };
        }
        l
    }

    fn frame(cap_slot: u64, page_count: u32, phys_base: u64, va: u64) -> FrameDesc
    {
        FrameDesc {
            cap_slot,
            page_count,
            phys_base,
            va,
            region_id: NO_REGION_ID,
            charge: NODE_NULL,
            window: OWN_CAP,
        }
    }

    /// Mark `rec` no-lend with the steps procmgr asks for, each from where the
    /// last stopped, checking that each step moves the walk on. Returns the
    /// steps taken.
    fn mark_no_lend_all<S: SlotStore, W: WordStore>(l: &mut Ledger<S, W>, rec: NodeIdx) -> usize
    {
        let mut from = 0;
        let mut steps = 1;
        while let Some(NoLendStep::From(at)) = l.mark_no_lend(rec, from)
        {
            assert!(
                at > from || (steps == 1 && at >= from),
                "a step moved the walk back"
            );
            from = at;
            steps += 1;
        }
        assert!(l.no_lend(rec));
        steps
    }

    fn region(va_base: u64, len: u64) -> DemandRegion
    {
        DemandRegion {
            va_base,
            len,
            prot: 0,
            evict: Evict::Allowed,
        }
    }

    #[test]
    fn insert_process_fails_cleanly_without_a_slot()
    {
        let mut l = Ledger::new(
            VecStore::default(),
            VecWords::default(),
            VecWords::default(),
            refuse_merge,
        );
        assert_eq!(l.insert_process(1, NodeSpec::TOP), Err(NodeError::NoSlot));
        // SAFETY: VecStore grows on write.
        unsafe { l.arena.add_page() };
        let free = l.arena.free_count();
        // Still no bucket storage: the record slot is given back.
        assert_eq!(l.insert_process(1, NodeSpec::TOP), Err(NodeError::NoSlot));
        assert_eq!(l.arena.free_count(), free);
    }

    #[test]
    fn remove_process_returns_every_frame_to_the_pool_and_frees_every_slot()
    {
        let mut l = ledger();
        let free = l.arena.free_count();
        let rec = l.insert_process(42, NodeSpec::TOP).unwrap();
        assert!(l.push_frame(rec, frame(1, 2, 0x1000, UNMAPPED)));
        assert!(l.push_frame(rec, frame(2, 16, 0x10000, 0x40_0000)));
        l.add_region(rec, region(0x40_0000, 0x10_0000), Commit::Uncommitted)
            .unwrap();
        l.set_aspace_cap(rec, 9);
        let bits = PressureBits {
            level: 1,
            draw_room: 2,
        };
        assert_eq!(l.set_pressure(rec, 11, bits), Some(0));
        let (_, caps) = l.remove_process(42, pool_all, |_| {}).unwrap();
        assert_eq!(
            caps,
            ProcessCaps {
                aspace: 9,
                pressure: 11,
                pressure_bits: bits,
                handles: NODE_NULL,
                limits: NODE_NULL,
                swapped: 0,
            }
        );
        assert!(l.find(42).is_none());
        assert_eq!((l.pool.free_pages(), l.pool.run_count()), (18, 2));
        // The two frame slots became the two run slots; the record, its caps
        // and the region slot are free again.
        assert_eq!(l.arena.free_count(), free - 2);
    }

    #[test]
    fn insert_process_takes_its_slots_or_none()
    {
        let mut l = ledger();
        let mut filler = NODE_NULL;
        while l.arena.available() > PROCESS_SLOTS - 1
        {
            filler = l.arena.alloc(Node::Free, NODE_NULL).unwrap();
        }
        let free = l.arena.free_count();
        assert_eq!(l.insert_process(1, NodeSpec::TOP), Err(NodeError::NoSlot));
        assert_eq!(l.arena.free_count(), free);
        l.arena.free(filler);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        assert_eq!(l.arena.free_count(), free + 1 - PROCESS_SLOTS);
        assert_eq!(l.aspace_cap(rec), 0);
        assert_eq!(l.caps(rec).map(|c| c.pressure), Some(0));
    }

    #[test]
    fn a_second_pressure_registration_replaces_the_first()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(rec, 5);
        let level = |bits| PressureBits {
            level: bits,
            draw_room: 0,
        };
        assert_eq!(l.set_pressure(rec, 20, level(0b10)), Some(0));
        // The first cap comes back for the caller to delete.
        assert_eq!(l.set_pressure(rec, 21, level(0b100)), Some(20));
        assert_eq!(pressure_sends(&mut l, LEVEL), [(21, 0b100)]);
        // The address-space cap beside it is untouched.
        assert_eq!(l.aspace_cap(rec), 5);
        // An index that names no record registers nothing.
        assert_eq!(l.set_pressure(NODE_NULL, 22, level(1)), None);
    }

    #[test]
    fn a_taken_pressure_registration_is_signalled_no_more()
    {
        let mut l = ledger();
        let a = l.insert_process(1, NodeSpec::TOP).unwrap();
        let b = l.insert_process(2, NodeSpec::TOP).unwrap();
        l.insert_process(3, NodeSpec::TOP).unwrap();
        let bits = PressureBits {
            level: 1,
            draw_room: 2,
        };
        l.set_pressure(a, 30, bits).unwrap();
        l.set_pressure(b, 31, bits).unwrap();
        assert_eq!(l.take_pressure(a), 30);
        assert_eq!(l.take_pressure(a), 0);
        assert_eq!(pressure_sends(&mut l, LEVEL), [(31, 1)]);
    }

    /// A pass over more records than a slice takes several slices, each of at
    /// most the steps it is given; a record that goes mid-pass is sent
    /// nothing more, one that comes mid-pass may be sent or not, and every
    /// other registrant is sent once.
    #[test]
    fn a_pressure_pass_runs_in_slices_over_the_record_tree()
    {
        const SLICE: u64 = 4;
        let mut l = ledger_with_arena_pages(2);
        let bits = PressureBits {
            level: 1,
            draw_room: 0,
        };
        let records = 2 * SLICE + 2;
        for badge in 1..=records
        {
            let rec = l.insert_process(badge, NodeSpec::TOP).unwrap();
            l.set_pressure(rec, 1000 + badge, bits).unwrap();
        }
        l.note_pressure(LEVEL);
        let mut seen = Vec::new();
        let mut slices = 0;
        while l.pressure_due()
        {
            let taken = l.pressure_step(SLICE, |cap, _| seen.push(cap));
            assert!(taken <= SLICE);
            slices += 1;
            if slices == 1
            {
                // Past the first slice: one record visited goes, one not
                // yet visited goes, and a new one comes.
                l.remove_process(1, pool_all, |_| {}).unwrap();
                l.remove_process(records, pool_all, |_| {}).unwrap();
                let rec = l.insert_process(records + 1, NodeSpec::TOP).unwrap();
                l.set_pressure(rec, 1000 + records + 1, bits).unwrap();
            }
        }
        assert_eq!(slices, 3);
        let mut expect: Vec<u64> = (1..records).map(|b| 1000 + b).collect();
        expect.push(1000 + records + 1);
        assert_eq!(seen, expect);
    }

    /// The record tree holds every live record once, in badge order, under
    /// inserts and removals in any order, and gives each node back.
    #[test]
    fn the_record_tree_orders_every_live_record_by_badge()
    {
        let mut l = ledger_with_arena_pages(6);
        let free = l.arena.free_count();
        let mut live = std::collections::BTreeSet::new();
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        for _ in 0..300
        {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let badge = seed % 40 + 1;
            if live.contains(&badge)
            {
                l.remove_process(badge, pool_all, |_| {}).unwrap();
                let _ = live.remove(&badge);
            }
            else
            {
                l.insert_process(badge, NodeSpec::TOP).unwrap();
                let _ = live.insert(badge);
            }
            let mut order = Vec::new();
            let mut after = None;
            while let Some(rec) = l.next_record(after)
            {
                let badge = l.record(rec).unwrap().badge;
                assert_eq!(l.find(badge), Some(rec));
                order.push(badge);
                after = Some(badge);
            }
            assert!(order.iter().copied().eq(live.iter().copied()));
        }
        for badge in core::mem::take(&mut live)
        {
            l.remove_process(badge, pool_all, |_| {}).unwrap();
        }
        assert_eq!(l.records, NODE_NULL);
        assert_eq!(l.arena.free_count(), free);
    }

    /// A whole pressure pass for `signal`: what it sends, in record order.
    fn pressure_sends(l: &mut Ledger<VecStore, VecWords>, signal: PressureSignal)
    -> Vec<(u64, u64)>
    {
        l.note_pressure(signal);
        let mut seen = Vec::new();
        l.pressure_step(u64::MAX, |cap, bits| seen.push((cap, bits)));
        assert!(!l.pressure_due());
        seen
    }

    /// A change of level alone.
    const LEVEL: PressureSignal = PressureSignal {
        level: true,
        draw_room: false,
    };

    #[test]
    fn an_opening_of_the_draw_room_signals_only_the_registrations_that_asked_for_it()
    {
        let mut l = ledger();
        let a = l.insert_process(1, NodeSpec::TOP).unwrap();
        let b = l.insert_process(2, NodeSpec::TOP).unwrap();
        let both = PressureBits {
            level: 0b01,
            draw_room: 0b10,
        };
        let level_only = PressureBits {
            level: 0b100,
            draw_room: 0,
        };
        l.set_pressure(a, 40, both).unwrap();
        l.set_pressure(b, 41, level_only).unwrap();
        let sent = |l: &mut Ledger<VecStore, VecWords>, signal| {
            let mut seen = pressure_sends(l, signal);
            seen.sort_unstable();
            seen
        };
        assert_eq!(sent(&mut l, LEVEL), [(40, 0b01), (41, 0b100)]);
        let opened = PressureSignal {
            level: false,
            draw_room: true,
        };
        assert_eq!(sent(&mut l, opened), [(40, 0b10)]);
        let both_changed = PressureSignal {
            level: true,
            draw_room: true,
        };
        assert_eq!(sent(&mut l, both_changed), [(40, 0b11), (41, 0b100)]);
    }

    #[test]
    fn a_reclaimed_frame_the_check_refuses_waits_on_the_deferred_list()
    {
        let mut l = ledger();
        let free = l.arena.free_count();
        let rec = l.insert_process(7, NodeSpec::TOP).unwrap();
        assert!(l.push_frame(rec, frame(1, 2, 0x1000, UNMAPPED)));
        assert!(l.push_frame(rec, frame(2, 3, 0x8000, UNMAPPED)));
        let id = l
            .push_grant(rec, 3, 4, 0x20000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        // A live process's release of a frame the check refuses leaves the
        // record and parks the frame, out of the pool.
        assert!(l.release_frame_by_region(rec, id, |_| false));
        assert!(!l.release_frame_by_region(rec, id, pool_all));
        // At death, the frame the check refuses joins it there.
        l.remove_process(7, |r| r.cap_slot != 2, |_| {}).unwrap();
        assert_eq!((l.pool.free_pages(), l.pool.run_count()), (2, 1));
        assert_eq!((l.deferred.pages(), l.deferred.run_count()), (7, 2));
        // Every frame slot became a run slot, pooled or parked; the record's
        // slot was freed, and its budget node's slots outlive it while the
        // parked runs stay charged to it.
        assert_eq!(l.arena.free_count(), free - 3 - budget::NODE_SLOTS);
        assert_eq!(
            l.recheck_deferred(RecheckBudget::UNBOUNDED, |_| 1, pool_all),
            7
        );
        // The recheck uncharged the last runs, and the node went with them.
        assert_eq!(l.arena.free_count(), free - 3);
        assert_eq!((l.pool.free_pages(), l.pool.run_count()), (9, 3));
        assert_eq!(l.deferred.run_count(), 0);
    }

    #[test]
    fn remove_process_of_an_unknown_badge_changes_nothing()
    {
        let mut l = ledger();
        assert!(l.remove_process(5, pool_all, |_| {}).is_none());
        assert_eq!(l.pool.free_pages(), 0);
    }

    #[test]
    fn pop_frame_undoes_the_latest_push()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let first = l
            .push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert!(
            l.push_grant(rec, 2, 1, 0x2000, UNMAPPED, GrantCharge::Own)
                .is_some()
        );
        assert_eq!(l.pop_frame(rec).map(|f| f.cap_slot), Some(2));
        assert!(l.release_frame_by_region(rec, first, pool_all));
        assert!(l.pop_frame(rec).is_none());
    }

    #[test]
    fn withdraw_grant_takes_the_grants_runs_whatever_was_pushed_since()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let grant = |l: &mut Ledger<VecStore, VecWords>, cap, pages, phys| {
            l.push_grant(rec, cap, pages, phys, UNMAPPED, GrantCharge::Own)
                .unwrap()
        };
        let kept = grant(&mut l, 1, 1, 0x1000);
        // A grant of two runs, and, before its undo, the page-table donation
        // of an eviction's map back, pushed on the same list.
        let ids = [grant(&mut l, 2, 2, 0x2000), grant(&mut l, 3, 4, 0x8000)];
        assert!(l.push_frame(rec, frame(4, 8, 0x1_0000, UNMAPPED)));
        assert_eq!(l.counts(rec).unwrap().own, 15);

        let withdrawn = ids.map(|id| l.withdraw_grant(rec, id).map(|f| f.cap_slot));
        assert_eq!(withdrawn, [Some(2), Some(3)]);
        // The withdrawn runs are the caller's: uncharged, not pooled, and
        // named by no id, so nothing returns them a second time.
        assert_eq!(l.counts(rec).unwrap().own, 9);
        assert_eq!(l.pool.free_pages(), 0);
        for id in [ids[0], ids[1], NO_REGION_ID]
        {
            assert!(l.withdraw_grant(rec, id).is_none());
            assert!(!l.release_frame_by_region(rec, id, pool_all));
        }
        // The donation and the earlier grant stay on the record, and its
        // teardown returns them alone.
        assert_eq!(l.granted_frame(rec, kept).map(|(_, f)| f.cap_slot), Some(1));
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!(l.pool.free_pages(), 9);
    }

    #[test]
    fn release_frame_by_region_takes_only_the_named_grant_of_the_caller()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let id = l
            .push_grant(rec, 1, 4, 0x8000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        // Records number their grants independently: the same id names
        // another process's grant there.
        assert_eq!(
            l.push_grant(other, 3, 8, 0xA000, UNMAPPED, GrantCharge::Own),
            Some(id)
        );
        assert!(l.push_frame(rec, frame(2, 16, 0x9000, 0x50_0000)));
        // A demand chunk carries no id, so no release names it.
        assert!(!l.release_frame_by_region(rec, NO_REGION_ID, pool_all));
        assert!(!l.release_frame_by_region(rec, id + 1, pool_all));
        assert!(l.release_frame_by_region(rec, id, pool_all));
        assert!(!l.release_frame_by_region(rec, id, pool_all));
        assert_eq!(l.pool.free_pages(), 4);
        assert!(l.release_frame_by_region(other, id, pool_all));
        assert_eq!(l.pool.free_pages(), 12);
    }

    /// Slots a release or a seal of one grant reads ([`grant_op_reads`]) at
    /// most beside its descents of the caller's grant tree: the record, its
    /// caps and the object's index chain for a seal, the grant's frame and
    /// link, the head frame moved into its place, and the run's way to the
    /// deferred list.
    const GRANT_OP_READS: u64 = 64;

    /// Slots a release or a seal reads at most for each level of the caller's
    /// grant tree: the descents that find the grant and the head frame's link,
    /// and the removal's path, rebalanced ([`crate::aa::remove`]).
    const GRANT_OP_LEVEL_READS: u64 = 5;

    /// The slots `RELEASE_MEMORY_CAPS` and `SEAL_OBJECT` read to take one
    /// grant of a caller that holds `n` (`n` at least 2), the oldest, which
    /// lies deepest on its frame list: `(release, seal)`.
    fn grant_op_reads(n: u64) -> (u64, u64)
    {
        let mut l = Ledger::new(
            CountingStore::default(),
            VecWords::default(),
            VecWords::default(),
            refuse_merge,
        );
        for _ in 0..(2 * n / crate::SLOTS_PER_PAGE + 8)
        {
            // SAFETY: the counting store's vector grows on write.
            unsafe { l.arena.add_page() };
        }
        // SAFETY: the test word store grows on write.
        unsafe { l.index.add_page(&mut l.arena) };
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let mut ids = Vec::new();
        for i in 0..n
        {
            ids.push(
                l.push_grant(rec, i, 1, i * PAGE_SIZE, UNMAPPED, GrantCharge::Own)
                    .unwrap(),
            );
        }
        let reads = |l: &Ledger<CountingStore, VecWords>| l.arena.store().reads.get();
        let before = reads(&l);
        assert!(l.release_frame_by_region(rec, ids[0], |_| false));
        let release = reads(&l) - before;
        let before = reads(&l);
        l.seal_object(rec, &[ids[1]], 77).unwrap();
        (release, reads(&l) - before)
    }

    // The defect caught: a release or a seal that walks the caller's frame
    // list to find the grant its id names, so the time it holds the ledger
    // lock grows with the grants the caller holds (#2063), or that reads more
    // than a bounded number of slots for each level of the caller's grant
    // tree.
    #[test]
    fn a_release_and_a_seal_read_a_number_of_slots_logarithmic_in_the_grants_the_caller_holds()
    {
        for n in [2u64, 64, 4096]
        {
            let (release, seal) = grant_op_reads(n);
            let bound = GRANT_OP_READS + GRANT_OP_LEVEL_READS * u64::from(n.ilog2());
            assert!(
                release <= bound && seal <= bound,
                "{n} grants: a release read {release} slots, a seal {seal}, of {bound}"
            );
        }
    }

    /// A generator of test choices (xorshift64).
    struct Rng(u64);

    impl Rng
    {
        fn below(&mut self, n: u64) -> u64
        {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// A memory object of the grant model: its slot, and its grants' ids and
    /// pages in the order of its runs.
    struct ModelObject
    {
        obj: NodeIdx,
        grants: Vec<(u64, u64)>,
    }

    /// What the grant model holds of one process: its live grants by id, with
    /// their pages, the pages of its frames that carry no id, and its sealed
    /// objects.
    struct ModelProcess
    {
        badge: u64,
        rec: NodeIdx,
        grants: Vec<(u64, u64)>,
        plain_pages: u64,
        sealed: Vec<ModelObject>,
    }

    impl ModelProcess
    {
        fn new(l: &mut Ledger<VecStore, VecWords>, badge: u64) -> Self
        {
            Self {
                badge,
                rec: l.insert_process(badge, NodeSpec::TOP).unwrap(),
                grants: Vec::new(),
                plain_pages: 0,
                sealed: Vec::new(),
            }
        }
    }

    /// The grant model: three processes, the objects whose sealer died and
    /// which wait to retire, and the counters that make each cap, badge and
    /// object key new.
    struct GrantModel
    {
        procs: Vec<ModelProcess>,
        orphans: Vec<ModelObject>,
        next_badge: u64,
        next_key: u64,
        cap: u64,
    }

    impl GrantModel
    {
        /// One random step on the process `p`: a grant, a frame with no id, a
        /// grant undone, at once or after a frame joined the list, a release
        /// (with releases that must miss), a seal kept or undone at once, an
        /// undone seal of an object kept since, an object's release and
        /// retirement, a caps update, a retirement of the objects a dead
        /// sealer left, or the process's death, whole or in
        /// small batches with retirements between them, and a new one in its
        /// place.
        fn step(&mut self, l: &mut Ledger<VecStore, VecWords>, rng: &mut Rng, p: usize)
        {
            self.cap += 1;
            let cap = self.cap;
            let rec = self.procs[p].rec;
            match rng.below(12)
            {
                0 | 1 if self.procs[p].grants.len() < 24 =>
                {
                    let pages = rng.below(3) + 1;
                    let id = l
                        .push_grant(
                            rec,
                            cap,
                            u32::try_from(pages).unwrap(),
                            cap << 20,
                            UNMAPPED,
                            GrantCharge::Own,
                        )
                        .unwrap();
                    self.procs[p].grants.push((id, pages));
                }
                2 =>
                {
                    assert!(l.push_frame(rec, frame(cap, 1, cap << 20, UNMAPPED)));
                    self.procs[p].plain_pages += 1;
                }
                3 =>
                {
                    // A grant undone as a failed reply's undo does, a frame
                    // pushed on the list before it or not.
                    let id = l
                        .push_grant(rec, cap, 1, cap << 20, UNMAPPED, GrantCharge::Own)
                        .unwrap();
                    if rng.below(2) == 0
                    {
                        self.cap += 1;
                        let later = self.cap;
                        assert!(l.push_frame(rec, frame(later, 1, later << 20, UNMAPPED)));
                        self.procs[p].plain_pages += 1;
                    }
                    assert_eq!(l.withdraw_grant(rec, id).map(|f| f.cap_slot), Some(cap));
                    assert_eq!(l.granted_frame(rec, id), None);
                }
                4 | 5 if !self.procs[p].grants.is_empty() => self.release(l, rng, p),
                6 if !self.procs[p].grants.is_empty() =>
                {
                    let n = self.procs[p].grants.len();
                    let take = usize::try_from(rng.below(3) + 1).unwrap().min(n);
                    let from = usize::try_from(rng.below((n - take + 1) as u64)).unwrap();
                    let grants: Vec<(u64, u64)> =
                        self.procs[p].grants.drain(from..from + take).collect();
                    self.next_key += 1;
                    let ids: Vec<u64> = grants.iter().map(|g| g.0).collect();
                    let obj = l.seal_object(rec, &ids, self.next_key).unwrap();
                    if rng.below(3) == 0
                    {
                        // The reply was not delivered.
                        assert!(l.unseal_object(rec, obj));
                        self.procs[p].grants.extend(grants);
                    }
                    else
                    {
                        self.procs[p].sealed.push(ModelObject { obj, grants });
                    }
                }
                7 if !self.procs[p].sealed.is_empty() =>
                {
                    let n = self.procs[p].sealed.len() as u64;
                    let gone = self.procs[p]
                        .sealed
                        .swap_remove(usize::try_from(rng.below(n)).unwrap());
                    assert!(l.release_object(gone.obj));
                    assert_eq!(retire_waiting(l, pool_all), 1 + self.orphans.len());
                    self.orphans.clear();
                }
                8 if !self.procs[p].sealed.is_empty() =>
                {
                    // An undone seal of an object kept while grants, releases
                    // and other seals reshaped the sealer's grant tree.
                    let n = self.procs[p].sealed.len() as u64;
                    let back = self.procs[p]
                        .sealed
                        .swap_remove(usize::try_from(rng.below(n)).unwrap());
                    assert!(l.unseal_object(rec, back.obj));
                    self.procs[p].grants.extend(back.grants);
                }
                9 =>
                {
                    // A caps update rewrites the slot whose link is the root
                    // of the grant tree.
                    l.set_aspace_cap(rec, cap);
                }
                10 if !self.orphans.is_empty() =>
                {
                    assert_eq!(retire_waiting(l, pool_all), self.orphans.len());
                    self.orphans.clear();
                }
                11 if rng.below(3) == 0 => self.die(l, rng, p),
                _ =>
                {}
            }
        }

        /// The death of the process `p` and a new one in its place: its
        /// teardown runs whole, its objects left to retire at a later step
        /// after its record is gone, or in batches of one to three steps
        /// with every queued object retired between them, while the dying
        /// record still holds part of its grant tree.
        fn die(&mut self, l: &mut Ledger<VecStore, VecWords>, rng: &mut Rng, p: usize)
        {
            let badge = self.procs[p].badge;
            if rng.below(2) == 0
            {
                l.remove_process(badge, pool_all, |_| {}).unwrap();
                self.orphans.append(&mut self.procs[p].sealed);
            }
            else
            {
                let _ = l.begin_teardown(self.procs[p].rec);
                loop
                {
                    let budget = TeardownBudget {
                        steps: rng.below(3) + 1,
                        cost: u64::MAX,
                    };
                    let done = l.teardown(badge, budget, |_| 0, pool_all, |_| {});
                    let _ = l.retire_released(u64::MAX, |_, _| {});
                    retire_waiting(l, pool_all);
                    self.orphans.clear();
                    if done == Teardown::Gone
                    {
                        break;
                    }
                }
            }
            self.next_badge += 1;
            self.procs[p] = ModelProcess::new(l, self.next_badge);
        }

        /// Release a random live grant of the process `p`, then the same id
        /// again, another process's id, an id never issued and
        /// [`NO_REGION_ID`], which must all miss.
        fn release(&mut self, l: &mut Ledger<VecStore, VecWords>, rng: &mut Rng, p: usize)
        {
            let rec = self.procs[p].rec;
            let n = self.procs[p].grants.len() as u64;
            let (id, _) = self.procs[p]
                .grants
                .swap_remove(usize::try_from(rng.below(n)).unwrap());
            assert!(l.release_frame_by_region(rec, id, pool_all));
            assert!(!l.release_frame_by_region(rec, id, pool_all));
            let foreign = self.procs[(p + 1) % 3]
                .grants
                .first()
                .map(|g| g.0)
                .filter(|f| !self.procs[p].grants.iter().any(|g| g.0 == *f));
            if let Some(f) = foreign
            {
                assert!(!l.release_frame_by_region(rec, f, pool_all));
            }
            assert!(!l.release_frame_by_region(rec, 1 << 40, pool_all));
            assert!(!l.release_frame_by_region(rec, NO_REGION_ID, pool_all));
        }
    }

    /// Walk the grant tree rooted at `t` in order into `out`, checking the AA
    /// invariants ([`crate::aa`]): a leaf is at level 1, a left child one level
    /// below its parent, a right child at its parent's level or one below, and
    /// a right grandchild below its grandparent. Returns the level of `t`, 0
    /// for none.
    fn walk_grant_tree(
        l: &Ledger<VecStore, VecWords>,
        t: NodeIdx,
        out: &mut Vec<(NodeIdx, GrantLink)>,
    ) -> u64
    {
        use crate::aa::AaNode;
        let Some((g, left, right)) = aa::read::<GrantLink, _>(&l.arena, t)
        else
        {
            assert_eq!(
                t, NODE_NULL,
                "the grant tree names slot {t}, which holds no link"
            );
            return 0;
        };
        let level = g.level();
        let left_level = walk_grant_tree(l, left, out);
        out.push((t, g));
        let right_level = walk_grant_tree(l, right, out);
        assert_eq!(left_level + 1, level, "link {t}: left child level");
        assert!(
            right_level == level || right_level + 1 == level,
            "link {t}: right child level"
        );
        if let Some((_, _, grand)) = aa::read::<GrantLink, _>(&l.arena, right)
            && let Some((gg, _, _)) = aa::read::<GrantLink, _>(&l.arena, grand)
        {
            assert!(gg.level() < level, "link {t}: right grandchild level");
        }
        level
    }

    /// Check the grant trees against the model after a step. For every live
    /// record: every grant on its frame list is found by its id, naming its
    /// slot, and no other id is; its grant tree is a valid AA tree in strictly
    /// rising region-id order holding exactly the links of its live and sealed
    /// grants (invariant (a)); a link is sealed exactly when its grant is on
    /// the runs of an object the record sealed, its frame the run's slot, and
    /// unsealed links name their frame on the list (invariant (b)); each
    /// object's runs are its grants in seal order. Across the arena, no link
    /// lies outside a live record's tree, and the pages the frames hold are
    /// the model's.
    fn check_grants(l: &Ledger<VecStore, VecWords>, model: &GrantModel)
    {
        let mut pages = 0;
        let mut tree_links = 0;
        for p in &model.procs
        {
            let r = l.record(p.rec).unwrap();
            assert_eq!(r.badge, p.badge);
            let mut on_list = Vec::new();
            let mut plain = 0;
            let mut cur = r.frame_head;
            while let Node::Frame(f) = l.arena.get(cur).node
            {
                if f.region_id == NO_REGION_ID
                {
                    plain += u64::from(f.page_count);
                }
                else
                {
                    assert_eq!(l.granted_frame(p.rec, f.region_id), Some((cur, f)));
                    on_list.push((f.region_id, u64::from(f.page_count), cur));
                }
                cur = l.arena.get(cur).next;
            }
            on_list.sort_unstable();
            let mut want = p.grants.clone();
            want.sort_unstable();
            assert_eq!(on_list.iter().map(|g| (g.0, g.1)).collect::<Vec<_>>(), want);
            assert_eq!(plain, p.plain_pages);
            pages += plain + want.iter().map(|g| g.1).sum::<u64>();
            // The slot of each sealed grant's frame, from the objects' runs.
            let mut sealed = Vec::new();
            for o in &p.sealed
            {
                let object_pages = l.object_pages(o.obj);
                assert_eq!(object_pages, o.grants.iter().map(|g| g.1).sum::<u64>());
                pages += object_pages;
                let mut runs = Vec::new();
                let mut cur = l.object(o.obj).unwrap().runs;
                while let Node::Frame(f) = l.arena.get(cur).node
                {
                    runs.push((f.region_id, u64::from(f.page_count)));
                    sealed.push((f.region_id, cur));
                    cur = l.arena.get(cur).next;
                }
                assert_eq!(runs, o.grants);
                for &(id, _) in &o.grants
                {
                    assert_eq!(l.granted_frame(p.rec, id), None);
                }
            }
            sealed.sort_unstable();
            let mut tree = Vec::new();
            walk_grant_tree(l, l.grant_root(&r), &mut tree);
            assert!(tree.windows(2).all(|w| w[0].1.region_id < w[1].1.region_id));
            let (unsealed_links, sealed_links): (Vec<_>, Vec<_>) =
                tree.iter().partition(|(_, g)| !g.sealed);
            assert_eq!(
                unsealed_links
                    .iter()
                    .map(|(_, g)| (g.region_id, g.frame))
                    .collect::<Vec<_>>(),
                on_list.iter().map(|g| (g.0, g.2)).collect::<Vec<_>>()
            );
            assert_eq!(
                sealed_links
                    .iter()
                    .map(|(_, g)| (g.region_id, g.frame))
                    .collect::<Vec<_>>(),
                sealed
            );
            tree_links += tree.len();
        }
        for o in &model.orphans
        {
            pages += l.object_pages(o.obj);
        }
        let links = (0..l.arena.pages() * crate::SLOTS_PER_PAGE)
            .filter(|&idx| matches!(l.arena.get(idx).node, Node::Grant(_)))
            .count();
        assert_eq!(
            links, tree_links,
            "a grant link outside every live record's tree"
        );
        assert_eq!(l.held_pages(), pages);
    }

    // The defect caught: a grant tree that drifts from the frame lists and
    // objects it indexes under some order of grants, releases, pops, seals,
    // undone seals (at once, or after the tree changed shape), caps updates,
    // retirements and deaths, whole or in batches, with the sealer dead or
    // dying before its objects retire: a lookup that finds a released, sealed
    // or foreign grant, misses a live one, or names a moved frame's old slot;
    // a link out of order or an unbalanced tree; a link leaked, stranded by a
    // freed record or freed twice; or pages lost or counted twice.
    #[test]
    fn the_grant_trees_follow_every_grant_through_a_random_history()
    {
        for seed in 1..=16u64
        {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut l = roomy_ledger(4000);
            for _ in 0..8
            {
                // SAFETY: VecStore grows on write.
                unsafe { l.arena.add_page() };
            }
            let procs = (1..=3)
                .map(|badge| ModelProcess::new(&mut l, badge))
                .collect();
            let mut model = GrantModel {
                procs,
                orphans: Vec::new(),
                next_badge: 100,
                next_key: 10_000,
                cap: 1,
            };
            for _ in 0..1500
            {
                let p = usize::try_from(rng.below(3)).unwrap();
                model.step(&mut l, &mut rng, p);
                check_grants(&l, &model);
            }
        }
    }

    #[test]
    fn the_dying_mark_leaves_the_region_id_sequence_and_the_no_lend_mark_as_they_are()
    {
        let ids = RegionIds::FIRST.advanced().unwrap().marked();
        let dying = ids.doomed();
        assert!(dying.dying() && dying.no_lend() && !ids.dying());
        assert_eq!(dying.next(), ids.next());
        let on = dying.advanced().unwrap();
        assert!(on.dying() && on.no_lend() && on.next() == ids.next() + 1);
        // The last id stays below both marks, so neither is ever an id.
        assert_eq!(RegionIds::SPENT.next(), (1 << 48) - 1);
        assert_eq!(RegionIds::SPENT.doomed().next(), RegionIds::SPENT.next());
        assert_eq!(RegionIds::SPENT.doomed().marked().advanced(), None);
        assert!(!RegionIds::SPENT.marked().dying());
    }

    #[test]
    fn the_zeroing_count_leaves_the_sequence_and_the_marks_as_they_are()
    {
        let ids = RegionIds::FIRST.advanced().unwrap().marked().doomed();
        assert_eq!(ids.zeroing(), 0);
        let one = ids.zero_begun().unwrap();
        assert_eq!(one.zeroing(), 1);
        assert!(one.dying() && one.no_lend() && one.next() == ids.next());
        let on = one.advanced().unwrap();
        assert_eq!((on.zeroing(), on.next()), (1, ids.next() + 1));
        assert_eq!(one.zero_ended(), ids);
        assert_eq!(ids.zero_ended(), ids);
        // A spent sequence keeps its count, and a full count its sequence;
        // neither reaches the other's bits or a mark.
        let spent = RegionIds::SPENT.zero_begun().unwrap();
        assert_eq!(spent.advanced(), None);
        assert_eq!(
            (spent.zeroing(), spent.next()),
            (1, RegionIds::SPENT.next())
        );
        let mut full = RegionIds::SPENT;
        for _ in 0..RegionIds::ZEROING_MAX
        {
            full = full.zero_begun().unwrap();
        }
        assert_eq!(RegionIds::ZEROING_MAX, (1 << 14) - 1);
        assert_eq!(full.zeroing(), RegionIds::ZEROING_MAX);
        assert_eq!(full.zero_begun(), None);
        assert_eq!(full.next(), RegionIds::SPENT.next());
        assert!(!full.dying() && !full.no_lend());
    }

    // The defect caught: a request naming a process whose teardown has begun,
    // or a node handle state it owns, that finds its record or the state
    // between two batches and acts on a record half torn down; a badge drawn
    // again while its record is left; or a continuation that tears down a
    // live record that took the badge since.
    #[test]
    fn a_dying_badge_and_its_states_are_found_by_no_lookup_but_the_teardown()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let own = l.attach_record_handle(rec, KEY_A).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let sub = l
            .create_sub_node(rec, parent, NO_MAX, KEY_B, Membership::Outside)
            .unwrap();
        for _ in 0..6
        {
            let (cap, pages, phys) = take(&mut l, 2, crate::Fit::Contiguous);
            l.push_grant(rec, cap, pages, phys, UNMAPPED, GrantCharge::Own)
                .unwrap();
        }
        assert_eq!(
            (l.find(1), l.find_handle(KEY_A), l.find_handle(KEY_B)),
            (Some(rec), Some(own), Some(sub))
        );
        assert_eq!(l.find_dying(1), None);
        assert_eq!(l.begin_teardown(rec), 0);
        // A second start changes nothing.
        let r = l.record(rec).unwrap();
        assert_eq!(l.begin_teardown(rec), 0);
        assert_eq!(l.record(rec), Some(r));
        let one = TeardownBudget {
            steps: 1,
            cost: u64::MAX,
        };
        let mut batches = 0;
        loop
        {
            // Every lookup a request makes by a badge: its caller's
            // (`find_front`, `find`), a badge a word names (`find`), a node
            // handle's (`find_handle`), and a new badge's draw (`key_in_use`).
            assert_eq!(l.find(1), None);
            assert_eq!(l.find_front(1), None);
            assert_eq!(l.find_handle(KEY_A), None);
            assert_eq!(l.find_handle(KEY_B), None);
            assert!(l.key_in_use(1));
            assert_eq!(l.find_dying(1), Some(rec));
            batches += 1;
            if l.teardown(1, one, |_| 1, pool_all, |_| {}) == Teardown::Gone
            {
                break;
            }
        }
        // Two states, six frames and the record, a step each.
        assert_eq!(batches, 9);
        assert_eq!(l.find_dying(1), None);
        assert!(!l.key_in_use(1) && !l.key_in_use(KEY_A) && !l.key_in_use(KEY_B));
        // The badge is free for a new record, which a late continuation of the
        // teardown leaves alone.
        let again = l.insert_process(1, NodeSpec::TOP).unwrap();
        assert_eq!(
            l.teardown(1, TeardownBudget::UNBOUNDED, |_| 1, pool_all, |_| {}),
            Teardown::Gone
        );
        assert_eq!(l.find(1), Some(again));
    }

    /// The badge of the process the teardown model tears down.
    const VICTIM: u64 = 1;

    /// The teardown model's quiescence check, a function of the run alone so
    /// that two ledgers built alike decide alike: about one run in five is
    /// still reachable and waits on the deferred list.
    fn model_quiescent(run: &FreeRun) -> bool
    {
        (run.phys_base / PAGE_SIZE) % 5 != 0
    }

    /// One world of the teardown model, built alike from a seed
    /// ([`teardown_world`]).
    struct TeardownWorld
    {
        l: Ledger<VecStore, VecWords>,
        /// The pool's pages ([`pool_pages`]).
        total: u64,
        victim: NodeIdx,
        others: Vec<NodeIdx>,
        /// The keys of the victim's handle states.
        keys: Vec<u64>,
        /// Each grant another process holds charged to a node of the
        /// victim's, as (holder, region id).
        held: Vec<(NodeIdx, u64)>,
        /// The handle states the others own, which the victim holds grants
        /// charged to and registered limits on.
        foreign: Vec<NodeIdx>,
        /// Every cap the world gave back: by the teardown's `release`, or by
        /// a release of a foreign state.
        released: Vec<u64>,
        /// Every donation-end send of the retire step, as (cap, bits).
        sends: Vec<(u64, u64)>,
    }

    /// A world for the teardown model: the victim, with handle states that
    /// two other processes hold grants charged to and register limits on;
    /// grants it holds charged to the others' states, with limits it
    /// registered on them; plain grants, some sealed into two objects; and
    /// regions committed and not, with chunks resident, compressed and never
    /// touched, some committed ones shrunk part of the way, as a client that
    /// stopped midway leaves them.
    #[expect(
        clippy::too_many_lines,
        reason = "one world of the model, built a kind of holding at a time"
    )]
    fn teardown_world(seed: u64) -> TeardownWorld
    {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut l = roomy_ledger(40_000);
        for _ in 0..96
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        let victim = l.insert_process(VICTIM, NodeSpec::TOP).unwrap();
        let others: Vec<NodeIdx> = [2, 3]
            .iter()
            .map(|&b| l.insert_process(b, NodeSpec::TOP).unwrap())
            .collect();
        for (bit, &o) in others.iter().enumerate()
        {
            l.set_donation_end(o, 50 + bit as u64, 1 << bit).unwrap();
        }
        l.set_donation_end(victim, 60, 8).unwrap();
        let parent = l.record(victim).unwrap().budget;
        let (mut keys, mut held) = (Vec::new(), Vec::new());
        for k in 0..=rng.below(4)
        {
            let key = (1 << 62) | (0x100 + k);
            let h = l
                .create_sub_node(victim, parent, NO_MAX, key, Membership::Outside)
                .unwrap();
            keys.push(key);
            let node = l.handle(h).unwrap().node;
            for _ in 0..rng.below(5)
            {
                let o = others[usize::try_from(rng.below(2)).unwrap()];
                let want = u32::try_from(1 + rng.below(3)).unwrap();
                let (cap, pages, phys) = take(&mut l, want, crate::Fit::Contiguous);
                let id = l
                    .push_grant(o, cap, pages, phys, UNMAPPED, GrantCharge::Full(node))
                    .unwrap();
                held.push((o, id));
            }
            if rng.below(2) == 0
            {
                assert_eq!(l.set_limit(h, others[0], 70 + k, 1), Ok(0));
            }
        }
        let mut foreign = Vec::new();
        for (i, &o) in others.iter().enumerate()
        {
            let p = l.record(o).unwrap().budget;
            let key = (1 << 62) | (0x200 + i as u64);
            let h = l
                .create_sub_node(o, p, NO_MAX, key, Membership::Outside)
                .unwrap();
            let node = l.handle(h).unwrap().node;
            let (cap, pages, phys) = take(&mut l, 2, crate::Fit::Contiguous);
            l.push_grant(victim, cap, pages, phys, UNMAPPED, GrantCharge::Full(node))
                .unwrap();
            assert_eq!(l.set_limit(h, victim, 80 + i as u64, 2), Ok(0));
            foreign.push(h);
        }
        let mut ids = Vec::new();
        for _ in 0..rng.below(40)
        {
            let want = u32::try_from(1 + rng.below(4)).unwrap();
            let (cap, pages, phys) = take(&mut l, want, crate::Fit::Contiguous);
            ids.push(
                l.push_grant(victim, cap, pages, phys, UNMAPPED, GrantCharge::Own)
                    .unwrap(),
            );
        }
        for _ in 0..2
        {
            if ids.len() > 3
            {
                let sealed: Vec<u64> = ids.drain(..3).collect();
                seal(&mut l, victim, &sealed).unwrap();
            }
        }
        for r in 0..=rng.below(3)
        {
            let base = BASE + r * 256 * CHUNK;
            let chunks = 1 + rng.below(64);
            let commit = if rng.below(2) == 0
            {
                Commit::Committed
            }
            else
            {
                Commit::Uncommitted
            };
            let reg = l
                .add_region(victim, region(base, chunks * CHUNK), commit)
                .unwrap();
            for c in 0..chunks
            {
                let va = base + c * CHUNK;
                if rng.below(3) == 0
                {
                    continue;
                }
                let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
                l.back_chunk(victim, reg, frame(cap, pages, phys, va))
                    .unwrap();
                if rng.below(3) == 0 && l.begin_evict(victim, reg, va, 0, None).is_ok()
                {
                    let store = [store_run(&mut l, 1 + u32::try_from(rng.below(3)).unwrap())];
                    l.finish_evict(victim, reg, va, 0, &store, pool_all)
                        .unwrap();
                }
            }
            if commit == Commit::Committed && chunks > 1 && rng.below(2) == 0
            {
                l.shrink_region(victim, reg, chunks / 2 * CHUNK, pool_all)
                    .unwrap();
            }
        }
        let total = pool_pages(&l);
        TeardownWorld {
            l,
            total,
            victim,
            others,
            keys,
            held,
            foreign,
            released: Vec::new(),
            sends: Vec::new(),
        }
    }

    /// The steps the teardown of `badge` has left: a step for each handle
    /// state or object it owns, each registration it made, each frame on its
    /// frame list, each sealed grant link, each leaf of each region's chunk table, or the region
    /// itself when it has none, and the record; `0` once no dying record has
    /// the badge.
    fn teardown_work(l: &Ledger<VecStore, VecWords>, badge: u64) -> u64
    {
        let Some(rec) = l.find_dying(badge)
        else
        {
            return 0;
        };
        let (r, caps) = (l.record(rec).unwrap(), l.caps(rec).unwrap());
        let mut n = 1;
        let mut cur = caps.handles;
        while let Node::Owned(_) = l.arena.get(cur).node
        {
            n += 1;
            cur = l.arena.get(cur).next;
        }
        cur = caps.limits;
        while let Some(reg) = l.limit_reg(cur)
        {
            n += 1;
            cur = reg.by_next;
        }
        cur = r.frame_head;
        while let Node::Frame(_) = l.arena.get(cur).node
        {
            n += 1;
            cur = l.arena.get(cur).next;
        }
        // A step for each sealed link left once the frames are back.
        let root = l.grant_root(&r);
        let mut link = crate::aa::first::<GrantLink, _>(&l.arena, root);
        while let Some(at) = link
        {
            n += u64::from(l.link(at).is_some_and(|g| g.sealed));
            link = crate::aa::after::<GrantLink, _>(&l.arena, root, at);
        }
        cur = l.first_region(rec).unwrap_or(NODE_NULL);
        while let Some(node) = l.region_node(cur)
        {
            let height = chunk::table_height(chunk_count(&node.region()));
            let (mut leaves, mut from) = (0, 0);
            while let Some((i, _)) = chunk::next_entry(&l.arena, node.table, height, from)
            {
                leaves += 1;
                from = i + 1;
            }
            n += u64::max(leaves, 1);
            cur = crate::aa::after::<RegionNode, _>(&l.arena, r.region_root, cur)
                .unwrap_or(NODE_NULL);
        }
        n
    }

    /// Check the state of a world whose victim is dying, between two batches:
    /// every page in one account, no lookup but the teardown's finding the
    /// victim or a state it owns, and each region left a valid region whose
    /// table holds no leaf past its length.
    fn check_dying(w: &mut TeardownWorld)
    {
        assert_eq!(pool_pages(&w.l), w.total);
        assert_eq!(w.l.find(VICTIM), None);
        assert_eq!(w.l.find_front(VICTIM), None);
        assert!(w.l.key_in_use(VICTIM));
        for &key in &w.keys
        {
            assert_eq!(w.l.find_handle(key), None);
        }
        let r = w.l.record(w.victim).unwrap();
        assert!(r.region_ids.dying());
        let mut cur = w.l.first_region(w.victim).unwrap_or(NODE_NULL);
        while let Some(node) = w.l.region_node(cur)
        {
            assert_eq!(node.region().len % PAGE_SIZE, 0);
            assert!(node.region().len > 0 || node.table == NODE_NULL);
            let height = chunk::table_height(chunk_count(&node.region()));
            let past = node.region().len.div_ceil(CHUNK);
            assert_eq!(
                chunk::next_entry(&w.l.arena, node.table, height, past),
                None
            );
            cur = crate::aa::after::<RegionNode, _>(&w.l.arena, r.region_root, cur)
                .unwrap_or(NODE_NULL);
        }
    }

    /// The work of the others that follows the victim's teardown in both
    /// ledgers: each holder releases its grants charged to the victim's
    /// nodes, each foreign state is released, and the retire step runs out.
    fn finish_world(w: &mut TeardownWorld)
    {
        for (holder, id) in std::mem::take(&mut w.held)
        {
            assert!(w.l.release_frame_by_region(holder, id, pool_all));
        }
        for h in std::mem::take(&mut w.foreign)
        {
            if let Some(cap) = w.l.drop_handle(h).filter(|&cap| cap != 0)
            {
                w.released.push(cap);
            }
        }
        let sends = &mut w.sends;
        let _ =
            w.l.retire_released(u64::MAX, |cap, bits| sends.push((cap, bits)));
        let _ = retire_waiting(&mut w.l, model_quiescent);
        assert!(!w.l.retire_due());
        assert_eq!(pool_pages(&w.l), w.total);
    }

    // The defect caught: a teardown in batches that takes more steps, or
    // spends more of its windows, than its budget; a batch boundary at which
    // a page is in no account or two, a dying record is found, or a region
    // is left with a leaf past its length; a dropped state whose holder is
    // told twice or not at all; or a history that ends with other pages,
    // charges, caps or slots than one whole teardown of the same world ends
    // with; or a batch that queues two memory objects, which the turn's
    // retire step would then retire in one turn. Between the batches the
    // others' grants come and go, the holders' part of the retire step runs
    // part of the way, and once the victim's states are dropped
    // their holders release their grants and the others release their own
    // states, as requests interleave with a teardown.
    #[test]
    fn a_teardown_in_bounded_batches_ends_as_one_whole_teardown_does()
    {
        for seed in 1..=40u64
        {
            let mut whole = teardown_world(seed);
            assert_eq!(whole.l.begin_teardown(whole.victim), 0);
            let released = &mut whole.released;
            while whole.l.teardown(
                VICTIM,
                TeardownBudget::UNBOUNDED,
                |_| 0,
                model_quiescent,
                |cap| released.push(cap),
            ) == Teardown::More
            {}
            finish_world(&mut whole);

            let mut w = teardown_world(seed);
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
            assert_eq!(w.l.begin_teardown(w.victim), 0);
            loop
            {
                check_dying(&mut w);
                let budget = TeardownBudget {
                    steps: 1 + rng.below(8),
                    cost: if rng.below(3) == 0
                    {
                        u64::MAX
                    }
                    else
                    {
                        1 + rng.below(40)
                    },
                };
                let before = teardown_work(&w.l, VICTIM);
                let waiting = w.l.waiting_objects().len();
                let (mut spent, mut late) = (0, 0);
                let released = &mut w.released;
                let out = w.l.teardown(
                    VICTIM,
                    budget,
                    |run| run.page_count,
                    |run| {
                        if spent >= budget.cost
                        {
                            late += 1;
                        }
                        spent += run.page_count;
                        model_quiescent(run)
                    },
                    |cap| released.push(cap),
                );
                let done = before - teardown_work(&w.l, VICTIM);
                assert!(done >= 1 && done <= budget.steps, "{done} of {budget:?}");
                // A batch ends at the step that queues an object, and the
                // turn's retire step retires the objects waiting whole.
                let queued = w.l.waiting_objects().len() - waiting;
                assert!(queued <= 1, "a batch queued {queued} objects");
                if queued == 1
                {
                    let _ =
                        w.l.retire_drained(TeardownBudget::UNBOUNDED, |_| 0, model_quiescent);
                }
                else if budget.cost == u64::MAX
                {
                    assert_eq!(done, budget.steps.min(before));
                }
                // Checks begun with the windows spent are the rest of one
                // chunk's runs, the step that spent the last made whole.
                assert!(late < crate::CHUNK_BYTES / PAGE_SIZE, "{late} late checks");
                if out == Teardown::Gone
                {
                    assert_eq!(before, done);
                    break;
                }
                interleave(&mut w, &mut rng);
            }
            assert_eq!(w.l.find_dying(VICTIM), None);
            assert!(!w.l.key_in_use(VICTIM));
            finish_world(&mut w);

            assert_eq!(w.l.pool.free_pages(), whole.l.pool.free_pages());
            assert_eq!(w.l.deferred.pages(), whole.l.deferred.pages());
            assert_eq!(w.l.held_pages(), whole.l.held_pages());
            assert_eq!(w.l.promised(), whole.l.promised());
            // The pool's runs split and merge otherwise under the other
            // grants of the batched history; no other slot differs.
            let (mut a, mut b) = (census(&w.l), census(&whole.l));
            let pool_and_free = |m: &mut std::collections::BTreeMap<String, u64>| {
                m.remove("Free").unwrap_or(0) + m.remove("Pooled").unwrap_or(0)
            };
            assert_eq!(pool_and_free(&mut a), pool_and_free(&mut b));
            assert_eq!(a, b, "seed {seed}");
            for (&a, &b) in w.others.iter().zip(&whole.others)
            {
                assert_eq!(w.l.counts(a), whole.l.counts(b));
            }
            for x in [&mut w.released, &mut whole.released]
            {
                x.sort_unstable();
            }
            assert_eq!(w.released, whole.released);
            for x in [&mut w.sends, &mut whole.sends]
            {
                x.sort_unstable();
            }
            assert_eq!(w.sends, whole.sends);
        }
    }

    /// The slots of the arena by what they hold.
    fn census(l: &Ledger<VecStore, VecWords>) -> std::collections::BTreeMap<String, u64>
    {
        let mut m = std::collections::BTreeMap::new();
        for idx in 0..l.arena.pages() * crate::SLOTS_PER_PAGE
        {
            let d = format!("{:?}", l.arena.get(idx).node);
            let kind = d.split(['(', ' ']).next().unwrap_or("").to_string();
            *m.entry(kind).or_insert(0) += 1;
        }
        m
    }

    /// One request of another process between two batches of the victim's
    /// teardown: a grant taken and released, a part of the retire step, or,
    /// once the victim's states are dropped, a holder's release of a grant
    /// charged to one of them or a release of a foreign state.
    fn interleave(w: &mut TeardownWorld, rng: &mut Rng)
    {
        let states_left = w.l.caps(w.victim).is_some_and(|c| c.handles != NODE_NULL);
        match rng.below(5)
        {
            0 =>
            {
                let o = w.others[usize::try_from(rng.below(2)).unwrap()];
                let (cap, pages, phys) = take(&mut w.l, 1, crate::Fit::Contiguous);
                let id =
                    w.l.push_grant(o, cap, pages, phys, UNMAPPED, GrantCharge::Own)
                        .unwrap();
                assert!(w.l.release_frame_by_region(o, id, pool_all));
            }
            1 =>
            {
                let sends = &mut w.sends;
                let _ =
                    w.l.retire_released(1 + rng.below(3), |cap, bits| sends.push((cap, bits)));
            }
            2 =>
            {
                let budget = TeardownBudget {
                    steps: 1 + rng.below(3),
                    cost: u64::MAX,
                };
                let _ = w.l.retire_drained(budget, |_| 1, model_quiescent);
            }
            3 if !states_left && !w.held.is_empty() =>
            {
                let (holder, id) = w.held.swap_remove(0);
                assert!(w.l.release_frame_by_region(holder, id, pool_all));
            }
            4 if !states_left && !w.foreign.is_empty() =>
            {
                let h = w.foreign.swap_remove(0);
                if let Some(cap) = w.l.drop_handle(h).filter(|&cap| cap != 0)
                {
                    w.released.push(cap);
                }
            }
            _ =>
            {}
        }
    }

    #[test]
    fn a_record_never_reissues_a_region_id()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let first = l
            .push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert!(l.release_frame_by_region(rec, first, pool_all));
        // The same run granted again is a new grant with a new id, so a stale
        // release of the first id leaves it in place.
        let second = l
            .push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert_ne!(first, second);
        assert!(!l.release_frame_by_region(rec, first, pool_all));
        assert!(l.release_frame_by_region(rec, second, pool_all));
    }

    #[test]
    fn the_no_lend_mark_leaves_the_region_id_sequence_as_it_is()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let first = l
            .push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert_eq!(l.mark_no_lend(rec, 0), Some(NoLendStep::Done));
        // A second mark finds it marked and its walk unlends nothing more.
        assert_eq!(l.mark_no_lend(rec, 0), Some(NoLendStep::Done));
        let second = l
            .push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert_eq!(second, first + 1);
        assert!(l.no_lend(rec));
        // The mark's bit is no id: a marked sequence advances as an unmarked
        // one and is spent where it is.
        let marked = RegionIds::FIRST.marked().advanced().unwrap();
        assert!(marked.no_lend() && marked.next() == 2);
        assert_eq!(RegionIds::SPENT.marked().next(), RegionIds::SPENT.next());
        assert_eq!(RegionIds::SPENT.marked().advanced(), None);
    }

    #[test]
    fn push_grant_refuses_a_spent_id_sequence_and_a_full_arena_unchanged()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let mut r = l.record(rec).unwrap();
        r.region_ids = RegionIds::SPENT;
        l.set_record(rec, r);
        assert_eq!(
            l.push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own),
            None
        );
        assert_eq!(l.record(rec), Some(r));
        r.region_ids = RegionIds::FIRST;
        l.set_record(rec, r);
        fill_arena(&mut l);
        assert_eq!(
            l.push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own),
            None
        );
        assert_eq!(l.record(rec), Some(r));
        assert_eq!(
            l.push_grant(NODE_NULL, 1, 1, 0x1000, UNMAPPED, GrantCharge::Own),
            None
        );
    }

    #[test]
    fn add_region_rejects_overlap_and_region_exact_needs_an_exact_match()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.add_region(rec, region(0x1000, 0x2000), Commit::Uncommitted)
            .unwrap();
        assert_eq!(
            l.add_region(rec, region(0x2000, 0x1000), Commit::Uncommitted),
            Err(RegionError::Overlap)
        );
        l.add_region(rec, region(0x3000, 0x1000), Commit::Uncommitted)
            .unwrap();
        let (reg, found) = l.region_for(rec, 0x3800).unwrap();
        assert_eq!(found.va_base, 0x3000);
        assert_eq!(l.region_exact(rec, 0x3000, 0x1000), Some(reg));
        assert!(l.region_exact(rec, 0x1000, 0x1000).is_none());
        assert!(l.remove_region(rec, reg, pool_all).is_some());
        assert!(l.remove_region(rec, reg, pool_all).is_none());
        assert!(l.region_for(rec, 0x3800).is_none());
        assert!(l.region_for(rec, 0x1000).is_some());
    }

    #[test]
    fn region_reads_the_region_a_slot_holds_and_nothing_from_another_slot()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(0x1000, 0x2000), Commit::Uncommitted)
            .unwrap();
        assert_eq!(l.region(reg), Some(region(0x1000, 0x2000)));
        assert_eq!(l.region(rec), None);
        assert!(l.remove_region(rec, reg, pool_all).is_some());
        assert_eq!(l.region(reg), None);
    }

    /// The base of the region [`backed_ledger`] registers.
    const BASE: u64 = 0x100_0000;
    const CHUNK: u64 = crate::CHUNK_BYTES;

    /// A ledger, the free slot count before its record was added, its record
    /// holding a grant and a region of 64 chunks at `BASE` (a table of three
    /// directory levels), and the region's slot. Chunk 0 is backed by two
    /// runs and chunk 63 in part by one.
    fn backed_ledger() -> (Ledger<VecStore, VecWords>, u64, NodeIdx, NodeIdx)
    {
        let mut l = ledger();
        // SAFETY: VecStore grows on write.
        unsafe { l.arena.add_page() };
        let free = l.arena.free_count();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.push_grant(rec, 9, 2, 0x9_0000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        l.add_region(rec, region(BASE, 64 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, BASE, 64 * CHUNK).unwrap();
        l.back_chunk(rec, reg, frame(1, 4, 0x1_0000, BASE)).unwrap();
        l.back_chunk(rec, reg, frame(2, 12, 0x2_0000, BASE + 4 * PAGE_SIZE))
            .unwrap();
        l.back_chunk(
            rec,
            reg,
            frame(3, 3, 0x3_0000, BASE + 63 * CHUNK + PAGE_SIZE),
        )
        .unwrap();
        (l, free, rec, reg)
    }

    #[test]
    fn back_chunk_marks_each_run_in_its_chunk_entry_only()
    {
        let (l, _, _, reg) = backed_ledger();
        let first = l.chunk_at(reg, BASE + 5 * PAGE_SIZE);
        assert_eq!(first.state(), ChunkState::Resident);
        assert_eq!(first.backed(), 0xFFFF);
        let last = l.chunk_at(reg, BASE + 63 * CHUNK);
        assert_eq!(last.backed(), 0b1110);
        // The span a fault on the last chunk backs stops at the run.
        assert_eq!(last.unbacked_span(0, 16), Some((0, 1)));
        assert_eq!(last.unbacked_span(9, 16), Some((4, 16)));
        assert_eq!(l.chunk_at(reg, BASE + 7 * CHUNK), ChunkEntry::UNBACKED);
        assert_eq!(l.chunk_at(NODE_NULL, BASE), ChunkEntry::UNBACKED);
        // The two runs of chunk 0 are on its run list, newest first.
        let head = l.arena.get(first.runs());
        assert!(matches!(head.node, Node::Frame(f) if f.cap_slot == 2));
        assert!(matches!(l.arena.get(head.next).node, Node::Frame(f) if f.cap_slot == 1));
        assert_eq!(l.arena.get(head.next).next, NODE_NULL);
    }

    /// A superpage-aligned base for the window tests, and the physical base of
    /// the aligned run their chunk runs come from.
    const SP_BASE: u64 = 0x400_0000;
    const SP_PHYS: u64 = 0x2000_0000;

    /// A ledger holding one process and an uncommitted region from one chunk
    /// below `SP_BASE` to one chunk past its window, and the process's and
    /// the region's slots.
    fn window_ledger() -> (Ledger<VecStore, VecWords>, NodeIdx, NodeIdx)
    {
        let mut l = ledger_with_arena_pages(2);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = (u64::from(SUPERPAGE_CHUNKS) + 2) * CHUNK;
        l.add_region(rec, region(SP_BASE - CHUNK, len), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, SP_BASE - CHUNK, len).unwrap();
        (l, rec, reg)
    }

    // A stream's further chunks continue across the edge of a superpage
    // window into the next one, so a region placed an odd number of chunks
    // off a superpage boundary opens its windows: the fault that opens the
    // next window takes its first chunk's part of the window's run.
    #[test]
    fn a_stream_continues_across_the_superpage_edge()
    {
        for commit in [Commit::Uncommitted, Commit::Committed]
        {
            let mut l = ledger_with_arena_pages(2);
            let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
            let len = 8 * CHUNK;
            let base = SP_BASE - 3 * CHUNK;
            l.add_region(rec, region(base, len), commit).unwrap();
            let reg = l.region_exact(rec, base, len).unwrap();
            // Chunks 0 and 1 backed whole: a fault on chunk 2 continues the
            // stream up over chunk 3, the first chunk of the window at
            // `SP_BASE`.
            l.back_chunk(rec, reg, frame(1, 16, 0x1_0000, base))
                .unwrap();
            l.back_chunk(rec, reg, frame(2, 16, 0x2_0000, base + CHUNK))
                .unwrap();
            let page = u64::from(DEMAND_CHUNK_PAGES);
            let span = l.demand_window(reg, base + 2 * CHUNK).unwrap();
            assert_eq!(span.further(2 * page).collect::<Vec<u64>>(), [3]);
            // Chunk 2 backed: a fault on chunk 3, at the window's first page,
            // takes chunk 4 too, inside its window.
            l.back_chunk(rec, reg, frame(3, 16, 0x3_0000, base + 2 * CHUNK))
                .unwrap();
            let span = l.demand_window(reg, SP_BASE).unwrap();
            assert_eq!(span.further(3 * page).collect::<Vec<u64>>(), [4]);
        }
    }

    #[test]
    fn only_an_aligned_window_whole_in_its_region_with_no_entry_is_clear()
    {
        let (mut l, rec, reg) = window_ledger();
        assert!(l.window_clear(reg, SP_BASE));
        assert!(!l.window_clear(reg, SP_BASE + CHUNK));
        assert!(!l.window_clear(reg, SP_BASE - SUPERPAGE_BYTES));
        assert!(!l.window_clear(reg, SP_BASE + SUPERPAGE_BYTES));
        assert!(!l.window_clear(NODE_NULL, SP_BASE));
        // An entry below the window leaves it clear; one in it does not.
        l.back_chunk(rec, reg, frame(1, 16, 0x1_0000, SP_BASE - CHUNK))
            .unwrap();
        assert!(l.window_clear(reg, SP_BASE));
        l.back_chunk(rec, reg, frame(2, 1, 0x2_0000, SP_BASE + 31 * CHUNK))
            .unwrap();
        assert!(!l.window_clear(reg, SP_BASE));
    }

    /// The aligned run of a superpage at `SP_PHYS` a window opens on.
    fn superpage_run() -> FreeRun
    {
        FreeRun {
            cap_slot: 100,
            page_count: u64::from(crate::SUPERPAGE_PAGES),
            phys_base: SP_PHYS,
        }
    }

    /// A split that hands out a fresh cap slot for each cut, counted in
    /// `cuts`.
    fn counting_split(cuts: &Cell<u64>) -> impl FnMut(u64, u64) -> Option<u64> + '_
    {
        move |_, _| {
            cuts.set(cuts.get() + 1);
            Some(1000 + cuts.get())
        }
    }

    /// A split that allows `allowed` cuts, counted in `cuts`, and refuses
    /// every one after them.
    fn limited_split<'a>(
        allowed: &'a Cell<u64>,
        cuts: &'a Cell<u64>,
    ) -> impl FnMut(u64, u64) -> Option<u64> + 'a
    {
        move |cap, offset| {
            if allowed.get() == 0
            {
                return None;
            }
            allowed.set(allowed.get() - 1);
            counting_split(cuts)(cap, offset)
        }
    }

    /// Pages of one chunk.
    const CP: u64 = DEMAND_CHUNK_PAGES as u64;

    /// The record of the window at `SP_BASE` of region `reg`, found from
    /// a reserved chunk, else from a frame record held on its run, as the
    /// ledger finds it: `None` when no chunk of it is reserved or held on its
    /// run.
    fn window_of(l: &Ledger<VecStore, VecWords>, reg: NodeIdx) -> Option<(NodeIdx, ReserveNode)>
    {
        (0..u64::from(SUPERPAGE_CHUNKS))
            .find_map(|i| {
                let entry = l.chunk_at(reg, SP_BASE + i * CHUNK);
                entry.reserved().or_else(|| {
                    match (entry.runs() != NODE_NULL).then(|| l.arena.get(entry.runs()).node)
                    {
                        Some(Node::Frame(f)) => f.window_record(),
                        _ => None,
                    }
                })
            })
            .and_then(|w| crate::pool::window_record(&l.arena, w).map(|r| (w, r)))
    }

    /// The run at the head of the run list of the window's chunk `k`.
    fn head_frame(l: &Ledger<VecStore, VecWords>, reg: NodeIdx, k: u64) -> FrameDesc
    {
        let at = l.chunk_at(reg, SP_BASE + k * CHUNK).runs();
        let Node::Frame(f) = l.arena.get(at).node
        else
        {
            panic!("chunk {k} records no run");
        };
        f
    }

    /// Check the superpage window at `SP_BASE` of region `reg` against the
    /// window state machine (`services/memmgr/docs/memory-pool.md` §
    /// Superpage windows): its record lives while a chunk of it is reserved
    /// or held on its run, its free chunks are its reserved ones exactly,
    /// each naming the record and its own index in the window, it counts the
    /// chunks held on its run exactly, each below its span and at its own
    /// offset, and it is on the pool's chain while a chunk is reserved; the
    /// pool's reserved pages are theirs; and the free pages are the pool's,
    /// the cached and the reserved ones.
    fn check_window(l: &Ledger<VecStore, VecWords>, reg: NodeIdx)
    {
        let mut mask = 0u32;
        let mut held = 0u32;
        let found = window_of(l, reg);
        for i in 0..u64::from(SUPERPAGE_CHUNKS)
        {
            let entry = l.chunk_at(reg, SP_BASE + i * CHUNK);
            assert_eq!(
                l.reserved_at(reg, SP_BASE + i * CHUNK),
                entry.reserved().is_some(),
                "chunk {i}"
            );
            if let Some(w) = entry.reserved()
            {
                assert_eq!(found.map(|(at, _)| at), Some(w), "chunk {i}");
                assert_eq!(u64::from(entry.window_chunk()), i);
                mask |= 1u32 << i;
            }
            else if entry.runs() != NODE_NULL
                && let Node::Frame(f) = l.arena.get(entry.runs()).node
                && let Some(w) = f.window_record()
            {
                assert_eq!(found.map(|(at, _)| at), Some(w), "chunk {i}");
                assert_eq!(window_chunk_of(&f), i);
                assert!(i < u64::from(found.unwrap().1.span), "chunk {i}");
                held |= 1u32 << i;
            }
        }
        let record = found.map(|(_, r)| r);
        assert_eq!(record.map_or(0, |r| r.free), mask);
        assert_eq!(record.map_or(0, |r| u32::from(r.held)), held.count_ones());
        assert_eq!(record.is_some_and(|r| r.chained), mask != 0);
        assert_eq!(l.pool.reserved_pages(), u64::from(mask.count_ones()) * CP);
        assert_eq!(
            l.pool.free_pages(),
            l.pool.pooled_pages() + l.pool.cached_pages() + l.pool.reserved_pages()
        );
    }

    /// Whether any chunk of the window at `SP_BASE` is reserved.
    fn any_reserved(l: &Ledger<VecStore, VecWords>, reg: NodeIdx) -> bool
    {
        (0..u64::from(SUPERPAGE_CHUNKS))
            .any(|i| l.chunk_at(reg, SP_BASE + i * CHUNK).state() == ChunkState::Reserved)
    }

    /// Open the window at `SP_BASE` for a fault on its chunk `k`, recording
    /// the part it returns on the chunk as the fault does.
    fn open_window(
        l: &mut Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        k: u64,
    ) -> FrameDesc
    {
        let f = l
            .reserve_window(reg, SP_BASE + k * CHUNK, superpage_run())
            .unwrap();
        l.back_chunk(rec, reg, f).unwrap();
        f
    }

    /// Take the reserved chunk `k`'s part of the window at `SP_BASE` with
    /// an exclusive hold, recording it on the chunk as the fault does.
    fn take_chunk(
        l: &mut Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        k: u64,
    ) -> FrameDesc
    {
        let f = l.take_reserved_chunk(reg, SP_BASE + k * CHUNK).unwrap();
        l.back_chunk(rec, reg, f).unwrap();
        f
    }

    /// Fill the window at `SP_BASE`: open it on chunk 0 and take every
    /// other chunk.
    fn fill_window(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, reg: NodeIdx)
    {
        open_window(l, rec, reg, 0);
        for k in 1..u64::from(SUPERPAGE_CHUNKS)
        {
            take_chunk(l, rec, reg, k);
        }
    }

    /// A shared fault on the chunk at `va`, superpage windows served.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared`]'s.
    unsafe fn shared_reserved(
        l: &Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        va: u64,
        slots: &mut SlotCache,
    ) -> Result<FrameDesc, Escalate>
    {
        // SAFETY: the caller's contract.
        unsafe {
            l.fault_shared_probed(rec, reg, va, NODE_NULL, slots, 0, None, Superpages::Served)
        }
    }

    // A region no window has opened in holds no reserved chunk, so its faults
    // read no chunk entry to learn whether theirs is; the region is marked
    // when its first window opens and stays marked through the node's writes
    // and once the window is filled.
    #[test]
    fn a_region_is_marked_windowed_when_its_first_window_opens()
    {
        let (mut l, rec, reg) = window_ledger();
        let windowed = |l: &Ledger<VecStore, VecWords>| l.region_node(reg).unwrap().windowed();
        assert!(!windowed(&l));
        assert!(!l.reserved_at(reg, SP_BASE + CHUNK));
        open_window(&mut l, rec, reg, 0);
        assert!(windowed(&l));
        assert!(!l.reserved_at(reg, SP_BASE));
        assert!(l.reserved_at(reg, SP_BASE + CHUNK + 3 * PAGE_SIZE));
        assert!(!l.reserved_at(reg, SP_BASE - CHUNK));
        let mut node = l.region_node(reg).unwrap();
        node.set_fault_score(3);
        l.arena.set_node(reg, Node::Region(node));
        assert!(windowed(&l));
        for k in 1..u64::from(SUPERPAGE_CHUNKS)
        {
            take_chunk(&mut l, rec, reg, k);
        }
        assert!(windowed(&l));
        assert!((0..u64::from(SUPERPAGE_CHUNKS)).all(|k| !l.reserved_at(reg, SP_BASE + k * CHUNK)));
        check_window(&l, reg);
    }

    // The defect caught: a fault in a region a window has opened in that
    // walks the region's chunk table again to learn whether its chunk is
    // reserved, though it read the chunk's entry in the same hold, so every
    // exclusive fault there paid a second descent of the table.
    #[test]
    fn a_chunk_entry_read_in_the_hold_says_whether_it_is_reserved_with_no_walk()
    {
        let mut l = Ledger::new(
            CountingStore::default(),
            VecWords::default(),
            VecWords::default(),
            refuse_merge,
        );
        for _ in 0..2
        {
            // SAFETY: the counting store's vector grows on write.
            unsafe { l.arena.add_page() };
        }
        // SAFETY: the test word store grows on write.
        unsafe { l.index.add_page(&mut l.arena) };
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = (u64::from(SUPERPAGE_CHUNKS) + 2) * CHUNK;
        l.add_region(rec, region(SP_BASE - CHUNK, len), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, SP_BASE - CHUNK, len).unwrap();
        let f = l.reserve_window(reg, SP_BASE, superpage_run()).unwrap();
        l.back_chunk(rec, reg, f).unwrap();
        let reads = |l: &Ledger<CountingStore, VecWords>| l.arena.store().reads.get();
        let last = SP_BASE + (u64::from(SUPERPAGE_CHUNKS) - 1) * CHUNK + PAGE_SIZE;
        for (va, reserved) in [
            (SP_BASE - CHUNK, false),
            (SP_BASE, false),
            (SP_BASE + CHUNK, true),
            (last, true),
        ]
        {
            let read = l.chunk_at(reg, va).reserved().is_some();
            let before = reads(&l);
            assert_eq!(l.reserved_as_read(reg, va, Some(read)), reserved, "{va:#x}");
            assert_eq!(reads(&l), before, "{va:#x}");
            // Read from the table, the answer is the same, at a walk's reads.
            assert_eq!(l.reserved_as_read(reg, va, None), reserved, "{va:#x}");
            assert!(reads(&l) > before, "{va:#x}");
        }
    }

    // Open: the window's run W is kept whole under its one cap, every chunk
    // but the faulting one reserved on the record. Take: each chunk's part is
    // a frame on W's cap at its offset, with no split.
    #[test]
    fn a_window_opens_on_one_run_and_each_take_is_its_part_at_its_offset()
    {
        let (mut l, rec, reg) = window_ledger();
        let free = l.pool.free_pages();
        let f = open_window(&mut l, rec, reg, 5);
        assert_eq!(
            (f.cap_slot, f.phys_base, f.page_count, f.va),
            (
                100,
                SP_PHYS + 5 * CHUNK,
                DEMAND_CHUNK_PAGES,
                SP_BASE + 5 * CHUNK
            )
        );
        assert!(f.in_window());
        assert_eq!(f.cap_offset(), 5 * CP);
        let (w, record) = window_of(&l, reg).unwrap();
        assert_eq!(
            (record.reg, record.first, record.cap_slot, record.phys_base),
            (reg, 1, 100, SP_PHYS)
        );
        assert_eq!(
            (record.free, record.span),
            (!(1u32 << 5), crate::SUPERPAGE_SPAN)
        );
        assert_eq!(l.pool.oldest_window(&l.arena).map(|(at, _)| at), Some(w));
        assert_eq!(l.pool.window_counts(), (1, 0));
        assert_eq!(l.pool.free_pages(), free + 31 * CP);
        check_window(&l, reg);

        // A take at any page of a reserved chunk.
        let g = l
            .take_reserved_chunk(reg, SP_BASE + 6 * CHUNK + 3 * PAGE_SIZE)
            .unwrap();
        assert_eq!(
            (g.cap_slot, g.phys_base, g.va, g.cap_offset()),
            (100, SP_PHYS + 6 * CHUNK, SP_BASE + 6 * CHUNK, 6 * CP)
        );
        l.back_chunk(rec, reg, g).unwrap();
        // A chunk not reserved, or outside the window, has no part to take.
        assert_eq!(l.take_reserved_chunk(reg, f.va), None);
        assert_eq!(l.take_reserved_chunk(reg, SP_BASE - CHUNK), None);
        assert_eq!(l.pool.reserved_pages(), 30 * CP);
        assert_eq!(head_frame(&l, reg, 6).cap_slot, 100);
        check_window(&l, reg);
    }

    // Fill: the take of the last reserved chunk counts the window filled and
    // takes its record off the chain, the record holding every chunk on W;
    // the window is then one translation.
    #[test]
    fn the_last_take_counts_the_window_filled_and_unchains_its_record()
    {
        let (mut l, rec, reg) = window_ledger();
        fill_window(&mut l, rec, reg);
        assert_eq!(l.pool.window_counts(), (1, 1));
        let (_, record) = window_of(&l, reg).unwrap();
        assert_eq!((record.free, u32::from(record.held)), (0, SUPERPAGE_CHUNKS));
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(l.pool.reserved_pages(), 0);
        assert!((0..32).all(|k| head_frame(&l, reg, k).cap_slot == 100));
        assert_eq!(l.window_promotable(reg, SP_BASE), Some(100));
        check_window(&l, reg);
    }

    // Two faults on reserved chunks of one window with the ledger lock held
    // shared each take their part with no split and one frame slot; with
    // windows unserved, the fault goes to an exclusive hold.
    #[test]
    fn shared_takes_in_one_window_take_their_parts_with_no_split()
    {
        let (mut l, rec, reg) = window_ledger();
        open_window(&mut l, rec, reg, 0);
        let mut slots = SlotCache::EMPTY;
        l.arena.fill_cache(&mut slots);
        let held = slots.len();
        // SAFETY: one thread, which owns the slot cache, reaches the ledger.
        let unserved = unsafe {
            l.fault_shared_probed(
                rec,
                reg,
                SP_BASE + 5 * CHUNK,
                NODE_NULL,
                &mut slots,
                0,
                None,
                Superpages::Unserved,
            )
        };
        assert!(matches!(unserved, Err(Escalate::Window)));
        assert_eq!(slots.len(), held);
        // SAFETY: as above.
        let first =
            unsafe { shared_reserved(&l, rec, reg, SP_BASE + 5 * CHUNK, &mut slots) }.unwrap();
        // SAFETY: as above.
        let second =
            unsafe { shared_reserved(&l, rec, reg, SP_BASE + 6 * CHUNK, &mut slots) }.unwrap();
        assert_eq!(
            (first.cap_slot, first.phys_base, first.cap_offset()),
            (100, SP_PHYS + 5 * CHUNK, 5 * CP)
        );
        assert_eq!(
            (second.cap_slot, second.phys_base, second.cap_offset()),
            (100, SP_PHYS + 6 * CHUNK, 6 * CP)
        );
        assert_eq!(held - slots.len(), 2);
        assert!(l.chunk_at(reg, first.va).pinned());
        assert_eq!(
            window_of(&l, reg).unwrap().1.free,
            !(1u32 | (1 << 5) | (1 << 6))
        );
        check_window(&l, reg);
        // SAFETY: as above.
        unsafe { l.unpin_shared(rec, reg, first.va) };
        // SAFETY: as above.
        unsafe { l.unpin_shared(rec, reg, second.va) };
        assert_eq!(l.chunk_at(reg, second.va).state(), ChunkState::Resident);
        assert_eq!(head_frame(&l, reg, 5), first);
        check_window(&l, reg);
    }

    // A shared take of a window's last reserved chunk counts the window
    // filled at once and leaves its record, reserving no chunk, on the chain
    // for the next exclusive hold's prune, which unlinks it; the record stays
    // for W.
    #[test]
    fn a_shared_last_take_leaves_the_record_to_the_next_prune()
    {
        let (mut l, rec, reg) = window_ledger();
        open_window(&mut l, rec, reg, 0);
        for k in 1..31
        {
            take_chunk(&mut l, rec, reg, k);
        }
        let (w, _) = window_of(&l, reg).unwrap();
        let mut slots = SlotCache::EMPTY;
        l.arena.fill_cache(&mut slots);
        // SAFETY: one thread, which owns the slot cache, reaches the ledger.
        let last =
            unsafe { shared_reserved(&l, rec, reg, SP_BASE + 31 * CHUNK, &mut slots) }.unwrap();
        assert_eq!(l.pool.window_counts(), (1, 1));
        assert_eq!(
            crate::pool::window_record(&l.arena, w).map(|r| r.free),
            Some(0)
        );
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(l.pool.chained_windows(), 1);
        assert_eq!(l.pool.reserved_pages(), 0);
        let free = l.arena.free_count();
        l.pool.prune_filled(&mut l.arena);
        let record = crate::pool::window_record(&l.arena, w).unwrap();
        assert!(!record.chained);
        assert_eq!(u32::from(record.held), SUPERPAGE_CHUNKS);
        assert_eq!(l.pool.chained_windows(), 0);
        assert_eq!(l.arena.free_count(), free);
        // SAFETY: as above.
        unsafe { l.unpin_shared(rec, reg, last.va) };
        check_window(&l, reg);
    }

    // Departure: a chunk leaving its window demotes it. W is cut from the
    // top at the edges of its held chunks, each moving to a cap of its own,
    // each run of reserved chunks between them going to the pool, and the
    // record is closed.
    #[test]
    fn a_departing_chunk_demotes_its_window()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        open_window(&mut l, rec, reg, 0);
        take_chunk(&mut l, rec, reg, 3);
        take_chunk(&mut l, rec, reg, 7);
        let cuts = Cell::new(0);
        let own = l
            .demote_chunk(reg, SP_BASE + 3 * CHUNK, counting_split(&cuts))
            .unwrap();
        assert!(!own.in_window());
        assert_eq!((own.phys_base, own.page_count), (SP_PHYS + 3 * CHUNK, 16));
        // Cuts at chunks 8, 7, 4, 3 and 1; chunk 0 keeps W's cap.
        assert_eq!(cuts.get(), 5);
        let caps: Vec<u64> = [0, 3, 7]
            .iter()
            .map(|&k| {
                let f = head_frame(&l, reg, k);
                assert!(!f.in_window(), "chunk {k}");
                assert_eq!(f.phys_base, SP_PHYS + k * CHUNK);
                f.cap_slot
            })
            .collect();
        assert_eq!(caps[0], 100);
        assert!(caps[1] != caps[2] && caps[1] > 1000 && caps[2] > 1000);
        assert!(window_of(&l, reg).is_none());
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(l.pool.pooled_pages(), pooled + 29 * CP);
        check_window(&l, reg);
        // A chunk on a cap of its own departs with no demotion.
        assert_eq!(
            l.demote_chunk(reg, SP_BASE + 7 * CHUNK, counting_split(&cuts)),
            Some(head_frame(&l, reg, 7))
        );
        assert_eq!(cuts.get(), 5);
    }

    // Departure racing a fill: a demotion is refused, changing nothing, while
    // another chunk held on W is pinned, its fill or map in flight on W's cap,
    // and allowed once it is unpinned. The departing chunk's own pin does not
    // hold it.
    #[test]
    fn a_demotion_waits_while_another_chunk_held_on_the_run_is_pinned()
    {
        for departing in [3, 0]
        {
            let (mut l, rec, reg) = window_ledger();
            let f = l.reserve_window(reg, SP_BASE, superpage_run()).unwrap();
            let mut slots = SlotCache::EMPTY;
            l.arena.fill_cache(&mut slots);
            l.back_chunk_pinned(rec, reg, f, &mut slots).unwrap();
            take_chunk(&mut l, rec, reg, 3);
            let cuts = Cell::new(0);
            let va = SP_BASE + departing * CHUNK;
            if departing == 3
            {
                let reserved = l.pool.reserved_pages();
                assert_eq!(l.demote_chunk(reg, va, counting_split(&cuts)), None);
                assert_eq!((cuts.get(), l.pool.reserved_pages()), (0, reserved));
                assert!(head_frame(&l, reg, 3).in_window());
                check_window(&l, reg);
                l.unpin_chunk(rec, reg, SP_BASE);
            }
            let own = l.demote_chunk(reg, va, counting_split(&cuts)).unwrap();
            assert!(!own.in_window(), "{departing}");
            assert!(window_of(&l, reg).is_none());
            check_window(&l, reg);
        }
    }

    // A refused split stops the demotion there: the chunks below it stay on
    // W, the record keeping the reserved ones and the chunks W still covers,
    // and a later demotion completes it.
    #[test]
    fn a_refused_split_stops_the_demotion_and_the_record_keeps_the_rest()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        open_window(&mut l, rec, reg, 0);
        take_chunk(&mut l, rec, reg, 3);
        take_chunk(&mut l, rec, reg, 7);
        let cuts = Cell::new(0);
        // Cuts at chunks 8 and 7; the one at 4 refused.
        let allowed = Cell::new(2);
        let own = l
            .demote_chunk(reg, SP_BASE + 7 * CHUNK, limited_split(&allowed, &cuts))
            .unwrap();
        assert!(!own.in_window());
        assert_eq!(cuts.get(), 2);
        let (_, record) = window_of(&l, reg).unwrap();
        assert_eq!((record.span, record.free), (7, 0b111_0110));
        assert!(head_frame(&l, reg, 0).in_window());
        assert!(head_frame(&l, reg, 3).in_window());
        assert_eq!(l.pool.pooled_pages(), pooled + 24 * CP);
        check_window(&l, reg);
        // A refusal above the departing chunk leaves it on W.
        assert_eq!(
            l.demote_chunk(reg, SP_BASE + 3 * CHUNK, limited_split(&allowed, &cuts)),
            None
        );
        assert_eq!(window_of(&l, reg).unwrap().1, record);
        // With its splits, the demotion completes.
        l.demote_chunk(reg, SP_BASE + 3 * CHUNK, counting_split(&cuts))
            .unwrap();
        assert_eq!(cuts.get(), 5);
        assert!(window_of(&l, reg).is_none());
        assert!(!head_frame(&l, reg, 0).in_window());
        assert_eq!(l.pool.pooled_pages(), pooled + 29 * CP);
        check_window(&l, reg);
    }

    // Undo: a fault that did not map its chunk gives the chunk back to its
    // window, reserved again on its record.
    #[test]
    fn an_undone_take_gives_the_chunk_back_to_its_window()
    {
        let (mut l, rec, reg) = window_ledger();
        open_window(&mut l, rec, reg, 0);
        let f = take_chunk(&mut l, rec, reg, 5);
        l.unback_chunk(rec, reg, f).unwrap();
        assert!(l.return_window_chunk(reg, &f));
        let entry = l.chunk_at(reg, f.va);
        assert_eq!(
            (entry.state(), entry.window_chunk()),
            (ChunkState::Reserved, 5)
        );
        assert_eq!(l.pool.reserved_pages(), 31 * CP);
        check_window(&l, reg);
        // A frame on a cap of its own, or a chunk with an entry, is not.
        let apart = frame(9, 16, 0x9_0000, SP_BASE + 9 * CHUNK);
        assert!(!l.return_window_chunk(reg, &apart));
        assert!(!l.return_window_chunk(reg, &f));
        check_window(&l, reg);
    }

    // Undo in a filled window: the chunk given back is reserved again on the
    // window's record, which goes back on the chain, and its take fills the
    // window again.
    #[test]
    fn an_undone_take_of_a_filled_window_reserves_the_chunk_again()
    {
        let (mut l, rec, reg) = window_ledger();
        fill_window(&mut l, rec, reg);
        let f = head_frame(&l, reg, 9);
        l.unback_chunk(rec, reg, f).unwrap();
        assert!(l.return_window_chunk(reg, &f));
        let (w, record) = window_of(&l, reg).unwrap();
        assert_eq!(
            (
                record.free,
                record.span,
                record.cap_slot,
                record.phys_base,
                record.first
            ),
            (1 << 9, crate::SUPERPAGE_SPAN, 100, SP_PHYS, 1)
        );
        assert_eq!(l.pool.oldest_window(&l.arena).map(|(at, _)| at), Some(w));
        check_window(&l, reg);
        take_chunk(&mut l, rec, reg, 9);
        assert_eq!(window_of(&l, reg).unwrap().1.free, 0);
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(l.pool.window_counts(), (1, 2));
        assert_eq!(l.window_promotable(reg, SP_BASE), Some(100));
        check_window(&l, reg);
    }

    // Retire: a discard, a cut or a teardown over whole windows returns each
    // one's run whole, with no split, its held chunks' charge released.
    #[test]
    fn a_retire_over_whole_windows_returns_each_run_whole()
    {
        for way in 0..3
        {
            let (mut l, rec, reg) = window_ledger();
            let pooled = l.pool.pooled_pages();
            let charged = charged_and_resident(&l, rec);
            open_window(&mut l, rec, reg, 0);
            take_chunk(&mut l, rec, reg, 3);
            take_chunk(&mut l, rec, reg, 7);
            let cuts = Cell::new(0);
            match way
            {
                0 =>
                {
                    l.discard_range(
                        rec,
                        SP_BASE,
                        SUPERPAGE_BYTES,
                        pool_all,
                        counting_split(&cuts),
                    )
                    .unwrap();
                    assert!(!any_reserved(&l, reg));
                    check_window(&l, reg);
                }
                1 => assert_eq!(
                    l.cut_region(rec, reg, CHUNK, pool_all, counting_split(&cuts)),
                    Ok(CHUNK)
                ),
                _ => assert!(l.remove_region(rec, reg, pool_all).is_some()),
            }
            assert_eq!(cuts.get(), 0, "{way}");
            assert_eq!(
                l.pool.pooled_pages(),
                pooled + u64::from(crate::SUPERPAGE_PAGES),
                "{way}"
            );
            assert_eq!(l.pool.reserved_pages(), 0);
            assert!(l.pool.oldest_window(&l.arena).is_none());
            // The teardown releases the region's own charge too.
            let left = if way == 2 { (0, 0) } else { charged };
            assert_eq!(charged_and_resident(&l, rec), left, "{way}");
        }
    }

    // Retire across an edge: a discard that ends inside a window demotes it
    // first, so the walk hands whole windows alone.
    #[test]
    fn a_discard_across_a_window_edge_demotes_the_window_first()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        open_window(&mut l, rec, reg, 0);
        take_chunk(&mut l, rec, reg, 3);
        take_chunk(&mut l, rec, reg, 12);
        let cuts = Cell::new(0);
        // From the window's chunk 10 to the region's end.
        l.discard_range(
            rec,
            SP_BASE + 10 * CHUNK,
            23 * CHUNK,
            pool_all,
            counting_split(&cuts),
        )
        .unwrap();
        // Cuts at chunks 13, 12, 4, 3 and 1.
        assert_eq!(cuts.get(), 5);
        assert!(window_of(&l, reg).is_none());
        assert!(!head_frame(&l, reg, 0).in_window());
        assert!(!head_frame(&l, reg, 3).in_window());
        assert_eq!(l.chunk_at(reg, SP_BASE + 12 * CHUNK), ChunkEntry::UNBACKED);
        // Every page of W but chunks 0 and 3 is in the pool.
        assert_eq!(l.pool.pooled_pages(), pooled + 30 * CP);
        check_window(&l, reg);
    }

    // A split refused at a window's edge leaves the walk to hand part of the
    // window: the parts of the chunks handed stay on W, the record naming the
    // chunks still reserved or held, and the window's demotion later gives
    // every part no chunk holds to the pool.
    #[test]
    fn a_refused_edge_split_leaves_the_parts_handed_on_the_run_until_its_demotion()
    {
        let (mut l, rec, reg) = window_ledger();
        open_window(&mut l, rec, reg, 0);
        take_chunk(&mut l, rec, reg, 3);
        take_chunk(&mut l, rec, reg, 12);
        let pooled = l.pool.pooled_pages();
        l.discard_range(rec, SP_BASE + 10 * CHUNK, 23 * CHUNK, pool_all, no_split)
            .unwrap();
        let (_, record) = window_of(&l, reg).unwrap();
        assert_eq!(
            (record.free, record.span),
            (0b11_1111_0110, crate::SUPERPAGE_SPAN)
        );
        assert_eq!(l.pool.pooled_pages(), pooled);
        assert_eq!(l.chunk_at(reg, SP_BASE + 12 * CHUNK), ChunkEntry::UNBACKED);
        check_window(&l, reg);
        let cuts = Cell::new(0);
        assert_eq!(l.release_windows(1, counting_split(&cuts)), 8 * CP);
        assert!(window_of(&l, reg).is_none());
        assert_eq!(l.pool.pooled_pages(), pooled + 30 * CP);
        check_window(&l, reg);
    }

    // A walk that hands the lower chunks of a filled window, its edge split
    // refused, gives no part of W to the pool while the chunks above hold
    // parts of it: W goes back only once nothing holds a part of it, and the
    // next demotion gives the parts handed to the pool.
    #[test]
    fn a_refused_edge_split_of_a_filled_window_pools_no_part_of_its_run_early()
    {
        let (mut l, rec, reg) = window_ledger();
        fill_window(&mut l, rec, reg);
        let pooled = l.pool.pooled_pages();
        // The chunk below the window and the window's chunks 0 to 9.
        l.discard_range(rec, SP_BASE - CHUNK, 11 * CHUNK, pool_all, no_split)
            .unwrap();
        assert_eq!(l.pool.pooled_pages(), pooled);
        assert!((10..32).all(|k| head_frame(&l, reg, k).in_window()));
        assert!((0..10).all(|k| l.chunk_at(reg, SP_BASE + k * CHUNK) == ChunkEntry::UNBACKED));
        let cuts = Cell::new(0);
        l.demote_chunk(reg, SP_BASE + 20 * CHUNK, counting_split(&cuts))
            .unwrap();
        // A cut at each of chunks 31 down to 10.
        assert_eq!(cuts.get(), 22);
        assert!((10..32).all(|k| !head_frame(&l, reg, k).in_window()));
        assert_eq!(l.pool.pooled_pages(), pooled + 10 * CP);
        check_window(&l, reg);
    }

    // A teardown after a refused edge split returns W whole: the parts of
    // the chunks the refused walk handed go back with it.
    #[test]
    fn a_teardown_after_a_refused_edge_split_returns_the_run_whole()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        open_window(&mut l, rec, reg, 0);
        take_chunk(&mut l, rec, reg, 3);
        take_chunk(&mut l, rec, reg, 12);
        l.discard_range(rec, SP_BASE + 10 * CHUNK, 23 * CHUNK, pool_all, no_split)
            .unwrap();
        assert!(l.remove_region(rec, reg, pool_all).is_some());
        assert_eq!(l.pool.reserved_pages(), 0);
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(
            l.pool.pooled_pages(),
            pooled + u64::from(crate::SUPERPAGE_PAGES)
        );
    }

    // An undone take whose chunk cannot be reserved again, a page of it
    // backed meanwhile, leaves its part on W to no owner, and the window's
    // retirement returns W whole with it.
    #[test]
    fn an_undo_that_cannot_reserve_its_chunk_again_leaves_its_part_on_the_run()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        open_window(&mut l, rec, reg, 0);
        let f = take_chunk(&mut l, rec, reg, 5);
        l.unback_chunk(rec, reg, f).unwrap();
        l.back_chunk(rec, reg, frame(9, 1, 0x9_0000, f.va)).unwrap();
        assert!(!l.return_window_chunk(reg, &f));
        assert_eq!(l.pool.reserved_pages(), 30 * CP);
        check_window(&l, reg);
        assert!(l.remove_region(rec, reg, pool_all).is_some());
        assert_eq!(l.pool.reserved_pages(), 0);
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(
            l.pool.pooled_pages(),
            pooled + u64::from(crate::SUPERPAGE_PAGES) + 1
        );
    }

    // A filled window whose top chunks a walk handed, the split at their
    // edge refused, keeps W's whole span: its demotion pools the parts handed
    // as one run, cut at their edge, and each chunk held gets a cap of its
    // own of its own 16 pages.
    #[test]
    fn a_demotion_after_a_refused_edge_split_pools_the_parts_above_its_held_chunks()
    {
        let (mut l, rec, reg) = window_ledger();
        fill_window(&mut l, rec, reg);
        l.discard_range(rec, SP_BASE + 20 * CHUNK, 13 * CHUNK, pool_all, no_split)
            .unwrap();
        let pooled = l.pool.pooled_pages();
        let cuts = Cell::new(0);
        l.demote_chunk(reg, SP_BASE + 5 * CHUNK, counting_split(&cuts))
            .unwrap();
        // A cut at chunk 20 for the parts handed, then one at each of chunks
        // 19 down to 1.
        assert_eq!(cuts.get(), 20);
        assert_eq!(l.pool.pooled_pages(), pooled + 12 * CP);
        for k in 0..20
        {
            let g = head_frame(&l, reg, k);
            assert!(!g.in_window(), "chunk {k}");
            assert_eq!(
                (g.phys_base, g.page_count),
                (SP_PHYS + k * CHUNK, DEMAND_CHUNK_PAGES),
                "chunk {k}"
            );
        }
        assert!(window_of(&l, reg).is_none());
        check_window(&l, reg);
    }

    // A release of windows passes over one it cannot release, a chunk held
    // on its run pinned, to the next, the one passed over going to the
    // chain's end.
    #[test]
    fn a_release_passes_over_a_window_it_cannot_release()
    {
        let mut l = ledger_with_arena_pages(2);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = 2 * SUPERPAGE_BYTES;
        l.add_region(rec, region(SP_BASE, len), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, SP_BASE, len).unwrap();
        let f = l.reserve_window(reg, SP_BASE, superpage_run()).unwrap();
        let mut slots = SlotCache::EMPTY;
        l.arena.fill_cache(&mut slots);
        l.back_chunk_pinned(rec, reg, f, &mut slots).unwrap();
        take_chunk(&mut l, rec, reg, 3);
        let next = FreeRun {
            cap_slot: 101,
            phys_base: SP_PHYS + SUPERPAGE_BYTES,
            ..superpage_run()
        };
        let g = l
            .reserve_window(reg, SP_BASE + SUPERPAGE_BYTES, next)
            .unwrap();
        l.back_chunk(rec, reg, g).unwrap();
        let pooled = l.pool.pooled_pages();
        let cuts = Cell::new(0);
        assert_eq!(l.release_windows(1, counting_split(&cuts)), 31 * CP);
        assert_eq!(l.pool.pooled_pages(), pooled + 31 * CP);
        assert_eq!(window_of(&l, reg).unwrap().1.free.count_ones(), 30);
        assert!((1..32).all(|k| {
            l.chunk_at(reg, SP_BASE + SUPERPAGE_BYTES + k * CHUNK)
                .reserved()
                .is_none()
        }));
        assert_eq!(
            l.pool.oldest_window(&l.arena).map(|(w, _)| w),
            window_of(&l, reg).map(|(w, _)| w)
        );
    }

    // A release passes over a window while a fault holds the part of W of a
    // chunk it has taken and not yet recorded, which the table does not show:
    // the record counts it held.
    #[test]
    fn a_release_passes_over_a_window_with_a_take_in_flight()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        let cuts = Cell::new(0);
        let f = l.reserve_window(reg, SP_BASE, superpage_run()).unwrap();
        assert_eq!(l.release_windows(1, counting_split(&cuts)), 0);
        assert_eq!(l.pool.pooled_pages(), pooled);
        l.back_chunk(rec, reg, f).unwrap();
        let g = l.take_reserved_chunk(reg, SP_BASE + 5 * CHUNK).unwrap();
        assert_eq!(l.release_windows(1, counting_split(&cuts)), 0);
        assert_eq!((cuts.get(), l.pool.pooled_pages()), (0, pooled));
        l.back_chunk(rec, reg, g).unwrap();
        check_window(&l, reg);
        // Recorded, the window releases.
        assert_eq!(l.release_windows(1, counting_split(&cuts)), 30 * CP);
        assert_eq!(l.pool.pooled_pages(), pooled + 30 * CP);
        check_window(&l, reg);
    }

    // A teardown's cut in steps stops only between windows, so it retires a
    // window whole whatever its budget.
    #[test]
    fn a_dying_region_cut_in_steps_stops_only_between_windows()
    {
        let (mut l, rec, reg) = window_ledger();
        let pooled = l.pool.pooled_pages();
        open_window(&mut l, rec, reg, 0);
        take_chunk(&mut l, rec, reg, 3);
        take_chunk(&mut l, rec, reg, 7);
        let mut steps = 3;
        let mut quiescent = pool_all;
        l.cut_dying_region(rec, reg, &mut steps, &Cell::new(u64::MAX), &mut quiescent);
        assert!(!any_reserved(&l, reg));
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(l.pool.reserved_pages(), 0);
        assert_eq!(
            l.pool.pooled_pages(),
            pooled + u64::from(crate::SUPERPAGE_PAGES)
        );
    }

    #[test]
    fn a_region_off_a_chunk_boundary_opens_no_window()
    {
        let mut l = ledger_with_arena_pages(2);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let base = SP_BASE - CHUNK + PAGE_SIZE;
        let len = (u64::from(SUPERPAGE_CHUNKS) + 2) * CHUNK;
        l.add_region(rec, region(base, len), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, base, len).unwrap();
        assert!(!l.window_clear(reg, SP_BASE));
        // The fault at the window's first page lies in chunk 0, which starts
        // a page past the chunk boundary below the window: its span keeps
        // the chunk's pages below the window.
        let span = l.demand_window(reg, SP_BASE).unwrap();
        assert_eq!(span.first, 0);
        assert!(span.pages >= DEMAND_CHUNK_PAGES);
    }

    #[test]
    fn a_window_needs_its_slots_free_or_opens_nothing()
    {
        // An arena with fewer free slots than the window takes opens no
        // window: the run goes back to the pool whole.
        let (mut l, _, reg) = window_ledger();
        let free = l.pool.free_pages();
        while l.arena.free_count() > 1
        {
            l.arena.alloc(Node::Free, NODE_NULL).unwrap();
        }
        assert!(l.window_slots(reg, SP_BASE) > 1);
        assert_eq!(l.reserve_window(reg, SP_BASE, superpage_run()), None);
        assert!(l.pool.oldest_window(&l.arena).is_none());
        assert_eq!(l.pool.reserved_pages(), 0);
        assert_eq!(
            l.pool.pooled_pages(),
            free + u64::from(crate::SUPERPAGE_PAGES)
        );
        assert!(!any_reserved(&l, reg));
    }

    #[test]
    fn a_draw_the_pool_meets_only_with_reservations_released_is_met_for_each_fit()
    {
        for fit in [Fit::Contiguous, Fit::BestEffort, Fit::UpTo]
        {
            let (mut l, rec, reg) = window_ledger();
            open_window(&mut l, rec, reg, 0);
            // The pool holds nothing but the reserved chunks: the admission
            // reads them as selectable.
            assert_eq!(l.pool.pooled_pages(), 0);
            assert_eq!(l.pool.selectable_pages(), 31 * CP);
            let picks = Cell::new(0);
            let cuts = Cell::new(0);
            let grant = l
                .select_releasing(
                    1,
                    |l| l.pool.select(&mut l.arena, 16, fit, counting_split(&picks)),
                    |_| (),
                    counting_split(&cuts),
                )
                .unwrap();
            let pages: u32 = grant.entries[..grant.count].iter().map(|e| e.1).sum();
            assert_eq!(pages, 16, "{fit:?}");
            assert_eq!(cuts.get(), 1);
            assert_eq!(l.pool.reserved_pages(), 0);
            assert_eq!(l.pool.free_pages(), 30 * CP);
            // Every chunk but the one held is unbacked again.
            for i in 1..u64::from(SUPERPAGE_CHUNKS)
            {
                assert_eq!(
                    l.chunk_at(reg, SP_BASE + i * CHUNK).state(),
                    ChunkState::Unbacked
                );
            }
            assert!(!head_frame(&l, reg, 0).in_window());
        }
        // With no reservation, a short selection reports short.
        let (mut l, _, _) = window_ledger();
        assert!(
            l.select_releasing(
                1,
                |l| l
                    .pool
                    .select(&mut l.arena, 16, Fit::Contiguous, |_, _| Some(1)),
                |_| (),
                no_split
            )
            .is_none()
        );
    }

    /// A ledger holding one process and an uncommitted region of `windows`
    /// superpage windows from `SP_BASE`, and the process's and the region's
    /// slots.
    fn windows_ledger(windows: u64) -> (Ledger<VecStore, VecWords>, NodeIdx, NodeIdx)
    {
        let mut l = ledger_with_arena_pages(1024);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = windows * SUPERPAGE_BYTES;
        l.add_region(rec, region(SP_BASE, len), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, SP_BASE, len).unwrap();
        (l, rec, reg)
    }

    /// The virtual address of chunk `k` of window `i` of a
    /// [`windows_ledger`] region.
    fn nth_chunk(i: u64, k: u64) -> u64
    {
        SP_BASE + i * SUPERPAGE_BYTES + k * CHUNK
    }

    /// Open window `i` of a [`windows_ledger`] region on
    /// the physical superpage `i` above `SP_PHYS`, for a fault on its chunk
    /// 0, recording the part it returns as the fault does; `None` when the
    /// open is refused.
    fn open_nth(
        l: &mut Ledger<VecStore, VecWords>,
        (rec, reg): (NodeIdx, NodeIdx),
        i: u64,
    ) -> Option<FrameDesc>
    {
        let run = FreeRun {
            cap_slot: 100 + i,
            page_count: u64::from(crate::SUPERPAGE_PAGES),
            phys_base: SP_PHYS + i * SUPERPAGE_BYTES,
        };
        let f = l.reserve_window(reg, nth_chunk(i, 0), run)?;
        l.back_chunk(rec, reg, f).unwrap();
        Some(f)
    }

    /// Open `RESERVING_WINDOWS_MAX` windows of a [`windows_ledger`] region,
    /// each with room made first ([`Ledger::window_room`]), which needs no
    /// release below the bound.
    fn open_to_the_bound(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, reg: NodeIdx)
    {
        for i in 0..RESERVING_WINDOWS_MAX
        {
            assert!(l.window_room(no_split), "window {i}");
            open_nth(l, (rec, reg), i).unwrap();
        }
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX);
    }

    // Defect caught: windows opened without bound, each holding its reserved
    // chunks on the chain, so a release pass over them held the ledger lock
    // for time no bound names, and a window its own thread never took again
    // kept its 31 chunks reserved at NORMAL for good.
    #[test]
    fn a_window_past_the_bound_releases_the_oldest_first()
    {
        let (mut l, rec, reg) = windows_ledger(RESERVING_WINDOWS_MAX + 1);
        open_to_the_bound(&mut l, rec, reg);
        assert_eq!(
            l.pool.reserved_pages(),
            RESERVING_WINDOWS_MAX * (u64::from(SUPERPAGE_CHUNKS) - 1) * CP
        );
        // At the bound no window opens until room is made.
        let next = RESERVING_WINDOWS_MAX;
        assert!(open_nth(&mut l, (rec, reg), next).is_none());
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX);
        // Room is made by releasing the oldest window, never taken past its
        // first chunk: one split cuts its reserved chunks off chunk 0's part.
        let cuts = Cell::new(0);
        let pooled = l.pool.pooled_pages();
        assert!(l.window_room(counting_split(&cuts)));
        assert_eq!(cuts.get(), 1);
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX - 1);
        assert_eq!(
            l.pool.pooled_pages(),
            pooled + (u64::from(SUPERPAGE_CHUNKS) - 1) * CP
        );
        for k in 1..u64::from(SUPERPAGE_CHUNKS)
        {
            assert_eq!(
                l.chunk_at(reg, nth_chunk(0, k)).state(),
                ChunkState::Unbacked
            );
        }
        // The next window opens, the chain at its bound again.
        open_nth(&mut l, (rec, reg), next).unwrap();
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX);
        assert_eq!(
            l.chunk_at(reg, nth_chunk(next, 1)).state(),
            ChunkState::Reserved
        );
    }

    // With no window on the chain releasable, every split refused, room is
    // not made and no window opens: each window is tried once.
    #[test]
    fn with_no_window_releasable_none_opens_past_the_bound()
    {
        let (mut l, rec, reg) = windows_ledger(RESERVING_WINDOWS_MAX + 1);
        open_to_the_bound(&mut l, rec, reg);
        let reserved = l.pool.reserved_pages();
        let tries = Cell::new(0u64);
        let refuse = |_, _| {
            tries.set(tries.get() + 1);
            None
        };
        assert!(!l.window_room(refuse));
        assert_eq!(tries.get(), RESERVING_WINDOWS_MAX);
        assert!(open_nth(&mut l, (rec, reg), RESERVING_WINDOWS_MAX).is_none());
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX);
        assert_eq!(l.pool.reserved_pages(), reserved);
    }

    // Defect caught: a short selection that released windows a batch at a
    // time without bound, each refused one looked at again. Its one pass
    // looks at each window once; a window whose held chunks alternate with
    // its reserved ones, the costliest to release, takes
    // `SUPERPAGE_CHUNKS - 1` splits and `SUPERPAGE_CHUNKS / 2` pool
    // inserts, the counts `RESERVING_WINDOWS_MAX`'s hold budget assumes.
    #[test]
    fn a_short_selection_releases_every_window_in_one_pass()
    {
        let (mut l, rec, reg) = windows_ledger(RESERVING_WINDOWS_MAX);
        open_to_the_bound(&mut l, rec, reg);
        // Every window holds its even chunks and reserves its odd ones.
        for i in 0..RESERVING_WINDOWS_MAX
        {
            for k in (2..u64::from(SUPERPAGE_CHUNKS)).step_by(2)
            {
                let f = l.take_reserved_chunk(reg, nth_chunk(i, k)).unwrap();
                l.back_chunk(rec, reg, f).unwrap();
            }
        }
        let half = u64::from(SUPERPAGE_CHUNKS) / 2;
        assert_eq!(l.pool.reserved_pages(), RESERVING_WINDOWS_MAX * half * CP);
        // A selection met only once every reservation is released.
        let runs = l.pool.run_count();
        let cuts = Cell::new(0);
        let picks = Cell::new(0u64);
        let met = l.select_releasing(
            8,
            |l| {
                picks.set(picks.get() + 1);
                if l.pool.reserved_pages() == 0
                {
                    Ok(())
                }
                else
                {
                    Err(())
                }
            },
            |_| (),
            counting_split(&cuts),
        );
        assert_eq!(met, Some(()));
        assert_eq!(picks.get(), RESERVING_WINDOWS_MAX / 8);
        assert_eq!(
            cuts.get(),
            RESERVING_WINDOWS_MAX * (u64::from(SUPERPAGE_CHUNKS) - 1)
        );
        assert_eq!(l.pool.run_count() - runs, RESERVING_WINDOWS_MAX * half);
        assert_eq!(l.pool.chained_windows(), 0);
        // A pass with every split refused looks at each window once and
        // reports short.
        let (mut l, rec, reg) = windows_ledger(RESERVING_WINDOWS_MAX);
        open_to_the_bound(&mut l, rec, reg);
        let tries = Cell::new(0u64);
        let refused = l.select_releasing(
            8,
            |_| Err::<(), ()>(()),
            |_| (),
            |_, _| {
                tries.set(tries.get() + 1);
                None
            },
        );
        assert_eq!(refused, None);
        assert_eq!(tries.get(), RESERVING_WINDOWS_MAX);
    }

    // Defect caught: a pass that ran on past the splits its caller's `CSpace`
    // had room for, each later one refused, so windows kept their reservations
    // and a selection failed that the pool could meet. The splits of one batch
    // are all the caller holds; restocked before each batch, none is refused.
    #[test]
    fn a_pass_restocked_before_each_batch_has_no_split_refused()
    {
        let batch = 8;
        let held = batch * (u64::from(SUPERPAGE_CHUNKS) - 1);
        for restocked in [true, false]
        {
            let (mut l, rec, reg) = windows_ledger(RESERVING_WINDOWS_MAX);
            open_to_the_bound(&mut l, rec, reg);
            for i in 0..RESERVING_WINDOWS_MAX
            {
                for k in (2..u64::from(SUPERPAGE_CHUNKS)).step_by(2)
                {
                    let f = l.take_reserved_chunk(reg, nth_chunk(i, k)).unwrap();
                    l.back_chunk(rec, reg, f).unwrap();
                }
            }
            let left = Cell::new(held);
            let refused = Cell::new(false);
            let cuts = Cell::new(0);
            let met = l.select_releasing(
                8,
                |l| {
                    if l.pool.reserved_pages() == 0
                    {
                        Ok(())
                    }
                    else
                    {
                        Err(())
                    }
                },
                |_| {
                    if restocked
                    {
                        left.set(held);
                    }
                },
                |cap, offset| {
                    let Some(now) = left.get().checked_sub(1)
                    else
                    {
                        refused.set(true);
                        return None;
                    };
                    left.set(now);
                    counting_split(&cuts)(cap, offset)
                },
            );
            assert_eq!(met.is_some(), restocked);
            assert_eq!(refused.get(), !restocked);
            assert_eq!(l.pool.reserved_pages() == 0, restocked);
        }
    }

    /// Window cuts that split as [`counting_split`] does and whose arena map
    /// succeeds when `map` is set, as memmgr's does while its arena zones have
    /// room; each map tried is counted in `tried`.
    struct CarvingCuts<'a>
    {
        cuts: &'a Cell<u64>,
        tried: &'a Cell<u64>,
        map: bool,
    }

    // SAFETY: the test slot store grows on write, so it accepts every index
    // of a page the arena carves after a map that succeeds.
    unsafe impl WindowCuts<VecStore> for CarvingCuts<'_>
    {
        fn split(&mut self, cap: u64, offset: u64) -> Option<u64>
        {
            counting_split(self.cuts)(cap, offset)
        }

        fn map_arena_page(&mut self, _arena: &crate::arena::Arena<VecStore>, _cap: u64) -> bool
        {
            self.tried.set(self.tried.get() + 1);
            self.map
        }
    }

    /// A ledger whose window 0 of a [`windows_ledger`] region holds its even
    /// chunks and reserves its odd ones, the most parts a release files, and
    /// whose arena has no free slot outside a reserve of one.
    fn alternating_window_in_a_full_arena() -> (Ledger<VecStore, VecWords>, NodeIdx)
    {
        let (mut l, rec, reg) = windows_ledger(1);
        open_nth(&mut l, (rec, reg), 0).unwrap();
        for k in (2..u64::from(SUPERPAGE_CHUNKS)).step_by(2)
        {
            let f = l.take_reserved_chunk(reg, nth_chunk(0, k)).unwrap();
            l.back_chunk(rec, reg, f).unwrap();
        }
        l.arena.set_reserve(1);
        while l.arena.alloc(Node::Free, NODE_NULL).is_some()
        {}
        (l, reg)
    }

    // Defect caught: a window's release dropped each part of its run that no
    // slot could file, its pages leaving the pool for good. With the arena
    // full, the first such part's own first page becomes the arena's next
    // page, and every other page of the reserved chunks is counted free.
    #[test]
    fn a_release_into_a_full_arena_carves_a_page_of_its_own()
    {
        let (mut l, _) = alternating_window_in_a_full_arena();
        let half = u64::from(SUPERPAGE_CHUNKS) / 2;
        let (free, pooled, pages) = (l.pool.free_pages(), l.pool.pooled_pages(), l.arena.pages());
        let (cuts, tried) = (Cell::new(0), Cell::new(0));
        let carving = CarvingCuts {
            cuts: &cuts,
            tried: &tried,
            map: true,
        };
        assert_eq!(l.release_windows(1, carving), half * CP);
        assert_eq!(tried.get(), 1);
        assert_eq!(l.arena.pages(), pages + 1);
        assert_eq!(l.pool.pooled_pages(), pooled + half * CP - 1);
        assert_eq!(l.pool.free_pages(), free - 1);
        assert_eq!(l.pool.stranded_pages(), 0);
    }

    // An eviction's demotion of a window, a chunk of it leaving
    // ([`Ledger::demote_chunk`]), files its parts as a release does: into a
    // full arena, the first part's own first page becomes the arena's.
    #[test]
    fn a_demotion_into_a_full_arena_carves_a_page_of_its_own()
    {
        let (mut l, reg) = alternating_window_in_a_full_arena();
        let half = u64::from(SUPERPAGE_CHUNKS) / 2;
        let (free, pooled) = (l.pool.free_pages(), l.pool.pooled_pages());
        let (cuts, tried) = (Cell::new(0), Cell::new(0));
        let carving = CarvingCuts {
            cuts: &cuts,
            tried: &tried,
            map: true,
        };
        let f = l.demote_chunk(reg, nth_chunk(0, 0), carving).unwrap();
        assert!(!f.in_window());
        assert_eq!(tried.get(), 1);
        assert_eq!(l.pool.pooled_pages(), pooled + half * CP - 1);
        assert_eq!(l.pool.free_pages(), free - 1);
        assert_eq!(l.pool.stranded_pages(), 0);
    }

    // A release into a full arena whose carve fails files a part through the
    // arena's reserve, the rest before the head; with the reserve spent, a
    // part that merges with no neighbour is counted stranded, so every page
    // of the reserved chunks is counted free or stranded.
    #[test]
    fn a_failed_carve_files_through_the_reserve_and_counts_what_it_strands()
    {
        let (mut l, _) = alternating_window_in_a_full_arena();
        let half = u64::from(SUPERPAGE_CHUNKS) / 2;
        let (free, pooled) = (l.pool.free_pages(), l.pool.pooled_pages());
        let (cuts, tried) = (Cell::new(0), Cell::new(0));
        let refusing = CarvingCuts {
            cuts: &cuts,
            tried: &tried,
            map: false,
        };
        assert_eq!(l.release_windows(1, refusing), half * CP);
        assert_eq!(tried.get(), half);
        // The first part's rest takes the reserve. Its head, which the test's
        // merge does not fold back into the rest, and each later part are
        // stranded.
        assert_eq!(l.pool.pooled_pages(), pooled + CP - 1);
        assert_eq!(l.pool.stranded_pages(), (half - 1) * CP + 1);
        assert_eq!(free - l.pool.free_pages(), l.pool.stranded_pages());
    }

    // A chunk given back to a filled window off the chain while the chain is
    // at its bound is not reserved again: its part goes to no owner, and the
    // chain stays within its bound.
    #[test]
    fn at_the_bound_a_chunk_given_back_goes_to_no_owner()
    {
        let (mut l, rec, reg) = windows_ledger(RESERVING_WINDOWS_MAX + 1);
        // The last window filled, then pruned off the chain.
        let last = RESERVING_WINDOWS_MAX;
        open_nth(&mut l, (rec, reg), last).unwrap();
        for k in 1..u64::from(SUPERPAGE_CHUNKS)
        {
            let f = l.take_reserved_chunk(reg, nth_chunk(last, k)).unwrap();
            l.back_chunk(rec, reg, f).unwrap();
        }
        assert!(l.window_room(no_split));
        assert_eq!(l.pool.chained_windows(), 0);
        open_to_the_bound(&mut l, rec, reg);
        let reserved = l.pool.reserved_pages();
        let va = nth_chunk(last, 9);
        let at = l.chunk_at(reg, va).runs();
        let Node::Frame(f) = l.arena.get(at).node
        else
        {
            panic!("chunk 9 records no run");
        };
        l.unback_chunk(rec, reg, f).unwrap();
        assert!(!l.return_window_chunk(reg, &f));
        assert_eq!(l.chunk_at(reg, va).state(), ChunkState::Unbacked);
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX);
        assert_eq!(l.pool.reserved_pages(), reserved);
        // Below the bound it is reserved again, its window back on the chain.
        assert!(l.window_room(counting_split(&Cell::new(0))));
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX - 1);
        let at = l.chunk_at(reg, nth_chunk(last, 10)).runs();
        let Node::Frame(g) = l.arena.get(at).node
        else
        {
            panic!("chunk 10 records no run");
        };
        l.unback_chunk(rec, reg, g).unwrap();
        assert!(l.return_window_chunk(reg, &g));
        assert_eq!(l.chunk_at(reg, g.va).state(), ChunkState::Reserved);
        assert_eq!(l.pool.chained_windows(), RESERVING_WINDOWS_MAX);
    }

    // Defect caught: a fault on a reserved chunk received by a thread of
    // another node than the one its window's run came from released the
    // window, so a process whose faults were served on both nodes, its thread
    // moved between them while it filled a region, had every window released
    // before its last chunk, and none was backed whole
    // (`services/memmgr/docs/memory-pool.md` § Superpage windows). A take
    // reads no node under either hold: faults served alternately with the
    // ledger lock held shared and exclusive take every reserved chunk, and the
    // window counts filled on the node it was opened from.
    #[test]
    fn a_window_fills_whole_whatever_its_faults_are_served_on()
    {
        let (mut l, rec, reg) = windows_ledger(1);
        open_nth(&mut l, (rec, reg), 0).unwrap();
        let filled = l.pool.window_counts().1;
        let mut slots = SlotCache::EMPTY;
        for k in 1..u64::from(SUPERPAGE_CHUNKS)
        {
            let va = nth_chunk(0, k);
            assert_eq!(
                l.chunk_at(reg, va).state(),
                ChunkState::Reserved,
                "chunk {k}"
            );
            let frame = if k % 2 == 1
            {
                l.arena.fill_cache(&mut slots);
                // SAFETY: the test ledger is not shared.
                unsafe {
                    l.fault_shared_probed(
                        rec,
                        reg,
                        va,
                        NODE_NULL,
                        &mut slots,
                        0,
                        None,
                        Superpages::Served,
                    )
                }
                .unwrap()
            }
            else
            {
                let f = l.take_reserved_chunk(reg, va).unwrap();
                l.back_chunk(rec, reg, f).unwrap();
                f
            };
            assert!(frame.in_window(), "chunk {k}");
        }
        assert_eq!(l.pool.window_counts().1, filled + 1);
        assert_eq!(l.pool.reserved_pages(), 0);
    }

    /// Back every chunk of the window at `SP_BASE` with its own run, chunk
    /// `i`'s frames at `phys + i * CHUNK`.
    fn back_window(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, reg: NodeIdx, phys: u64)
    {
        for i in 0..u64::from(SUPERPAGE_CHUNKS)
        {
            l.back_chunk(
                rec,
                reg,
                frame(200 + i, 16, phys + i * CHUNK, SP_BASE + i * CHUNK),
            )
            .unwrap();
        }
    }

    #[test]
    fn a_window_is_promotable_only_whole_resident_and_on_one_aligned_offset()
    {
        let (mut l, rec, reg) = window_ledger();
        back_window(&mut l, rec, reg, SP_PHYS);
        assert_eq!(l.window_promotable(reg, SP_BASE), Some(231));

        // Frames at an offset from their addresses that is not a multiple of
        // a superpage are contiguous but not aligned.
        let (mut l, rec, reg) = window_ledger();
        back_window(&mut l, rec, reg, SP_PHYS + CHUNK);
        assert_eq!(l.window_promotable(reg, SP_BASE), None);

        // A chunk on frames out of line with the rest.
        let (mut l, rec, reg) = window_ledger();
        for i in 0..u64::from(SUPERPAGE_CHUNKS)
        {
            let phys = if i == 9
            {
                0x9000_0000
            }
            else
            {
                SP_PHYS + i * CHUNK
            };
            l.back_chunk(rec, reg, frame(200 + i, 16, phys, SP_BASE + i * CHUNK))
                .unwrap();
        }
        assert_eq!(l.window_promotable(reg, SP_BASE), None);

        // A chunk with a page unbacked, and a chunk with no entry.
        let (mut l, rec, reg) = window_ledger();
        for i in 0..u64::from(SUPERPAGE_CHUNKS)
        {
            let pages = if i == 4 { 15 } else { 16 };
            l.back_chunk(
                rec,
                reg,
                frame(200 + i, pages, SP_PHYS + i * CHUNK, SP_BASE + i * CHUNK),
            )
            .unwrap();
        }
        assert_eq!(l.window_promotable(reg, SP_BASE), None);
        let (mut l, rec, reg) = window_ledger();
        for i in 1..u64::from(SUPERPAGE_CHUNKS)
        {
            l.back_chunk(
                rec,
                reg,
                frame(200 + i, 16, SP_PHYS + i * CHUNK, SP_BASE + i * CHUNK),
            )
            .unwrap();
        }
        assert_eq!(l.window_promotable(reg, SP_BASE), None);

        // A reserved chunk is not resident.
        let (mut l, rec, reg) = window_ledger();
        open_window(&mut l, rec, reg, 0);
        assert_eq!(l.window_promotable(reg, SP_BASE), None);
    }

    #[test]
    fn the_promotion_pass_finds_each_promotable_window_once_and_ends()
    {
        let (mut l, rec, reg) = window_ledger();
        back_window(&mut l, rec, reg, SP_PHYS);
        // The chunk below the window has an entry; its window is not whole
        // in the region.
        l.back_chunk(rec, reg, frame(1, 16, 0x1_0000, SP_BASE - CHUNK))
            .unwrap();
        let mut out = [Promotable::default(); 4];
        let mut hand = ClockHand::START;

        // No address-space cap: nothing to protect through.
        assert_eq!(l.promotable_windows(&mut hand, 100, &mut out), (0, true));
        assert_eq!(hand, ClockHand::START);

        l.set_aspace_cap(rec, 7);
        assert_eq!(l.promotable_windows(&mut hand, 100, &mut out), (1, true));
        assert_eq!(
            out[0],
            Promotable {
                aspace: 7,
                va: SP_BASE,
                prot: 0,
                cap: 231,
            }
        );
        assert_eq!(hand, ClockHand::START);

        // A slice of one step looks at one window or region at a time, and
        // the pass finds the window once.
        let mut found = 0;
        let mut steps = 0;
        loop
        {
            let (n, done) = l.promotable_windows(&mut hand, 1, &mut out);
            found += n;
            steps += 1;
            if done
            {
                break;
            }
            assert!(steps < 20, "the pass did not end");
        }
        assert_eq!(found, 1);
    }

    /// The pages charged to the record's node and its evictable resident
    /// pages.
    fn charged_and_resident(l: &Ledger<VecStore, VecWords>, rec: NodeIdx) -> (u64, u64)
    {
        let node = l.record(rec).unwrap().budget;
        let own = l.counts(rec).unwrap().own;
        (own, budget::counts(&l.arena, node).resident)
    }

    #[test]
    fn a_pinned_back_charges_at_once_and_counts_resident_only_once_unpinned()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        let before = charged_and_resident(&l, rec);
        let va = BASE + 5 * CHUNK;
        let mut no_slots = SlotCache::EMPTY;
        l.back_chunk_pinned(rec, reg, frame(7, 16, 0x7_0000, va), &mut no_slots)
            .unwrap();
        let pinned = l.chunk_at(reg, va);
        assert!(pinned.pinned());
        assert_eq!(pinned.backed(), 0xFFFF);
        // Charged while pinned, not yet evictable.
        assert_eq!(charged_and_resident(&l, rec), (before.0 + 16, before.1));
        assert_eq!(
            l.begin_evict(rec, reg, va, 1, None),
            Err(SwapError::Chunk(ChunkError::Pinned))
        );
        l.unpin_chunk(rec, reg, va);
        assert!(!l.chunk_at(reg, va).pinned());
        assert_eq!(
            charged_and_resident(&l, rec),
            (before.0 + 16, before.1 + 16)
        );
        // A second unpin changes nothing.
        l.unpin_chunk(rec, reg, va);
        assert_eq!(
            charged_and_resident(&l, rec),
            (before.0 + 16, before.1 + 16)
        );
    }

    #[test]
    fn unback_chunk_is_the_exact_reverse_of_a_pinned_back()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        // A part of chunk 63, whose pages 1 to 3 another run holds, and a
        // whole chunk no run held.
        for (va, pages) in [
            (BASE + 63 * CHUNK + 4 * PAGE_SIZE, 12),
            (BASE + 9 * CHUNK, 16),
        ]
        {
            let entry = l.chunk_at(reg, va);
            let counts = charged_and_resident(&l, rec);
            let free = l.arena.free_count();
            let run = frame(8, pages, 0x8_0000, va);
            let mut no_slots = SlotCache::EMPTY;
            l.back_chunk_pinned(rec, reg, run, &mut no_slots).unwrap();
            // Only the run at the head of the list is taken back.
            assert!(
                l.unback_chunk(rec, reg, frame(9, pages, 0x9_0000, va))
                    .is_err()
            );
            l.unback_chunk(rec, reg, run).unwrap();
            let after = l.chunk_at(reg, va);
            assert_eq!(after.backed(), entry.backed());
            assert_eq!(after.runs(), entry.runs());
            assert!(!after.pinned());
            assert_eq!(charged_and_resident(&l, rec), counts);
            // The descriptor's slot is free again; the path nodes stay.
            assert!(l.arena.free_count() <= free);
            assert!(l.arena.free_count() + 3 >= free);
        }
        // An unbacked chunk has no run to take back.
        let va = BASE + 20 * CHUNK;
        assert!(
            l.unback_chunk(rec, reg, frame(8, 16, 0x8_0000, va))
                .is_err()
        );
        assert!(
            l.unback_chunk(rec, NODE_NULL, frame(8, 16, 0x8_0000, va))
                .is_err()
        );
    }

    #[test]
    fn a_pinned_back_takes_its_slots_from_the_cache_first()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        // A chunk under no node of the table yet: its record takes its
        // descriptor and the nodes of its path.
        let va = BASE + 40 * CHUNK;
        let need = l.back_slots(reg, va);
        assert!(need > 1);
        // Every free slot outside the reserve goes into caches, so the free
        // list alone cannot hold the record.
        let mut caches = Vec::new();
        loop
        {
            let mut cache = SlotCache::EMPTY;
            if l.arena.fill_cache(&mut cache) == 0
            {
                break;
            }
            caches.push(cache);
        }
        assert_eq!(l.arena.available(), 0);
        let mut slots = caches[0];
        assert_eq!(slots.len(), crate::SLOT_CACHE_SLOTS);
        let free = l.arena.free_count();
        l.back_chunk_pinned(rec, reg, frame(8, 16, 0x8_0000, va), &mut slots)
            .unwrap();
        assert_eq!(slots.len(), crate::SLOT_CACHE_SLOTS - need);
        assert_eq!(l.arena.free_count(), free);
        assert!(l.chunk_at(reg, va).pinned());
        // With no slot in the cache and none on the list, it is refused and
        // changes nothing.
        let far = BASE + 20 * CHUNK;
        let before = l.chunk_at(reg, far);
        let mut no_slots = SlotCache::EMPTY;
        assert_eq!(
            l.back_chunk_pinned(rec, reg, frame(9, 16, 0x9_0000, far), &mut no_slots),
            Err(BackError::NoSlot)
        );
        assert_eq!(l.chunk_at(reg, far), before);
        assert_eq!(l.arena.free_count(), free);
    }

    #[test]
    fn a_retry_after_an_undo_takes_from_the_free_list_what_the_cache_gave()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        let va = BASE + 40 * CHUNK;
        let need = l.back_slots(reg, va);
        assert!(need > 1);
        // A cache holding exactly the record's slots.
        let mut slots = SlotCache::EMPTY;
        l.arena.fill_cache(&mut slots);
        while slots.len() > need
        {
            l.arena.take(&mut slots, Node::Free, NODE_NULL).unwrap();
        }
        assert_eq!(l.back_slots_beyond(reg, va, &slots), 0);
        let run = frame(8, 16, 0x8_0000, va);
        l.back_chunk_pinned(rec, reg, run, &mut slots).unwrap();
        assert!(slots.is_empty());
        // The run is not mapped: its record is undone, its descriptor freed
        // to the free list, and its chunk's path kept. The retry's record
        // takes a descriptor the empty cache no longer holds.
        l.unback_chunk(rec, reg, run).unwrap();
        assert_eq!(l.back_slots(reg, va), 1);
        assert_eq!(l.back_slots_beyond(reg, va, &slots), 1);
        let retry = frame(8, 8, 0x8_0000, va);
        l.back_chunk_pinned(rec, reg, retry, &mut slots).unwrap();
        assert!(l.chunk_at(reg, va).pinned());
    }

    #[test]
    fn unback_chunk_returns_a_committed_run_to_promised()
    {
        let (mut l, _, rec, _) = backed_ledger();
        let base = BASE + 128 * CHUNK;
        l.add_region(rec, region(base, 4 * CHUNK), Commit::Committed)
            .unwrap();
        let reg = l.region_exact(rec, base, 4 * CHUNK).unwrap();
        let promised = l.promised();
        let run = frame(8, 16, 0x8_0000, base);
        let mut no_slots = SlotCache::EMPTY;
        l.back_chunk_pinned(rec, reg, run, &mut no_slots).unwrap();
        assert_eq!(l.promised(), promised.saturating_sub(16));
        l.unback_chunk(rec, reg, run).unwrap();
        assert_eq!(l.promised(), promised);
        assert_eq!(l.chunk_at(reg, base), ChunkEntry::UNBACKED);
    }

    /// A cache refill in flight takes its run out of what an admission, a
    /// committed draw and the pressure level read, the free pages still
    /// counting it, and takes no more than leaves the level `Normal`
    /// (`services/memmgr/docs/memory-pool.md` § Per-CPU caches).
    #[test]
    fn a_refill_in_flight_is_not_admitted_against()
    {
        use crate::{FreeRun, PressureLevel};

        const TOTAL: u64 = 4096;
        let mut l = ledger();
        for _ in 0..8
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        l.pool
            .push(
                &mut l.arena,
                FreeRun {
                    cap_slot: 1,
                    page_count: TOTAL,
                    phys_base: 0,
                },
            )
            .unwrap();
        let rec = l.insert_process(10, NodeSpec::TOP).unwrap();
        let cache = l.pool.add_cache(&mut l.arena).unwrap();
        let free = l.uncommitted_free();
        let room = l.normal_room(TOTAL);
        assert!(room < free);
        let mut caps = 100;
        let mut split = |_: u64, _: u64| {
            caps += 1;
            Some(caps)
        };
        let refill = l
            .pool
            .begin_refill(
                &mut l.arena,
                cache,
                32,
                crate::pool::CacheFill::Mark,
                room,
                &crate::NodeOrder::ONE_NODE,
                &mut split,
            )
            .unwrap();
        let taken = refill.run().page_count;
        assert!(taken <= room);
        assert_eq!(l.pool.free_pages(), TOTAL);
        assert_eq!(l.uncommitted_free(), free - taken);
        assert_eq!(l.draw_room(0), TOTAL - taken);
        assert_eq!(
            l.pressure_level(PressureLevel::Normal, TOTAL),
            PressureLevel::Normal
        );
        assert_eq!(
            l.admit(rec, free - taken + 1, 0, 0),
            Err(ChargeError::Reserve)
        );
        let mut runs = refill.split(&mut split);
        l.pool.end_refill(&mut l.arena, cache, 32, &mut runs);
        assert_eq!(l.uncommitted_free(), free);
        l.admit(rec, free - taken + 1, 0, 0).unwrap();
    }

    /// A ledger whose record `rec` has an uncommitted region `reg` of 64
    /// chunks at `BASE`, a run cache `cache` of `runs` chunk runs, and a full
    /// slot cache: `(ledger, rec, reg, cache, slots)`.
    fn shared_fault_ledger(
        runs: u64,
    ) -> (
        Ledger<VecStore, VecWords>,
        NodeIdx,
        NodeIdx,
        NodeIdx,
        SlotCache,
    )
    {
        let mut l = roomy_ledger(4096);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.add_region(rec, region(BASE, 64 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, BASE, 64 * CHUNK).unwrap();
        let cache = l.pool.add_cache(&mut l.arena).unwrap();
        for i in 0..runs
        {
            l.pool
                .cache_push(
                    &mut l.arena,
                    cache,
                    FreeRun {
                        cap_slot: 500 + i,
                        page_count: u64::from(DEMAND_CHUNK_PAGES),
                        phys_base: 0x8000_0000 + i * CHUNK,
                    },
                )
                .unwrap();
        }
        let mut slots = SlotCache::EMPTY;
        l.arena.fill_cache(&mut slots);
        (l, rec, reg, cache, slots)
    }

    /// What a shared fault changes, and what an escalated one must leave as
    /// it was: the slots free and cached, the frame pages, the record's
    /// counts, the free, selectable, listed and cached pages, the runs on the
    /// cache, and the chunk's entry at `va` with the frame record at the head
    /// of its run list, wherever the record's slot is.
    #[expect(
        clippy::type_complexity,
        reason = "one tuple of the states two ledgers compare, read in place"
    )]
    fn shared_fault_state(
        l: &Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        cache: NodeIdx,
        slots: &SlotCache,
        va: u64,
    ) -> (
        u64,
        u64,
        BudgetCells,
        [u64; 4],
        u32,
        (u16, ChunkState, bool, Option<FrameDesc>),
    )
    {
        let entry = l.chunk_at(reg, va);
        let head = if entry.runs() != NODE_NULL
            && let Node::Frame(f) = l.arena.get(entry.runs()).node
        {
            Some(f)
        }
        else
        {
            None
        };
        (
            l.arena.free_count() + slots.len(),
            l.arena.frame_pages(),
            l.counts(rec).unwrap_or_default(),
            [
                l.pool.free_pages(),
                l.pool.selectable_pages(),
                l.pool.listed_pages(),
                l.pool.cached_pages(),
            ],
            l.pool.cache_len(&l.arena, cache),
            (entry.backed(), entry.state(), entry.pinned(), head),
        )
    }

    #[test]
    fn a_shared_fault_records_what_a_pinned_back_of_the_cached_run_records()
    {
        let (mut a, rec, reg, cache, mut sa) = shared_fault_ledger(2);
        let (mut b, _, _, _, mut sb) = shared_fault_ledger(2);
        let total = pool_pages(&a);
        let va = BASE + 3 * CHUNK;
        // SAFETY: one thread, which owns the caches, reaches the ledger.
        let frame =
            unsafe { a.fault_shared(rec, reg, va + 5 * PAGE_SIZE, cache, &mut sa, 0) }.unwrap();
        let run = b.pool.cache_pop(&mut b.arena, cache).unwrap();
        assert_eq!(
            (frame.cap_slot, frame.phys_base, frame.va, frame.page_count),
            (run.cap_slot, run.phys_base, va, DEMAND_CHUNK_PAGES)
        );
        b.back_chunk_pinned(rec, reg, frame, &mut sb).unwrap();
        let entry = a.chunk_at(reg, va);
        assert!(entry.pinned());
        assert!(matches!(a.arena.get(entry.runs()).node, Node::Frame(f) if f == frame));
        assert_eq!(
            shared_fault_state(&a, rec, reg, cache, &sa, va),
            shared_fault_state(&b, rec, reg, cache, &sb, va)
        );
        assert_eq!(pool_pages(&a), total);
        // SAFETY: as above.
        unsafe { a.unpin_shared(rec, reg, va) };
        b.unpin_chunk(rec, reg, va);
        assert!(!a.chunk_at(reg, va).pinned());
        assert_eq!(
            shared_fault_state(&a, rec, reg, cache, &sa, va),
            shared_fault_state(&b, rec, reg, cache, &sb, va)
        );
        assert_eq!(pool_pages(&a), total);
        // A fault takes the slots of its chunk's missing path, and none for
        // its descriptor, which is the run's slot on the cache.
        let before = a.arena.free_count() + sa.len();
        let path = a.back_slots(reg, va + CHUNK) - 1;
        assert!(path > 0);
        // SAFETY: as above.
        unsafe { a.fault_shared(rec, reg, va + CHUNK, cache, &mut sa, 0) }.unwrap();
        assert_eq!(a.arena.free_count() + sa.len(), before - path);
        // An unmapped run is taken back as one an exclusive fault recorded.
        let Node::Frame(second) = a.arena.get(a.chunk_at(reg, va + CHUNK).runs()).node
        else
        {
            panic!("the second chunk holds no frame record");
        };
        a.unback_chunk(rec, reg, second).unwrap();
        a.pool
            .push(
                &mut a.arena,
                FreeRun {
                    cap_slot: second.cap_slot,
                    page_count: u64::from(second.page_count),
                    phys_base: second.phys_base,
                },
            )
            .unwrap();
        assert_eq!(a.chunk_at(reg, va + CHUNK), ChunkEntry::UNBACKED);
        assert_eq!(pool_pages(&a), total);
    }

    /// Back chunks `0..n` of region `reg` as shared faults do, each unpinned
    /// once recorded.
    fn back_shared_prefix(
        l: &Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        cache: NodeIdx,
        slots: &mut SlotCache,
        n: u64,
    )
    {
        for c in 0..n
        {
            let va = BASE + c * CHUNK;
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            unsafe { l.fault_shared(rec, reg, va, cache, slots, 0) }.unwrap();
            // SAFETY: as above.
            unsafe { l.unpin_shared(rec, reg, va) };
        }
    }

    /// The runs [`Ledger::fault_shared_window`] writes for a fault on `va`,
    /// or its error.
    ///
    /// # Safety
    /// As [`Ledger::fault_shared_window`]'s.
    #[expect(
        clippy::too_many_arguments,
        reason = "Ledger::fault_shared_window's arguments but the runs it writes"
    )]
    unsafe fn shared_window(
        l: &Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        va: u64,
        cache: NodeIdx,
        slots: &mut SlotCache,
        reserve: u64,
        last: PressureState,
        total: u64,
    ) -> Result<WindowRuns, Escalate>
    {
        let mut runs = WindowRuns::EMPTY;
        // SAFETY: the caller's contract.
        unsafe {
            l.fault_shared_window(
                rec,
                reg,
                va,
                cache,
                slots,
                reserve,
                last,
                total,
                &mut runs,
                Superpages::Unserved,
            )
        }?;
        Ok(runs)
    }

    /// A window past the faulting chunk at `Normal` pressure records each
    /// further chunk as a shared fault of its own would, nearest first; below
    /// `Normal` it records the faulting chunk alone, and leaves the further
    /// chunks, the caches and the counts as one shared fault does.
    #[test]
    fn a_shared_window_records_its_further_chunks_at_normal_pressure_only()
    {
        let chunk_pages = u64::from(DEMAND_CHUNK_PAGES);
        let (va, page) = (BASE + 4 * CHUNK, 4 * chunk_pages);
        let (mut l, rec, reg, cache, mut slots) = shared_fault_ledger(16);
        back_shared_prefix(&l, rec, reg, cache, &mut slots, 4);
        let total = pool_pages(&l);
        // The prefix took slots for its chunks' paths; a full cache leaves the
        // window's chunks room for theirs.
        l.arena.fill_cache(&mut slots);
        let span = l.demand_window(reg, va).unwrap();
        let further: Vec<u64> = span.further(page).collect();
        assert_eq!(further.len(), window::WINDOW_CHUNKS - 1);
        assert!(l.window_extends(PressureState::START, total));
        // SAFETY: one thread, which owns the caches, reaches the ledger.
        let runs = unsafe {
            shared_window(
                &l,
                rec,
                reg,
                va,
                cache,
                &mut slots,
                0,
                PressureState::START,
                total,
            )
        }
        .unwrap();
        let chunks: Vec<u64> = core::iter::once(4).chain(further.iter().copied()).collect();
        assert_eq!(runs.frames().len(), chunks.len());
        for (frame, &index) in runs.frames().iter().zip(&chunks)
        {
            assert_eq!(frame.va, BASE + index * CHUNK);
            assert!(l.chunk_at(reg, frame.va).pinned());
        }
        assert_eq!(l.region_node(reg).unwrap().fault_score(), span.score);
        for frame in runs.frames()
        {
            // SAFETY: as above.
            unsafe { l.unpin_shared(rec, reg, frame.va) };
        }
        assert_eq!(pool_pages(&l), total);

        // A pool total that puts the free pages below the low threshold.
        let (mut a, rec, reg, cache, mut sa) = shared_fault_ledger(16);
        let (mut b, _, _, _, mut sb) = shared_fault_ledger(16);
        back_shared_prefix(&a, rec, reg, cache, &mut sa, 4);
        back_shared_prefix(&b, rec, reg, cache, &mut sb, 4);
        a.arena.fill_cache(&mut sa);
        b.arena.fill_cache(&mut sb);
        let tight = total * 64;
        assert!(!a.window_extends(PressureState::START, tight));
        // SAFETY: as above.
        let runs = unsafe {
            shared_window(
                &a,
                rec,
                reg,
                va,
                cache,
                &mut sa,
                0,
                PressureState::START,
                tight,
            )
        }
        .unwrap();
        assert_eq!(runs.frames().len(), 1);
        // SAFETY: as above.
        let frame = unsafe { b.fault_shared(rec, reg, va, cache, &mut sb, 0) }.unwrap();
        assert_eq!(runs.frames(), [frame]);
        for &index in &chunks
        {
            let at = BASE + index * CHUNK;
            assert_eq!(
                shared_fault_state(&a, rec, reg, cache, &sa, at),
                shared_fault_state(&b, rec, reg, cache, &sb, at)
            );
        }
        assert_eq!(a.region_node(reg).unwrap().fault_score(), span.score);
    }

    /// A window records and unpins on each of its chunks what a shared fault
    /// and an unpin of that chunk alone do, whether the directory above its
    /// further chunks exists or not, and asks the thread's slot cache for the
    /// nodes its chunks' paths lack and no more.
    #[test]
    fn a_shared_window_records_and_unpins_what_a_shared_fault_of_each_chunk_does()
    {
        // A whole window past a backed run of its length, crossing the
        // boundary of the directory over chunks 0 to 5 into the one over
        // chunks 6 to 11.
        let wide = window::WINDOW_CHUNKS as u64;
        let first = wide.max(chunk::DIR_FANOUT as u64 + 1 - wide);
        let last = first + wide - 1;
        assert!(first < 6 && last >= 6);
        let va = BASE + first * CHUNK;
        let chunks: Vec<u64> = (first..=last).map(|index| BASE + index * CHUNK).collect();
        // Chunk 11 backed first gives the window's chunks from 6 the
        // directory above their leaves before the window reads them.
        for ahead in [None, Some(BASE + 11 * CHUNK)]
        {
            let (mut a, rec, reg, cache, mut sa) = shared_fault_ledger(16);
            let (mut b, _, _, _, mut sb) = shared_fault_ledger(16);
            for (l, slots) in [(&mut a, &mut sa), (&mut b, &mut sb)]
            {
                back_shared_prefix(l, rec, reg, cache, slots, first);
                if let Some(at) = ahead
                {
                    l.arena.fill_cache(slots);
                    // SAFETY: one thread, which owns the caches, reaches the
                    // ledger.
                    unsafe { l.fault_shared(rec, reg, at, cache, slots, 0) }.unwrap();
                    // SAFETY: as above.
                    unsafe { l.unpin_shared(rec, reg, at) };
                }
            }
            b.arena.fill_cache(&mut sb);
            let node = a.region_node(reg).unwrap();
            let height = chunk::table_height(chunk_count(&node.region()));
            let need = chunk::missing_slots_span(&a.arena, node.table, height, first, last);
            assert!(need > 0);
            let total = pool_pages(&a);
            let trim = |l: &mut Ledger<VecStore, VecWords>, slots: &mut SlotCache, len| {
                l.arena.fill_cache(slots);
                // Each slot taken from the cache goes back to the free list,
                // so the slots the two ledgers hold stay equal.
                while slots.len() > len
                {
                    let slot = l.arena.take(slots, Node::Free, NODE_NULL).unwrap();
                    l.arena.free(slot);
                }
            };
            trim(&mut a, &mut sa, need - 1);
            // SAFETY: as above.
            let short = unsafe {
                shared_window(
                    &a,
                    rec,
                    reg,
                    va,
                    cache,
                    &mut sa,
                    0,
                    PressureState::START,
                    total,
                )
            };
            assert_eq!(short, Err(Escalate::Slots), "{ahead:?}");
            trim(&mut a, &mut sa, need);
            // SAFETY: as above.
            let runs = unsafe {
                shared_window(
                    &a,
                    rec,
                    reg,
                    va,
                    cache,
                    &mut sa,
                    0,
                    PressureState::START,
                    total,
                )
            }
            .unwrap();
            assert_eq!(
                runs.frames().iter().map(|f| f.va).collect::<Vec<u64>>(),
                chunks,
                "{ahead:?}"
            );
            // SAFETY: as above.
            unsafe { a.unpin_shared_runs(rec, reg, &runs) };
            for frame in runs.frames()
            {
                // SAFETY: as above.
                let alone = unsafe { b.fault_shared(rec, reg, frame.va, cache, &mut sb, 0) };
                assert_eq!(alone, Ok(*frame), "{ahead:?}");
            }
            for frame in runs.frames()
            {
                // SAFETY: as above.
                unsafe { b.unpin_shared(rec, reg, frame.va) };
            }
            for index in 0..12
            {
                let at = BASE + index * CHUNK;
                assert_eq!(
                    shared_fault_state(&a, rec, reg, cache, &sa, at),
                    shared_fault_state(&b, rec, reg, cache, &sb, at),
                    "{ahead:?}, chunk {index}"
                );
            }
        }
    }

    /// A window whose chunks the thread's run cache cannot all serve goes to
    /// an exclusive hold before anything changes, as does one whose chunks'
    /// paths need more slots than the thread's slot cache holds; the same
    /// window with both caches full is served whole.
    #[test]
    fn a_shared_window_the_caches_cannot_serve_whole_escalates_unchanged()
    {
        let (va, page) = (BASE + 4 * CHUNK, 4 * u64::from(DEMAND_CHUNK_PAGES));
        let fault = |l: &mut Ledger<VecStore, VecWords>, rec, reg, cache, slots: &mut SlotCache| {
            let total = pool_pages(l);
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            unsafe {
                shared_window(
                    l,
                    rec,
                    reg,
                    va,
                    cache,
                    slots,
                    0,
                    PressureState::START,
                    total,
                )
            }
        };
        let window = |l: &Ledger<VecStore, VecWords>, reg| {
            let further: Vec<u64> = l.demand_window(reg, va).unwrap().further(page).collect();
            assert_eq!(further.len(), window::WINDOW_CHUNKS - 1);
            core::iter::once(4)
                .chain(further)
                .map(|index| BASE + index * CHUNK)
                .collect::<Vec<u64>>()
        };

        // One run fewer left on the run cache, once the four chunks below the
        // fault take theirs, than the window has chunks.
        let (mut l, rec, reg, cache, mut slots) =
            shared_fault_ledger(4 + window::WINDOW_CHUNKS as u64 - 1);
        back_shared_prefix(&l, rec, reg, cache, &mut slots, 4);
        l.arena.fill_cache(&mut slots);
        let chunks = window(&l, reg);
        let score = l.region_node(reg).unwrap().fault_score();
        let before: Vec<_> = chunks
            .iter()
            .map(|&at| shared_fault_state(&l, rec, reg, cache, &slots, at))
            .collect();
        assert_eq!(
            fault(&mut l, rec, reg, cache, &mut slots),
            Err(Escalate::Cache)
        );
        for (&at, state) in chunks.iter().zip(&before)
        {
            assert_eq!(&shared_fault_state(&l, rec, reg, cache, &slots, at), state);
        }
        assert_eq!(l.region_node(reg).unwrap().fault_score(), score);

        // A full run cache, and one slot, which the faulting chunk's leaf
        // alone would take.
        let (mut l, rec, reg, cache, mut slots) = shared_fault_ledger(16);
        back_shared_prefix(&l, rec, reg, cache, &mut slots, 4);
        l.arena.fill_cache(&mut slots);
        let chunks = window(&l, reg);
        while slots.len() > 1
        {
            l.arena.take(&mut slots, Node::Free, NODE_NULL).unwrap();
        }
        let before: Vec<_> = chunks
            .iter()
            .map(|&at| shared_fault_state(&l, rec, reg, cache, &slots, at))
            .collect();
        assert_eq!(
            fault(&mut l, rec, reg, cache, &mut slots),
            Err(Escalate::Slots)
        );
        for (&at, state) in chunks.iter().zip(&before)
        {
            assert_eq!(&shared_fault_state(&l, rec, reg, cache, &slots, at), state);
        }

        // Both caches full: the whole window.
        l.arena.fill_cache(&mut slots);
        let runs = fault(&mut l, rec, reg, cache, &mut slots).unwrap();
        assert_eq!(
            runs.frames().iter().map(|f| f.va).collect::<Vec<u64>>(),
            chunks
        );
    }

    /// A faulting chunk whose own charge takes the pool off `Normal` pressure
    /// is recorded alone: the further chunks are a prefetch, read against the
    /// level the charge left, as the exclusive path reads it.
    #[test]
    fn a_shared_window_whose_faulting_chunk_ends_normal_pressure_takes_no_further_chunk()
    {
        let (va, page) = (BASE + 4 * CHUNK, 4 * u64::from(DEMAND_CHUNK_PAGES));
        let (mut a, rec, reg, cache, mut sa) = shared_fault_ledger(16);
        let (mut b, _, _, _, mut sb) = shared_fault_ledger(16);
        back_shared_prefix(&a, rec, reg, cache, &mut sa, 4);
        back_shared_prefix(&b, rec, reg, cache, &mut sb, 4);
        a.arena.fill_cache(&mut sa);
        b.arena.fill_cache(&mut sb);
        assert!(a.demand_window(reg, va).unwrap().further(page).count() >= 1);
        // SAFETY: one thread, which owns the caches, reaches the ledger.
        unsafe { b.fault_shared(rec, reg, va, cache, &mut sb, 0) }.unwrap();
        // A pool total at which the free pages are at `Normal` before the
        // faulting chunk's charge and below it after.
        let total = pool_pages(&a);
        let crossing = (total..total * 64)
            .find(|&t| {
                a.window_extends(PressureState::START, t)
                    && !b.window_extends(PressureState::START, t)
            })
            .unwrap();
        // SAFETY: as above.
        let runs = unsafe {
            shared_window(
                &a,
                rec,
                reg,
                va,
                cache,
                &mut sa,
                0,
                PressureState::START,
                crossing,
            )
        }
        .unwrap();
        assert_eq!(runs.frames().len(), 1);
        assert_eq!(runs.frames()[0].va, va);
    }

    /// A further chunk its admission refuses ends the window: the chunks
    /// before it stay recorded and pinned, and it stays unbacked.
    #[test]
    fn a_shared_window_keeps_the_chunks_before_one_it_cannot_admit()
    {
        let (mut l, rec, reg, cache, mut slots) = shared_fault_ledger(16);
        back_shared_prefix(&l, rec, reg, cache, &mut slots, 4);
        let total = pool_pages(&l);
        l.arena.fill_cache(&mut slots);
        let (va, page) = (BASE + 4 * CHUNK, 4 * u64::from(DEMAND_CHUNK_PAGES));
        let further: Vec<u64> = l.demand_window(reg, va).unwrap().further(page).collect();
        // A max that admits the faulting chunk and every further chunk but
        // the last.
        let kept = further.len() - 1;
        let node = l.budget(rec).unwrap();
        let subtree = l.arena.counts(node.cells).subtree;
        l.set_max(
            rec,
            subtree + (1 + kept as u64) * u64::from(DEMAND_CHUNK_PAGES),
        );
        // SAFETY: one thread, which owns the caches, reaches the ledger.
        let runs = unsafe {
            shared_window(
                &l,
                rec,
                reg,
                va,
                cache,
                &mut slots,
                0,
                PressureState::START,
                total,
            )
        }
        .unwrap();
        let recorded: Vec<u64> = core::iter::once(4)
            .chain(further[..kept].iter().copied())
            .map(|index| BASE + index * CHUNK)
            .collect();
        assert_eq!(
            runs.frames().iter().map(|f| f.va).collect::<Vec<u64>>(),
            recorded
        );
        for &at in &recorded
        {
            assert!(l.chunk_at(reg, at).pinned());
        }
        assert_eq!(
            l.chunk_at(reg, BASE + further[kept] * CHUNK),
            ChunkEntry::UNBACKED
        );
    }

    /// Push runs on run cache `cache` of `l` until it holds `want`, and grow
    /// the arena until `spare` slots outside its reserve are free; `next` is
    /// the index of the next run pushed, which each push moves on.
    fn stock(
        l: &mut Ledger<VecStore, VecWords>,
        cache: NodeIdx,
        want: u64,
        spare: u64,
        next: &mut u64,
    )
    {
        while l.arena.available() < spare
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        while u64::from(l.pool.cache_len(&l.arena, cache)) < want
        {
            l.pool
                .cache_push(
                    &mut l.arena,
                    cache,
                    FreeRun {
                        cap_slot: 500 + *next,
                        page_count: u64::from(DEMAND_CHUNK_PAGES),
                        phys_base: 0x8000_0000 + *next * CHUNK,
                    },
                )
                .unwrap();
            *next += 1;
        }
    }

    /// Leave exactly `len` slots in `slots`, the rest freed.
    fn trim_slots(l: &mut Ledger<VecStore, VecWords>, slots: &mut SlotCache, len: u64)
    {
        l.arena.fill_cache(slots);
        while slots.len() > len
        {
            let slot = l.arena.take(slots, Node::Free, NODE_NULL).unwrap();
            l.arena.free(slot);
        }
        assert_eq!(slots.len(), len);
    }

    /// A ledger whose record `rec` has an uncommitted region `reg` of
    /// `chunks` chunks at `BASE`, and an empty run cache `cache`:
    /// `(ledger, rec, reg, cache)`.
    fn stream_ledger(chunks: u64) -> (Ledger<VecStore, VecWords>, NodeIdx, NodeIdx, NodeIdx)
    {
        let mut l = roomy_ledger(4096);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.add_region(rec, region(BASE, chunks * CHUNK), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, BASE, chunks * CHUNK).unwrap();
        let cache = l.pool.add_cache(&mut l.arena).unwrap();
        (l, rec, reg, cache)
    }

    /// A stream served from a slot cache holding `SLOT_CACHE_MARK` slots, the
    /// least a turn's tail leaves it, takes every window whole under the
    /// shared hold in a region whose chunk table has five directory levels,
    /// across every boundary of it, the level-4 one included.
    #[test]
    fn a_stream_window_takes_at_most_the_slot_cache_mark()
    {
        let max = u64::from(window::WINDOW_MAX);
        let chunk_pages = u64::from(DEMAND_CHUNK_PAGES);
        let spare = 4 * crate::SLOT_CACHE_SLOTS;
        // Twice the chunks four levels hold.
        let chunks = 2 * (chunk::DIR_FANOUT as u64).pow(4);
        assert_eq!(chunk::table_height(chunks), 5);
        let (mut l, rec, reg, cache) = stream_ledger(chunks);
        let mut next = 0;
        stock(
            &mut l,
            cache,
            window::WINDOW_CHUNKS as u64,
            spare,
            &mut next,
        );
        let total = pool_pages(&l);
        let mut slots = SlotCache::EMPTY;
        let mut page = 0;
        while page + max <= chunks * chunk_pages
        {
            stock(
                &mut l,
                cache,
                window::WINDOW_CHUNKS as u64,
                spare,
                &mut next,
            );
            trim_slots(&mut l, &mut slots, crate::SLOT_CACHE_MARK);
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            let runs = unsafe {
                shared_window(
                    &l,
                    rec,
                    reg,
                    BASE + page * PAGE_SIZE,
                    cache,
                    &mut slots,
                    0,
                    PressureState::START,
                    total,
                )
            }
            .unwrap_or_else(|e| panic!("page {page}: {e:?}"));
            let want = page.clamp(chunk_pages, max);
            assert_eq!(
                runs.frames().iter().map(|f| f.va).collect::<Vec<u64>>(),
                (0..want / chunk_pages)
                    .map(|i| BASE + page * PAGE_SIZE + i * CHUNK)
                    .collect::<Vec<u64>>(),
                "page {page}"
            );
            // SAFETY: as above.
            unsafe { l.unpin_shared_runs(rec, reg, &runs) };
            page += want;
        }
        assert!(page * 2 >= chunks * chunk_pages);
    }

    /// In a chunk table of six directory levels, the stream's window past the
    /// level-5 boundary needs one slot more than `SLOT_CACHE_MARK`
    /// (`SLOT_CACHE_LEVELS`), so it goes to an exclusive hold from a cache
    /// at the mark.
    #[test]
    fn a_stream_window_past_a_level_5_boundary_needs_one_slot_past_the_mark()
    {
        let max = u64::from(window::WINDOW_MAX);
        let chunk_pages = u64::from(DEMAND_CHUNK_PAGES);
        let fanout = chunk::DIR_FANOUT as u64;
        let level5 = fanout.pow(5);
        assert_eq!(chunk::table_height(level5 + fanout), 6);
        let (mut l, rec, reg, cache) = stream_ledger(level5 + fanout);
        let mut next = 0;
        stock(
            &mut l,
            cache,
            2 * window::WINDOW_CHUNKS as u64,
            4 * crate::SLOT_CACHE_SLOTS,
            &mut next,
        );
        let total = pool_pages(&l);
        let mut slots = SlotCache::EMPTY;
        // The run of `WINDOW_MAX` pages below the boundary, chunk by chunk.
        for c in level5 - max / chunk_pages..level5
        {
            l.arena.fill_cache(&mut slots);
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            unsafe { l.fault_shared(rec, reg, BASE + c * CHUNK, cache, &mut slots, 0) }.unwrap();
            // SAFETY: as above.
            unsafe { l.unpin_shared(rec, reg, BASE + c * CHUNK) };
        }
        let va = BASE + level5 * CHUNK;
        for (len, served) in [
            (crate::SLOT_CACHE_MARK, false),
            (crate::SLOT_CACHE_MARK + 1, true),
        ]
        {
            trim_slots(&mut l, &mut slots, len);
            // SAFETY: as above.
            let runs = unsafe {
                shared_window(
                    &l,
                    rec,
                    reg,
                    va,
                    cache,
                    &mut slots,
                    0,
                    PressureState::START,
                    total,
                )
            };
            assert_eq!(runs.is_ok(), served, "{len}: {runs:?}");
            assert_eq!(runs.err().unwrap_or(Escalate::Slots), Escalate::Slots);
        }
    }

    /// A fault that serves superpage windows on an unbacked chunk of a clear
    /// superpage window at NORMAL goes to an exclusive hold, which opens the
    /// window, and changes nothing; once a chunk of the window has an entry,
    /// or below NORMAL, or for a caller that serves no window, it is served.
    #[test]
    fn a_shared_fault_that_opens_its_superpage_window_escalates_unchanged()
    {
        let (l, rec, reg, cache, mut slots) = shared_fault_ledger(8);
        let total = pool_pages(&l);
        let window = |l: &Ledger<VecStore, VecWords>, slots: &mut SlotCache, va, total| {
            let mut runs = WindowRuns::EMPTY;
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            unsafe {
                l.fault_shared_window(
                    rec,
                    reg,
                    va,
                    cache,
                    slots,
                    0,
                    PressureState::START,
                    total,
                    &mut runs,
                    Superpages::Served,
                )
            }
            .map(|()| runs)
        };
        let va = BASE + 3 * CHUNK;
        let before = shared_fault_state(&l, rec, reg, cache, &slots, va);
        assert_eq!(
            window(&l, &mut slots, va, total).err(),
            Some(Escalate::Window)
        );
        assert_eq!(shared_fault_state(&l, rec, reg, cache, &slots, va), before);
        // Below NORMAL no window opens.
        let tight = total * 64;
        assert!(!l.window_extends(PressureState::START, tight));
        let runs = window(&l, &mut slots, va, tight).unwrap();
        assert_eq!(runs.frames().len(), 1);
        // SAFETY: as above.
        unsafe { l.unpin_shared(rec, reg, va) };
        // A chunk of the window has an entry now.
        let near = BASE + 4 * CHUNK;
        let runs = window(&l, &mut slots, near, total).unwrap();
        assert_eq!(runs.frames()[0].va, near);
        // SAFETY: as above.
        unsafe { l.unpin_shared_runs(rec, reg, &runs) };
        // A caller that serves no window.
        let far = BASE + 40 * CHUNK;
        assert_eq!(
            window(&l, &mut slots, far, total).err(),
            Some(Escalate::Window)
        );
        // SAFETY: as above.
        let runs = unsafe {
            shared_window(
                &l,
                rec,
                reg,
                far,
                cache,
                &mut slots,
                0,
                PressureState::START,
                total,
            )
        }
        .unwrap();
        assert_eq!(runs.frames()[0].va, far);
    }

    /// An isolated fault backs its whole chunk and raises the score by one; a
    /// region whose score reached `SPARSE_SCORE` gets the page alone, which
    /// the shared path does not serve, and nothing changes then.
    #[test]
    fn a_shared_window_scores_isolated_faults_and_escalates_the_sparse_page()
    {
        let (mut l, rec, reg, cache, mut slots) = shared_fault_ledger(4);
        let total = pool_pages(&l);
        let va = BASE + 10 * CHUNK;
        // SAFETY: one thread, which owns the caches, reaches the ledger.
        let runs = unsafe {
            shared_window(
                &l,
                rec,
                reg,
                va,
                cache,
                &mut slots,
                0,
                PressureState::START,
                total,
            )
        }
        .unwrap();
        assert_eq!(runs.frames().len(), 1);
        assert_eq!(l.region_node(reg).unwrap().fault_score(), 1);
        l.set_fault_score(reg, window::SPARSE_SCORE);
        let at = BASE + 20 * CHUNK;
        let before = shared_fault_state(&l, rec, reg, cache, &slots, at);
        assert_eq!(
            // SAFETY: as above.
            unsafe {
                shared_window(
                    &l,
                    rec,
                    reg,
                    at,
                    cache,
                    &mut slots,
                    0,
                    PressureState::START,
                    total,
                )
            },
            Err(Escalate::Path)
        );
        assert_eq!(shared_fault_state(&l, rec, reg, cache, &slots, at), before);
        assert_eq!(
            l.region_node(reg).unwrap().fault_score(),
            window::SPARSE_SCORE
        );
    }

    /// Every region slot of `rec` in order, with its slot's `next` link and
    /// its node's left child and level: the region tree's shape.
    fn region_tree_links(
        l: &Ledger<VecStore, VecWords>,
        rec: NodeIdx,
    ) -> Vec<(NodeIdx, NodeIdx, NodeIdx, u64)>
    {
        let root = l.record(rec).unwrap().region_root;
        let mut links = Vec::new();
        let mut cur = l.first_region(rec);
        while let Some(reg) = cur
        {
            let (node, left, _) = aa::read::<RegionNode, _>(&l.arena, reg).unwrap();
            links.push((reg, l.arena.get(reg).next, left, aa::AaNode::level(&node)));
            cur = aa::after::<RegionNode, _>(&l.arena, root, reg);
        }
        links
    }

    /// Regions registered out of order, with gaps, against a list of them:
    /// the region holding an address, the first ending above it, the one based
    /// at an address and an exact match agree with a scan of the list, and an
    /// overlapping registration or growth is refused.
    #[test]
    fn region_lookups_match_a_scan_of_the_regions()
    {
        let mut l = roomy_ledger(4096);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let mut have = Vec::new();
        for k in [7u64, 2, 11, 5, 0, 9, 3, 13, 1]
        {
            let (base, len) = (BASE + k * 2 * CHUNK, CHUNK + k * PAGE_SIZE);
            let reg = l
                .add_region(rec, region(base, len), Commit::Uncommitted)
                .unwrap();
            have.push((base, len, reg));
        }
        for probe in (BASE - CHUNK..BASE + 30 * CHUNK).step_by(usize::try_from(PAGE_SIZE).unwrap())
        {
            let holds = have
                .iter()
                .find(|&&(b, n, _)| b <= probe && probe < b + n)
                .map(|&(_, _, r)| r);
            assert_eq!(l.region_for(rec, probe).map(|(r, _)| r), holds);
            let from = have
                .iter()
                .filter(|&&(b, n, _)| b + n > probe)
                .min_by_key(|&&(b, _, _)| b)
                .map(|&(_, _, r)| r);
            assert_eq!(l.region_from(rec, probe).map(|(r, _)| r), from);
            let based = have
                .iter()
                .find(|&&(b, _, _)| b == probe)
                .map(|&(_, _, r)| r);
            assert_eq!(l.region_based(rec, probe).map(|(r, _)| r), based);
        }
        for &(base, len, reg) in &have
        {
            assert_eq!(l.region_exact(rec, base, len), Some(reg));
            assert_eq!(l.region_exact(rec, base, len + PAGE_SIZE), None);
            // Each gap is a chunk at least, so a region a page into the next
            // one's base, or spanning a gap and a neighbour, overlaps.
            assert_eq!(
                l.add_region(
                    rec,
                    region(base + len - PAGE_SIZE, CHUNK),
                    Commit::Uncommitted
                ),
                Err(RegionError::Overlap)
            );
            assert_eq!(
                l.add_region(
                    rec,
                    region(base - CHUNK, CHUNK + PAGE_SIZE),
                    Commit::Uncommitted
                ),
                Err(RegionError::Overlap)
            );
        }
        // A region at each one's end fits, and the tree then holds them all.
        for &(base, len, _) in &have
        {
            l.add_region(rec, region(base + len, PAGE_SIZE), Commit::Uncommitted)
                .unwrap();
        }
        assert_eq!(region_tree_links(&l, rec).len(), 2 * have.len());
    }

    // The invariant the shared fault relies on: it holds the ledger lock
    // shared and writes its region node back with a new chunk-table root, so
    // the write must leave the region tree's links and levels as it read
    // them, which no one changes under a shared hold.
    #[test]
    fn a_shared_fault_leaves_the_region_tree_as_it_was()
    {
        let (mut l, rec, reg, cache, mut slots) = shared_fault_ledger(4);
        for k in 1..=20
        {
            l.add_region(rec, region(k * PAGE_SIZE, PAGE_SIZE), Commit::Uncommitted)
                .unwrap();
            l.add_region(
                rec,
                region(BASE + (64 + k) * CHUNK, CHUNK),
                Commit::Uncommitted,
            )
            .unwrap();
        }
        let before = region_tree_links(&l, rec);
        assert_eq!(before.len(), 41);
        assert!(
            before
                .iter()
                .any(|&(at, _, _, level)| at == reg && level > 1)
        );
        for c in 0..2
        {
            let va = BASE + c * CHUNK;
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            unsafe { l.fault_shared(rec, reg, va, cache, &mut slots, 0) }.unwrap();
            assert_ne!(l.region_node(reg).unwrap().table, NODE_NULL);
            assert_eq!(region_tree_links(&l, rec), before);
            // SAFETY: as above.
            unsafe { l.unpin_shared(rec, reg, va) };
            assert_eq!(region_tree_links(&l, rec), before);
            assert_eq!(l.region_for(rec, va).map(|(at, _)| at), Some(reg));
        }
    }

    #[test]
    fn a_shared_fault_it_cannot_serve_changes_nothing()
    {
        let va = BASE + 3 * CHUNK;
        let refused = |l: &Ledger<VecStore, VecWords>,
                       rec,
                       reg,
                       cache,
                       slots: &mut SlotCache,
                       page: u64,
                       reserve: u64| {
            let before = shared_fault_state(l, rec, reg, cache, slots, page);
            // SAFETY: one thread, which owns the caches, reaches the ledger.
            let got = unsafe { l.fault_shared(rec, reg, page, cache, slots, reserve) };
            assert_eq!(shared_fault_state(l, rec, reg, cache, slots, page), before);
            got.unwrap_err()
        };
        // No slot for the chunk's path.
        let (l, rec, reg, cache, _) = shared_fault_ledger(2);
        let mut no_slots = SlotCache::EMPTY;
        assert_eq!(
            refused(&l, rec, reg, cache, &mut no_slots, va, 0),
            Escalate::Slots
        );
        // No run on the cache.
        let (l, rec, reg, cache, mut slots) = shared_fault_ledger(0);
        assert_eq!(
            refused(&l, rec, reg, cache, &mut slots, va, 0),
            Escalate::Cache
        );
        // A max of the record's chain, and a floor, refuse the chunk.
        let (mut l, rec, reg, cache, mut slots) = shared_fault_ledger(2);
        l.set_max(rec, u64::from(DEMAND_CHUNK_PAGES) - 1);
        assert_eq!(
            refused(&l, rec, reg, cache, &mut slots, va, 0),
            Escalate::Limit
        );
        l.set_max(rec, NO_MAX);
        let free = l.uncommitted_free();
        let floor = free - u64::from(DEMAND_CHUNK_PAGES) + 1;
        assert_eq!(
            refused(&l, rec, reg, cache, &mut slots, va, floor),
            Escalate::Reserve
        );
        // SAFETY: as above.
        unsafe { l.fault_shared(rec, reg, va, cache, &mut slots, floor - 1) }.unwrap();
        // A backed chunk, a page outside the region, a short last chunk and a
        // committed region are not the common fault.
        assert_eq!(
            refused(&l, rec, reg, cache, &mut slots, va, 0),
            Escalate::Path
        );
        assert_eq!(
            refused(&l, rec, reg, cache, &mut slots, BASE + 64 * CHUNK, 0),
            Escalate::Path
        );
        let short = BASE + 128 * CHUNK;
        l.add_region(
            rec,
            region(short, CHUNK + 4 * PAGE_SIZE),
            Commit::Uncommitted,
        )
        .unwrap();
        let short_reg = l.region_exact(rec, short, CHUNK + 4 * PAGE_SIZE).unwrap();
        assert_eq!(
            refused(&l, rec, short_reg, cache, &mut slots, short + CHUNK, 0),
            Escalate::Path
        );
        let committed = BASE + 256 * CHUNK;
        l.add_region(rec, region(committed, 4 * CHUNK), Commit::Committed)
            .unwrap();
        let committed_reg = l.region_exact(rec, committed, 4 * CHUNK).unwrap();
        assert_eq!(
            refused(&l, rec, committed_reg, cache, &mut slots, committed, 0),
            Escalate::Path
        );
        assert_eq!(
            refused(&l, NODE_NULL, reg, cache, &mut slots, va + CHUNK, 0),
            Escalate::Path
        );
    }

    /// A next value of the xorshift generator `x`.
    fn xorshift(x: &mut u64) -> u64
    {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        *x
    }

    /// The fault path of memmgr's receive threads as a model on host threads
    /// under the real ledger lock (`services/memmgr/docs/memory-pool.md`
    /// § Demand faults, § Per-CPU caches): each faulting thread acts for its
    /// own process, as its stripe makes it, and takes a run from its cache or
    /// the pool and records it pinned under G (section A), releases G for the
    /// write and the map, and under G again unpins the chunk or takes the run
    /// back (section B), refilling its cache with G released for the splits.
    /// An evictor and a drainer run beside them. Every section of G finds
    /// every page in an account (the free pool, the caches and refills in
    /// flight, or a charge), and no eviction begins on a pinned chunk.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one model: the setup, the faulting threads, the evictor and the final audit share its state"
    )]
    fn threads_backing_off_the_lock_keep_every_page_accounted()
    {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        use crate::lock::SpinRwLock;
        use crate::{Fit, FreeRun};

        const THREADS: u64 = 4;
        const FAULTS: u64 = 96;
        const CHUNKS: u64 = 128;
        const BOUND: u32 = 8;
        let mut l = ledger();
        for _ in 0..64
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        let total = (THREADS * CHUNKS + 64) * u64::from(crate::DEMAND_CHUNK_PAGES);
        l.pool
            .push(
                &mut l.arena,
                FreeRun {
                    cap_slot: 1,
                    page_count: total,
                    phys_base: 0,
                },
            )
            .unwrap();
        let mut setup = Vec::new();
        for t in 0..THREADS
        {
            let rec = l.insert_process(10 + t, NodeSpec::TOP).unwrap();
            let base = BASE + t * CHUNKS * CHUNK;
            l.add_region(rec, region(base, CHUNKS * CHUNK), Commit::Uncommitted)
                .unwrap();
            let reg = l.region_exact(rec, base, CHUNKS * CHUNK).unwrap();
            let cache = l.pool.add_cache(&mut l.arena).unwrap();
            setup.push((rec, reg, base, cache));
        }
        let g = SpinRwLock::new(l);
        let caps = AtomicU64::new(100);
        let split = |_: u64, _: u64| Some(caps.fetch_add(1, Ordering::Relaxed));
        let evicted = AtomicU64::new(0);
        let done = AtomicBool::new(false);
        let audit = |l: &Ledger<VecStore, VecWords>| {
            // Each node is charged its runs and its region's metadata page.
            let charged: u64 = setup
                .iter()
                .map(|s| l.counts(s.0).unwrap())
                .map(|c| c.own - budget::meta_pages(c.meta))
                .sum();
            assert_eq!(l.pool.free_pages() + charged, total);
            assert!(l.pool.listed_pages() <= l.pool.cached_pages());
            assert!(l.pool.selectable_pages() <= l.pool.free_pages());
        };
        std::thread::scope(|s| {
            let faulting: Vec<_> = setup
                .iter()
                .enumerate()
                .map(|(t, &(rec, reg, base, cache))| {
                    let (g, split, audit) = (&g, &split, &audit);
                    s.spawn(move || {
                        let mut x = 0x9E37_79B9_7F4A_7C15 ^ (t as u64 + 1);
                        // The thread's arena slots, which record its runs.
                        let mut slots = SlotCache::EMPTY;
                        for i in 0..FAULTS
                        {
                            let va = base + i * CHUNK;
                            let (run, f) = {
                                let mut l = g.write();
                                audit(&l);
                                let l = &mut *l;
                                let run =
                                    l.pool.cache_pop(&mut l.arena, cache).unwrap_or_else(|| {
                                        let grant = l
                                            .pool
                                            .select(&mut l.arena, 16, Fit::Contiguous, split)
                                            .unwrap();
                                        let (cap_slot, _, phys_base) = grant.entries[0];
                                        FreeRun {
                                            cap_slot,
                                            page_count: 16,
                                            phys_base,
                                        }
                                    });
                                let f = frame(run.cap_slot, 16, run.phys_base, va);
                                l.back_chunk_pinned(rec, reg, f, &mut slots).unwrap();
                                (run, f)
                            };
                            // The write and the map, with G released.
                            std::thread::yield_now();
                            let refill = {
                                let mut l = g.write();
                                audit(&l);
                                let l = &mut *l;
                                if xorshift(&mut x) % 4 == 0
                                {
                                    l.unback_chunk(rec, reg, f).unwrap();
                                    l.pool.push(&mut l.arena, run).unwrap();
                                }
                                else
                                {
                                    l.unpin_chunk(rec, reg, va);
                                }
                                l.arena.fill_cache(&mut slots);
                                let room = l.normal_room(total);
                                l.pool.begin_refill(
                                    &mut l.arena,
                                    cache,
                                    BOUND,
                                    crate::pool::CacheFill::Mark,
                                    room,
                                    &crate::NodeOrder::ONE_NODE,
                                    split,
                                )
                            };
                            let Some(refill) = refill
                            else
                            {
                                continue;
                            };
                            let mut runs = refill.split(split);
                            let mut l = g.write();
                            audit(&l);
                            let l = &mut *l;
                            l.pool.end_refill(&mut l.arena, cache, BOUND, &mut runs);
                            assert_eq!(runs.pop(), None);
                        }
                    })
                })
                .collect();
            s.spawn(|| {
                let mut x = 0x2545_F491_4F6C_DD1D;
                while !done.load(Ordering::Relaxed)
                {
                    let mut l = g.write();
                    audit(&l);
                    let l = &mut *l;
                    let pick = xorshift(&mut x);
                    let &(rec, reg, base, _) = &setup[(pick % THREADS) as usize];
                    let va = base + (pick >> 8) % FAULTS * CHUNK;
                    let entry = l.chunk_at(reg, va);
                    if l.begin_evict(rec, reg, va, 1, None).is_ok()
                    {
                        assert!(!entry.pinned(), "an eviction began on a pinned chunk");
                        evicted.fetch_add(1, Ordering::Relaxed);
                        l.cancel_evict(rec, reg, va).unwrap();
                    }
                    if pick % 16 == 0
                    {
                        l.pool.drain_caches(&mut l.arena);
                    }
                }
            });
            for t in faulting
            {
                t.join().unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });
        let l = g.write();
        audit(&l);
        let backed: u64 = setup
            .iter()
            .map(|&(_, reg, base, _)| {
                (0..FAULTS)
                    .filter(|i| l.chunk_at(reg, base + i * CHUNK).backed() == 0xFFFF)
                    .count() as u64
            })
            .sum();
        let charged: u64 = setup
            .iter()
            .map(|s| l.counts(s.0).unwrap())
            .map(|c| c.own - budget::meta_pages(c.meta))
            .sum();
        assert_eq!(charged, backed * 16);
        assert!(setup.iter().all(|&(_, reg, base, _)| {
            (0..FAULTS).all(|i| !l.chunk_at(reg, base + i * CHUNK).pinned())
        }));
    }

    /// Demand faults served with the ledger lock held shared, on host threads
    /// under the real lock (`services/memmgr/docs/memory-pool.md`
    /// § Concurrency, § Demand faults): each faulting thread acts for its own
    /// process, as its stripe makes it, and records a run from its own cache
    /// under a shared hold ([`Ledger::fault_shared`]); a fault that escalates
    /// takes the lock exclusive, refills the thread's caches and backs the
    /// chunk as the exclusive path does, when the admission allows it. The run
    /// is mapped with the lock released, then unpinned under a shared hold
    /// ([`Ledger::unpin_shared`]), or, for one fault in four, taken back
    /// under an exclusive one, as a run the map refused is. A checker's
    /// exclusive sections find every page in one account, every record's
    /// charge within the max it set, and the free pages outside `promised` at
    /// the floor or above, and lower and lift the maxes and drain the caches.
    ///
    /// The test builds the interleaving its shared path depends on rather than
    /// leave it to the schedule: every cache starts with two runs, each
    /// thread's first fault is served shared with no checker section before
    /// it, and the checker's first section runs with every thread's first
    /// chunk charged and pinned, drains the runs left on the caches, and only
    /// then lets the threads unpin and fault on in whatever order the schedule
    /// gives. The pool holds fewer pages than the faults ask for, so the floor
    /// refuses some. At the end every chunk is unpinned, the charges are the
    /// backed chunks', and every resident count matches its chunks.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one model: the setup, the faulting threads, the checker and the final audit share its state"
    )]
    fn shared_faults_beside_exclusive_sections_keep_every_bound_and_account()
    {
        use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        use crate::FreeRun;
        use crate::lock::{ReaderSlot, SpinRwLock};

        const THREADS: u64 = 8;
        const FAULTS: u64 = 48;
        const BOUND: u32 = 4;
        const FLOOR: u64 = 256;
        const PAGES: u64 = DEMAND_CHUNK_PAGES as u64;
        /// Runs on each cache before the threads start: one for the first
        /// fault, and one the checker's first section drains.
        const CACHED: u64 = 2;
        let mut l = ledger();
        for _ in 0..64
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        let total = THREADS * FAULTS * PAGES / 2 + FLOOR;
        l.pool
            .push(
                &mut l.arena,
                FreeRun {
                    cap_slot: 1,
                    page_count: total - THREADS * CACHED * PAGES,
                    phys_base: 0,
                },
            )
            .unwrap();
        let mut setup = Vec::new();
        let mut first_slots = Vec::new();
        for t in 0..THREADS
        {
            let rec = l.insert_process(10 + t, NodeSpec::TOP).unwrap();
            let base = BASE + t * FAULTS * CHUNK;
            l.add_region(rec, region(base, FAULTS * CHUNK), Commit::Uncommitted)
                .unwrap();
            let reg = l.region_exact(rec, base, FAULTS * CHUNK).unwrap();
            let cache = l.pool.add_cache(&mut l.arena).unwrap();
            for i in 0..CACHED
            {
                let k = t * CACHED + i;
                l.pool
                    .cache_push(
                        &mut l.arena,
                        cache,
                        FreeRun {
                            cap_slot: 50 + k,
                            page_count: PAGES,
                            phys_base: total * PAGE_SIZE + k * CHUNK,
                        },
                    )
                    .unwrap();
            }
            let mut slots = SlotCache::EMPTY;
            l.arena.fill_cache(&mut slots);
            setup.push((rec, reg, base, cache));
            first_slots.push(slots);
        }
        assert_eq!(l.pool.free_pages(), total);
        let readers: &'static [ReaderSlot] =
            Box::leak((0..THREADS).map(|_| ReaderSlot::new()).collect());
        let g = SpinRwLock::new(l);
        assert!(g.install_readers(readers).is_ok());
        let caps = AtomicU64::new(100);
        let split = |_: u64, _: u64| Some(caps.fetch_add(1, Ordering::Relaxed));
        let refused = AtomicU64::new(0);
        let done = AtomicBool::new(false);
        // Every faulting thread and the checker: once after the first faults,
        // and once after the checker's first section.
        let (faulted, checked) = (Barrier::new(setup.len() + 1), Barrier::new(setup.len() + 1));
        let audit = |l: &Ledger<VecStore, VecWords>| {
            // Each node is charged its runs and its region's metadata page.
            let charged: u64 = setup
                .iter()
                .map(|s| l.counts(s.0).unwrap())
                .map(|c| c.own - budget::meta_pages(c.meta))
                .sum();
            assert_eq!(l.pool.free_pages() + charged, total);
            assert!(l.pool.listed_pages() <= l.pool.cached_pages());
            assert!(l.uncommitted_free() >= FLOOR);
            for s in &setup
            {
                let c = l.counts(s.0).unwrap();
                assert_eq!(c.own, c.subtree);
            }
        };
        std::thread::scope(|s| {
            let faulting: Vec<_> = setup
                .iter()
                .zip(first_slots)
                .enumerate()
                .map(|(t, (&(rec, reg, base, cache), mut slots))| {
                    let (g, split, refused) = (&g, &split, &refused);
                    let (faulted, checked) = (&faulted, &checked);
                    s.spawn(move || {
                        let mut x = 0x9E37_79B9_7F4A_7C15 ^ (t as u64 + 1);
                        // The first fault: the thread's cache holds runs, no
                        // max is set, the pool is far above the floor, and no
                        // exclusive section runs before the checker's, so a
                        // fault the shared path declines is a defect.
                        // A panic here is caught until both barriers are
                        // passed, so it fails the test rather than leave the
                        // other threads waiting.
                        let first = catch_unwind(AssertUnwindSafe(|| {
                            let l = g.read(t);
                            // SAFETY: the thread holds G shared and acts for
                            // its own process alone, as its stripe makes it;
                            // `cache` and `slots` are its own.
                            unsafe { l.fault_shared(rec, reg, base, cache, &mut slots, FLOOR) }
                        }));
                        faulted.wait();
                        checked.wait();
                        let first = match first
                        {
                            Ok(got) => got.unwrap(),
                            Err(panic) => resume_unwind(panic),
                        };
                        let mut first = Some(first);
                        for i in 0..FAULTS
                        {
                            let va = base + i * CHUNK;
                            let got = if let Some(f) = first.take()
                            {
                                Ok(f)
                            }
                            else
                            {
                                let l = g.read(t);
                                // SAFETY: as for the first fault.
                                unsafe { l.fault_shared(rec, reg, va, cache, &mut slots, FLOOR) }
                            };
                            let f = if let Ok(f) = got
                            {
                                f
                            }
                            else
                            {
                                let mut l = g.write();
                                let l = &mut *l;
                                l.arena.fill_cache(&mut slots);
                                let room = l.normal_room(total);
                                if let Some(refill) = l.pool.begin_refill(
                                    &mut l.arena,
                                    cache,
                                    BOUND,
                                    crate::pool::CacheFill::Mark,
                                    room,
                                    &crate::NodeOrder::ONE_NODE,
                                    split,
                                )
                                {
                                    let mut runs = refill.split(split);
                                    l.pool.end_refill(&mut l.arena, cache, BOUND, &mut runs);
                                    assert_eq!(runs.pop(), None);
                                }
                                let run = l
                                    .admit(rec, PAGES, 0, FLOOR)
                                    .ok()
                                    .and_then(|()| l.pool.cache_pop(&mut l.arena, cache));
                                let Some(run) = run
                                else
                                {
                                    refused.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                };
                                let f = frame(run.cap_slot, 16, run.phys_base, va);
                                l.back_chunk_pinned(rec, reg, f, &mut slots).unwrap();
                                f
                            };
                            // The write and the map, with G released.
                            std::thread::yield_now();
                            if xorshift(&mut x) % 4 == 0
                            {
                                let mut l = g.write();
                                let l = &mut *l;
                                l.unback_chunk(rec, reg, f).unwrap();
                                l.pool
                                    .push(
                                        &mut l.arena,
                                        FreeRun {
                                            cap_slot: f.cap_slot,
                                            page_count: PAGES,
                                            phys_base: f.phys_base,
                                        },
                                    )
                                    .unwrap();
                            }
                            else
                            {
                                let l = g.read(t);
                                // SAFETY: as for the first fault.
                                unsafe { l.unpin_shared(rec, reg, va) };
                            }
                        }
                    })
                })
                .collect();
            s.spawn(|| {
                let mut x = 0x2545_F491_4F6C_DD1D;
                let mut limits = vec![NO_MAX; setup.len()];
                let mut pass = |l: &mut Ledger<VecStore, VecWords>, drain: bool| {
                    audit(l);
                    for (s, &limit) in setup.iter().zip(&limits)
                    {
                        assert!(l.counts(s.0).unwrap().own <= limit);
                    }
                    let pick = xorshift(&mut x);
                    let t = (pick % THREADS) as usize;
                    limits[t] = if limits[t] == NO_MAX
                    {
                        l.counts(setup[t].0).unwrap().own + 2 * PAGES
                    }
                    else
                    {
                        NO_MAX
                    };
                    l.set_max(setup[t].0, limits[t]);
                    if drain || pick % 8 == 0
                    {
                        l.pool.drain_caches(&mut l.arena)
                    }
                    else
                    {
                        0
                    }
                };
                faulted.wait();
                // Caught until the faulting threads are let go, as theirs are.
                let first = catch_unwind(AssertUnwindSafe(|| {
                    // Every first fault is recorded and its run not yet
                    // mapped: each thread's chunk is charged and pinned, and
                    // the other run of its cache is still there to drain.
                    let mut l = g.write();
                    assert!(setup.iter().all(|&(rec, reg, base, _)| {
                        let c = l.counts(rec).unwrap();
                        c.own - budget::meta_pages(c.meta) == PAGES
                            && l.chunk_at(reg, base).pinned()
                    }));
                    assert_eq!(pass(&mut l, true), THREADS * (CACHED - 1) * PAGES);
                }));
                checked.wait();
                if let Err(panic) = first
                {
                    resume_unwind(panic);
                }
                // Whatever the schedule, at least one more section, which the
                // faulting threads' sections may run before or between.
                loop
                {
                    let finished = done.load(Ordering::Relaxed);
                    pass(&mut g.write(), false);
                    if finished
                    {
                        break;
                    }
                    std::thread::yield_now();
                }
            });
            // Every thread is joined before the checker is stopped, so a
            // faulting thread's panic fails the test rather than leave the
            // checker running.
            let joined: Vec<_> = faulting
                .into_iter()
                .map(std::thread::ScopedJoinHandle::join)
                .collect();
            done.store(true, Ordering::Relaxed);
            for j in joined
            {
                if let Err(panic) = j
                {
                    resume_unwind(panic);
                }
            }
        });
        let l = g.write();
        audit(&l);
        // Forced by the pool's size, not by the schedule: with no refusal
        // every thread would draw its fixed sequence and keep 284 of its 384
        // chunks, and the pool holds 192 above the floor.
        assert!(refused.load(Ordering::Relaxed) > 0);
        let backed: u64 = setup
            .iter()
            .map(|&(_, reg, base, _)| {
                (0..FAULTS)
                    .filter(|i| l.chunk_at(reg, base + i * CHUNK).backed() == 0xFFFF)
                    .count() as u64
            })
            .sum();
        let charged: u64 = setup
            .iter()
            .map(|s| l.counts(s.0).unwrap())
            .map(|c| c.own - budget::meta_pages(c.meta))
            .sum();
        assert_eq!(charged, backed * PAGES);
        assert!(setup.iter().all(|&(_, reg, base, _)| {
            (0..FAULTS).all(|i| !l.chunk_at(reg, base + i * CHUNK).pinned())
        }));
        assert_eq!(pool_pages(&l), total);
    }

    /// Shared faults of eight processes whose shared holds of G all overlap
    /// (`services/memmgr/docs/memory-pool.md` § Concurrency): each thread takes
    /// G shared and waits until every other holds it too before it faults, so
    /// every admission races every other. The pool leaves three chunks above
    /// the floor, so exactly three are admitted and the other five escalate
    /// for the floor, whatever order their compare-and-swaps run in, and
    /// those five change nothing: the floor holds, every page is in one
    /// account, and each refused thread's run is still on its cache.
    #[test]
    fn overlapping_shared_faults_admit_only_the_chunks_the_floor_leaves()
    {
        use std::sync::Barrier;

        use crate::FreeRun;
        use crate::lock::{ReaderSlot, SpinRwLock};

        const THREADS: u64 = 8;
        const ROOM: u64 = 3;
        const FLOOR: u64 = 256;
        const PAGES: u64 = DEMAND_CHUNK_PAGES as u64;
        let mut l = ledger_with_arena_pages(16);
        let total = FLOOR + ROOM * PAGES;
        l.pool
            .push(
                &mut l.arena,
                FreeRun {
                    cap_slot: 1,
                    page_count: total - THREADS * PAGES,
                    phys_base: 0,
                },
            )
            .unwrap();
        let mut setup = Vec::new();
        for t in 0..THREADS
        {
            let rec = l.insert_process(10 + t, NodeSpec::TOP).unwrap();
            let base = BASE + t * CHUNK;
            l.add_region(rec, region(base, CHUNK), Commit::Uncommitted)
                .unwrap();
            let reg = l.region_exact(rec, base, CHUNK).unwrap();
            let cache = l.pool.add_cache(&mut l.arena).unwrap();
            l.pool
                .cache_push(
                    &mut l.arena,
                    cache,
                    FreeRun {
                        cap_slot: 50 + t,
                        page_count: PAGES,
                        phys_base: total * PAGE_SIZE + t * CHUNK,
                    },
                )
                .unwrap();
            let mut slots = SlotCache::EMPTY;
            l.arena.fill_cache(&mut slots);
            setup.push((rec, reg, base, cache, slots));
        }
        assert_eq!(l.uncommitted_free(), total);
        let readers: &'static [ReaderSlot] =
            Box::leak((0..THREADS).map(|_| ReaderSlot::new()).collect());
        let g = SpinRwLock::new(l);
        assert!(g.install_readers(readers).is_ok());
        let held = Barrier::new(setup.len());
        let got: Vec<_> = std::thread::scope(|s| {
            let faulting: Vec<_> = setup
                .iter_mut()
                .enumerate()
                .map(|(t, (rec, reg, base, cache, slots))| {
                    let (g, held) = (&g, &held);
                    s.spawn(move || {
                        let l = g.read(t);
                        // No exclusive taker runs here, so every thread
                        // passes with G held shared.
                        held.wait();
                        // SAFETY: the thread holds G shared and acts for its
                        // own process alone, as its stripe makes it; `cache`
                        // and `slots` are its own.
                        unsafe { l.fault_shared(*rec, *reg, *base, *cache, slots, FLOOR) }
                    })
                })
                .collect();
            faulting.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(got.iter().filter(|r| r.is_ok()).count() as u64, ROOM);
        assert!(
            got.iter()
                .all(|r| r.is_ok() || *r == Err(Escalate::Reserve))
        );
        let l = g.write();
        assert_eq!(l.uncommitted_free(), FLOOR);
        let mut charged = 0;
        for ((rec, reg, base, cache, _), r) in setup.iter().zip(&got)
        {
            let c = l.counts(*rec).unwrap();
            let own = c.own - budget::meta_pages(c.meta);
            let entry = l.chunk_at(*reg, *base);
            if r.is_ok()
            {
                assert_eq!(own, PAGES);
                assert!(entry.pinned() && entry.backed() == 0xFFFF);
                assert_eq!(l.pool.cache_len(&l.arena, *cache), 0);
            }
            else
            {
                assert_eq!(own, 0);
                assert_eq!(entry.state(), ChunkState::Unbacked);
                assert_eq!(l.pool.cache_len(&l.arena, *cache), 1);
            }
            charged += own;
        }
        assert_eq!(l.pool.free_pages() + charged, total);
        assert_eq!(l.pool.listed_pages(), (THREADS - ROOM) * PAGES);
    }

    #[test]
    fn next_chunk_with_entry_skips_the_chunks_with_none()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        assert_eq!(
            l.next_chunk_with_entry(reg, BASE + 5 * PAGE_SIZE),
            Some(BASE)
        );
        assert_eq!(
            l.next_chunk_with_entry(reg, BASE + CHUNK),
            Some(BASE + 63 * CHUNK)
        );
        assert_eq!(
            l.next_chunk_with_entry(reg, BASE + 63 * CHUNK + 2 * PAGE_SIZE),
            Some(BASE + 63 * CHUNK)
        );
        assert_eq!(l.next_chunk_with_entry(NODE_NULL, BASE), None);
        // A region no fault backed has no chunk with an entry.
        l.add_region(
            rec,
            region(BASE + 64 * CHUNK, 4 * CHUNK),
            Commit::Uncommitted,
        )
        .unwrap();
        let empty = l.region_exact(rec, BASE + 64 * CHUNK, 4 * CHUNK).unwrap();
        assert_eq!(l.next_chunk_with_entry(empty, BASE + 64 * CHUNK), None);
    }

    #[test]
    fn record_access_resets_the_age_only_for_a_backed_page()
    {
        let (mut l, _, _, reg) = backed_ledger();
        let last = BASE + 63 * CHUNK;
        // Age the last chunk (pages 1 to 3 backed) by one sweep with no access.
        let node = l.region_node(reg).unwrap();
        let mut table = node.table;
        let aged = l.chunk_at(reg, last).sweep(0);
        chunk::set_entry(
            &mut l.arena,
            &mut table,
            chunk::table_height(chunk_count(&node.region())),
            63,
            aged,
        );
        assert!(l.chunk_at(reg, last).is_idle(1));
        // An access to page 0, which the chunk does not hold, is no access.
        assert!(!l.record_access(reg, last, 0b0001));
        assert!(l.chunk_at(reg, last).is_idle(1));
        assert!(l.record_access(reg, last, 0b0100));
        assert_eq!(l.chunk_at(reg, last).age(), 0);
        assert!(!l.record_access(NODE_NULL, last, 0b0100));
    }

    #[test]
    fn back_chunk_refuses_an_overlap_a_run_outside_and_a_full_arena_unchanged()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        let free = l.arena.free_count();
        let before = l.chunk_at(reg, BASE + 63 * CHUNK);
        let at = |va| frame(4, 1, 0x4_0000, va);
        assert_eq!(
            l.back_chunk(rec, reg, at(BASE + 63 * CHUNK + 2 * PAGE_SIZE)),
            Err(BackError::Chunk(ChunkError::Window))
        );
        // A run crossing into the next chunk leaves its own.
        assert_eq!(
            l.back_chunk(
                rec,
                reg,
                frame(4, 2, 0x4_0000, BASE + 63 * CHUNK - PAGE_SIZE)
            ),
            Err(BackError::Chunk(ChunkError::Window))
        );
        assert_eq!(
            l.back_chunk(rec, reg, at(BASE + 64 * CHUNK)),
            Err(BackError::Outside)
        );
        assert_eq!(
            l.back_chunk(rec, reg, at(BASE - PAGE_SIZE)),
            Err(BackError::Outside)
        );
        assert_eq!(
            l.back_chunk(rec, reg, at(BASE + 0x800)),
            Err(BackError::Outside)
        );
        assert_eq!(l.back_chunk(rec, rec, at(BASE)), Err(BackError::NoRegion));
        assert_eq!(l.arena.free_count(), free);
        // Chunk 40 lies under the root's child that holds chunk 63, but under
        // another child of that: it needs one directory node, its leaf, and
        // the run's slot. Chunk 63 has its path and needs only the run's.
        let far = BASE + 40 * CHUNK;
        assert_eq!(l.back_slots(reg, far), 3);
        assert_eq!(l.back_slots(reg, BASE + 63 * CHUNK), 1);
        let taken = fill_arena_but(&mut l, 2);
        assert_eq!(l.back_chunk(rec, reg, at(far)), Err(BackError::NoSlot));
        assert_eq!(l.arena.free_count(), 2);
        assert_eq!(l.chunk_at(reg, far), ChunkEntry::UNBACKED);
        assert_eq!(l.chunk_at(reg, BASE + 63 * CHUNK), before);
        // One more free slot is enough.
        l.arena.free(taken[0]);
        l.back_chunk(rec, reg, at(far)).unwrap();
        assert_eq!(l.arena.free_count(), 0);
        assert_eq!(l.chunk_at(reg, far).backed(), 1);
    }

    #[test]
    fn remove_region_returns_every_run_of_its_table_and_frees_every_slot()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        let free = l.arena.free_count();
        // A run the check refuses waits on the deferred list.
        let gone = l.remove_region(rec, reg, |r| r.cap_slot != 3).unwrap();
        assert_eq!(gone.va_base, BASE);
        assert_eq!((l.pool.free_pages(), l.pool.run_count()), (16, 2));
        assert_eq!((l.deferred.pages(), l.deferred.run_count()), (3, 1));
        // The three run slots became run nodes. The table's seven nodes (its
        // root, and three below it on each chunk's path) and the region's
        // slot are free.
        assert_eq!(l.arena.free_count(), free + 7 + 1);
        assert!(l.region_for(rec, BASE).is_none());
        // The grant stays on the record.
        assert!(l.release_frame_by_region(rec, 1, pool_all));
    }

    #[test]
    fn remove_process_returns_the_runs_of_every_region_table()
    {
        let (mut l, free, _, _) = backed_ledger();
        l.remove_process(1, pool_all, |_| {}).unwrap();
        // The grant's two pages, chunk 0's sixteen, and chunk 63's three.
        assert_eq!((l.pool.free_pages(), l.pool.run_count()), (21, 4));
        // Only the four run slots stay taken.
        assert_eq!(l.arena.free_count(), free - 4);
    }

    /// A slot store that counts its reads.
    #[derive(Default)]
    struct CountingStore
    {
        slots: VecStore,
        reads: core::cell::Cell<u64>,
    }

    // SAFETY: every method forwards to `VecStore`, which meets the contract.
    unsafe impl SlotStore for CountingStore
    {
        unsafe fn read(&self, idx: NodeIdx) -> Slot
        {
            self.reads.set(self.reads.get() + 1);
            // SAFETY: the caller's contract, passed on.
            unsafe { self.slots.read(idx) }
        }

        unsafe fn write(&mut self, idx: NodeIdx, slot: Slot)
        {
            // SAFETY: the caller's contract, passed on.
            unsafe { self.slots.write(idx, slot) };
        }

        unsafe fn replace(&mut self, idx: NodeIdx, slot: Slot) -> Slot
        {
            // SAFETY: the caller's contract, passed on.
            unsafe { self.slots.replace(idx, slot) }
        }

        unsafe fn slot_ptr(&self, idx: NodeIdx) -> *mut Slot
        {
            // SAFETY: the caller's contract, passed on.
            unsafe { self.slots.slot_ptr(idx) }
        }
    }

    #[test]
    fn a_chunk_lookup_reads_its_path_whatever_runs_the_process_holds()
    {
        let mut l = Ledger::new(
            CountingStore::default(),
            VecWords::default(),
            VecWords::default(),
            refuse_merge,
        );
        for _ in 0..128
        {
            // SAFETY: the counting store's vector grows on write.
            unsafe { l.arena.add_page() };
        }
        // SAFETY: the test word store grows on write.
        unsafe { l.index.add_page(&mut l.arena) };
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        for i in 0..200
        {
            l.push_grant(rec, i, 1, i * PAGE_SIZE, UNMAPPED, GrantCharge::Own)
                .unwrap();
        }
        // A region of 2^14 chunks: a table of six directory levels.
        let chunks: u64 = 1 << 14;
        l.add_region(rec, region(BASE, chunks * CHUNK), Commit::Uncommitted)
            .unwrap();
        let reg = l.region_exact(rec, BASE, chunks * CHUNK).unwrap();
        let height = chunk::table_height(chunks);
        assert_eq!(height, 6);
        // Back 1000 chunks spread over the region with one run each, and
        // chunk 0 with sixteen.
        for c in 0..1000
        {
            let va = BASE + (c * 16 + 1) * CHUNK;
            l.back_chunk(rec, reg, frame(c, 16, c * CHUNK, va)).unwrap();
        }
        for p in 0..16
        {
            l.back_chunk(rec, reg, frame(p, 1, p * PAGE_SIZE, BASE + p * PAGE_SIZE))
                .unwrap();
        }
        let lookup = |va: u64| {
            let reads = l.arena.store().reads.get();
            let entry = l.chunk_at(reg, va);
            (entry, l.arena.store().reads.get() - reads)
        };
        // The region's slot, then the chunk's path from the root to its leaf.
        let path = 1 + u64::from(height) + 1;
        let (entry, reads) = lookup(BASE + 3 * PAGE_SIZE);
        assert_eq!((entry.backed(), reads), (0xFFFF, path));
        let (entry, reads) = lookup(BASE + (999 * 16 + 1) * CHUNK);
        assert_eq!((entry.backed(), reads), (0xFFFF, path));
        let (entry, reads) = lookup(BASE + (chunks - 1) * CHUNK);
        assert_eq!(entry, ChunkEntry::UNBACKED);
        assert!(reads <= path);
    }

    /// Take every free slot but `keep`, returning the slots taken.
    fn fill_arena_but(l: &mut Ledger<VecStore, VecWords>, keep: usize) -> Vec<NodeIdx>
    {
        let mut taken = Vec::new();
        while let Some(idx) = l.arena.alloc(Node::Free, NODE_NULL)
        {
            taken.push(idx);
        }
        for idx in taken.split_off(taken.len() - keep)
        {
            l.arena.free(idx);
        }
        taken
    }

    /// Take every free slot, leaving the arena full.
    fn fill_arena(l: &mut Ledger<VecStore, VecWords>)
    {
        while l.arena.alloc(Node::Free, NODE_NULL).is_some()
        {}
    }

    #[test]
    fn push_frame_refuses_on_a_full_arena_leaving_the_record_unchanged()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        assert!(l.push_frame(rec, frame(1, 1, 0x1000, UNMAPPED)));
        let before = l.record(rec);
        fill_arena(&mut l);
        assert!(!l.push_frame(rec, frame(2, 1, 0x2000, UNMAPPED)));
        assert_eq!(l.record(rec), before);
        assert_eq!(l.pop_frame(rec).map(|f| f.cap_slot), Some(1));
    }

    #[test]
    fn add_region_reports_a_full_arena_and_a_missing_record()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let before = l.record(rec);
        fill_arena(&mut l);
        assert_eq!(
            l.add_region(rec, region(0x1000, 0x1000), Commit::Uncommitted),
            Err(RegionError::NoSlot)
        );
        assert_eq!(l.record(rec), before);
        assert!(l.region_for(rec, 0x1000).is_none());
        assert_eq!(
            l.add_region(NODE_NULL, region(0x1000, 0x1000), Commit::Uncommitted),
            Err(RegionError::NoRecord)
        );
    }

    /// The pages of every frame, demand run and deferred run charged to the
    /// budget node `node`, walked from the records, the chunk tables and the
    /// deferred list: what the node's own count must equal.
    fn held_by(l: &Ledger<VecStore, VecWords>, node: NodeIdx) -> u64
    {
        let mut pages = 0;
        for idx in 0..l.arena.pages() * crate::SLOTS_PER_PAGE
        {
            let Node::Process(r) = l.arena.get(idx).node
            else
            {
                if let Node::Deferred(d) = l.arena.get(idx).node
                    && d.budget == node
                {
                    pages += d.run.page_count;
                }
                // A memory object's frames stay charged to its sealer's node.
                if let Node::Object(o) = l.arena.get(idx).node
                    && o.budget == node
                {
                    pages += l.object_pages(idx);
                }
                continue;
            };
            if r.budget != node
            {
                continue;
            }
            let mut cur = r.frame_head;
            while let Node::Frame(f) = l.arena.get(cur).node
            {
                pages += u64::from(f.page_count);
                cur = l.arena.get(cur).next;
            }
            let mut reg = l.first_region(idx).unwrap_or(NODE_NULL);
            while let Some(have) = l.region_node(reg)
            {
                // A committed region is charged its length and reservation,
                // its runs within them.
                pages += match l.commit_at(have.commit)
                {
                    Some(c) => have.region().len / PAGE_SIZE + c.pt_left,
                    None => run_pages(l, &have) + swapped_in(l, &have),
                };
                reg = aa::after::<RegionNode, _>(&l.arena, r.region_root, reg).unwrap_or(NODE_NULL);
            }
        }
        pages
    }

    /// The pages of the runs on the chunk table of the region `have`.
    fn run_pages(l: &Ledger<VecStore, VecWords>, have: &RegionNode) -> u64
    {
        let mut pages = 0;
        let height = chunk::table_height(chunk_count(&have.region()));
        for c in 0..chunk_count(&have.region())
        {
            let mut run = chunk::entry(&l.arena, have.table, height, c).runs();
            while let Node::Frame(f) = l.arena.get(run).node
            {
                pages += u64::from(f.page_count);
                run = l.arena.get(run).next;
            }
        }
        pages
    }

    /// The pages of the swapped chunks of the region `have`, which stay charged
    /// though no run carries them: every evicted chunk but a raw one before its
    /// write ends, whose runs [`run_pages`] counts.
    fn swapped_in(l: &Ledger<VecStore, VecWords>, have: &RegionNode) -> u64
    {
        let height = chunk::table_height(chunk_count(&have.region()));
        (0..chunk_count(&have.region()))
            .map(|c| chunk::entry(&l.arena, have.table, height, c))
            .filter(|e| e.is_evicted() && e.runs() == NODE_NULL)
            .map(|e| u64::from(e.backed().count_ones()))
            .sum()
    }

    /// The part of [`swapped_in`] in lent chunks ([`ChunkEntry::is_lent`]).
    fn lent_in(l: &Ledger<VecStore, VecWords>, have: &RegionNode) -> u64
    {
        let height = chunk::table_height(chunk_count(&have.region()));
        (0..chunk_count(&have.region()))
            .map(|c| chunk::entry(&l.arena, have.table, height, c))
            .filter(|e| e.is_evicted() && e.runs() == NODE_NULL && e.is_lent())
            .map(|e| u64::from(e.backed().count_ones()))
            .sum()
    }

    /// The raw chunks of the region `have` waiting for a swap slot.
    fn raw_in(l: &Ledger<VecStore, VecWords>, have: &RegionNode) -> u64
    {
        let height = chunk::table_height(chunk_count(&have.region()));
        let raw = (0..chunk_count(&have.region()))
            .filter(|c| chunk::entry(&l.arena, have.table, height, *c).state() == ChunkState::Raw)
            .count();
        u64::try_from(raw).unwrap()
    }

    /// What `promised` must equal, walked from every committed region: its
    /// pages that hold no run (none for a shared attachment), its reservation
    /// left, and its metadata bound left.
    fn promised_by(l: &Ledger<VecStore, VecWords>) -> u64
    {
        let mut pages = 0;
        for idx in 0..l.arena.pages() * crate::SLOTS_PER_PAGE
        {
            if let Node::Region(have) = l.arena.get(idx).node
                && let Some(c) = l.commit_at(have.commit)
            {
                // A shared attachment promises no data page.
                let data = match c.source
                {
                    Some(Attachment {
                        share: Share::Shared,
                        ..
                    }) => 0,
                    _ => have.region().len / PAGE_SIZE - run_pages(l, &have),
                };
                pages += data + c.pt_left + c.meta_left;
            }
        }
        pages
    }

    /// `promised`, checked against what the committed regions hold.
    fn promised(l: &Ledger<VecStore, VecWords>) -> u64
    {
        assert_eq!(l.promised(), promised_by(l));
        l.promised()
    }

    /// The record's node's own and subtree counts less the node's metadata
    /// pages, the own count checked against what it holds, every node's
    /// metadata count against its regions and sub-nodes ([`check_meta`]), and
    /// every node's evictable resident counts ([`check_resident`]).
    fn usage(l: &Ledger<VecStore, VecWords>, rec: NodeIdx) -> (u64, u64)
    {
        check_resident(l);
        check_meta(l);
        let b = l.counts(rec).unwrap();
        let meta = budget::meta_pages(b.meta);
        assert_eq!(b.own, held_by(l, l.record(rec).unwrap().budget) + meta);
        (b.own - meta, b.subtree - meta)
    }

    /// The arena slots charged to the budget node `node` as metadata, walked
    /// from the records and the nodes: each region of a record charged to it
    /// ([`region_slots`]), and [`SUB_NODE_SLOTS`] for each live sub-node made
    /// under it.
    fn meta_by(l: &Ledger<VecStore, VecWords>, node: NodeIdx) -> u64
    {
        let mut slots = 0;
        for idx in 0..l.arena.pages() * crate::SLOTS_PER_PAGE
        {
            if let Node::Budget(b) = l.arena.get(idx).node
                && b.parent == node
                && b.sub()
            {
                slots += SUB_NODE_SLOTS;
            }
            let Node::Process(r) = l.arena.get(idx).node
            else
            {
                continue;
            };
            if r.budget != node
            {
                continue;
            }
            let mut reg = l.first_region(idx).unwrap_or(NODE_NULL);
            while let Some(have) = l.region_node(reg)
            {
                slots += region_slots(Commit::of(l.commit_at(have.commit)));
                reg = aa::after::<RegionNode, _>(&l.arena, r.region_root, reg).unwrap_or(NODE_NULL);
            }
        }
        slots
    }

    /// Check every node's metadata count against [`meta_by`] (I1), and that
    /// the pages charged for metadata cover the slots counted, which are
    /// slots the arena holds, by less than one page per node charged any
    /// (I5).
    fn check_meta(l: &Ledger<VecStore, VecWords>)
    {
        let all = l.arena.pages() * crate::SLOTS_PER_PAGE;
        let (mut pages, mut slots, mut charging) = (0, 0, 0);
        for node in (0..all).filter(|&i| budget::node(&l.arena, i).is_some())
        {
            let meta = budget::counts(&l.arena, node).meta;
            assert_eq!(meta, meta_by(l, node), "node {node}: metadata slots");
            pages += budget::meta_pages(meta);
            slots += meta;
            charging += u64::from(meta > 0);
        }
        assert!(slots <= all - l.arena.free_count());
        assert!(pages >= budget::meta_pages(slots));
        assert!(pages - budget::meta_pages(slots) < charging.max(1));
    }

    #[test]
    fn the_charge_rises_on_each_charge_and_falls_on_release_unregister_and_reclaim()
    {
        let (mut l, _, rec, reg) = backed_ledger();
        // The grant of 2 and the demand runs of 4, 12 and 3.
        assert_eq!(usage(&l, rec), (21, 21));
        // A page-table donation is a frame on the record.
        assert!(l.push_frame(rec, frame(5, 4, 0x5_0000, UNMAPPED)));
        assert_eq!(usage(&l, rec), (25, 25));
        let id = l
            .push_grant(rec, 6, 8, 0x6_0000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert_eq!(usage(&l, rec), (33, 33));
        // Release of a grant, then unregister of the region.
        assert!(l.release_frame_by_region(rec, id, pool_all));
        assert_eq!(usage(&l, rec), (25, 25));
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(usage(&l, rec), (6, 6));
        // A run the check refuses stays charged until a recheck pools it.
        let id = l
            .push_grant(rec, 7, 5, 0x7_0000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert!(l.release_frame_by_region(rec, id, |_| false));
        assert_eq!(usage(&l, rec), (11, 11));
        l.recheck_deferred(RecheckBudget::UNBOUNDED, |_| 1, pool_all);
        assert_eq!(usage(&l, rec), (6, 6));
        // pop_frame undoes the latest charge.
        assert!(l.pop_frame(rec).is_some());
        assert_eq!(usage(&l, rec), (2, 2));
        // Reclaim at death takes the rest; the node goes with the record.
        let node = l.record(rec).unwrap().budget;
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert!(budget::node(&l.arena, node).is_none());
    }

    /// A ledger with `pages` free pages in its pool, in one run.
    fn ledger_with_pool(pages: u64) -> Ledger<VecStore, VecWords>
    {
        let mut l = ledger();
        l.pool
            .push(
                &mut l.arena,
                FreeRun {
                    cap_slot: 900,
                    page_count: pages,
                    phys_base: 0x1000_0000,
                },
            )
            .unwrap();
        l
    }

    #[test]
    fn a_node_outlives_its_process_while_a_child_lives_or_a_run_is_deferred()
    {
        let mut l = ledger();
        let parent = l.insert_process(1, NodeSpec::TOP).unwrap();
        let parent_node = l.record(parent).unwrap().budget;
        let child = l
            .insert_process(
                2,
                NodeSpec {
                    parent: parent_node,
                    max: NO_MAX,
                    reserve: false,
                },
            )
            .unwrap();
        let child_node = l.record(child).unwrap().budget;
        assert!(l.push_frame(child, frame(1, 3, 0x1000, UNMAPPED)));
        assert!(l.push_frame(child, frame(2, 5, 0x9000, UNMAPPED)));
        assert_eq!(usage(&l, parent), (0, 8));
        // The parent dies first: its live child keeps its node, which still
        // counts the child's charge.
        l.remove_process(1, pool_all, |_| {}).unwrap();
        let p = budget::node(&l.arena, parent_node).unwrap();
        let pc = budget::counts(&l.arena, parent_node);
        assert_eq!((p.refs, pc.own, pc.subtree), (1, 0, 8));
        // The child dies with one frame still reachable: its node stays,
        // charged with the deferred run, and so does its parent's.
        l.remove_process(2, |r| r.cap_slot != 2, |_| {}).unwrap();
        let c = budget::node(&l.arena, child_node).unwrap();
        let cc = budget::counts(&l.arena, child_node);
        assert_eq!((c.refs, cc.own), (0, 5));
        assert_eq!(cc.own, held_by(&l, child_node));
        assert_eq!(
            budget::node(&l.arena, parent_node)
                .map(|_| budget::counts(&l.arena, parent_node).subtree),
            Some(5)
        );
        // The deferred run rejoins the pool: both nodes are freed.
        l.recheck_deferred(RecheckBudget::UNBOUNDED, |_| 1, pool_all);
        assert!(budget::node(&l.arena, child_node).is_none());
        assert!(budget::node(&l.arena, parent_node).is_none());
    }

    // Defect caught: a grant's in-flight charge that does not keep its node
    // alive across the requester's death, so its release reads a freed or
    // reused slot, or leaves the parent's subtree charged.
    // `handle_request_memory_caps` charges a grant's runs in flight while it
    // zeroes them with no lock held, and the requester's `PROCESS_DIED` can run
    // meanwhile (services/memmgr/docs/memory-pool.md § Concurrency, A grant's
    // zero).
    // The defect caught: a requester that died while its grant's zero ran
    // had its record freed by the teardown, whose last reply then said its
    // memory was back while the grant's runs were still out of the pool,
    // charged to its node.
    #[test]
    fn a_death_during_a_grants_zero_ends_its_teardown_only_once_the_runs_are_back()
    {
        let mut l = ledger_with_pool(64);
        let parent = l.insert_process(1, NodeSpec::TOP).unwrap();
        let parent_node = l.record(parent).unwrap().budget;
        let child = l
            .insert_process(
                2,
                NodeSpec {
                    parent: parent_node,
                    max: NO_MAX,
                    reserve: false,
                },
            )
            .unwrap();
        let child_node = l.record(child).unwrap().budget;
        assert!(l.push_frame(child, frame(1, 3, 0x1000, UNMAPPED)));
        // The grant: its runs leave the pool, charged to the node in flight
        // and counted on the record, while its zero runs with no lock held.
        let grant = l
            .pool
            .select(&mut l.arena, 16, crate::Fit::BestEffort, |_, _| Some(901))
            .unwrap();
        assert_eq!(l.pool.free_pages(), 48);
        let held = l.held_pages();
        assert!(l.charge_in_flight(child, child_node, 16));
        assert_eq!(l.record(child).unwrap().region_ids.zeroing(), 1);
        assert_eq!(usage(&l, parent), (0, 19));
        assert_eq!(l.held_pages(), held + 16);
        // The requester dies meanwhile: the batches take its frame back, then
        // leave its record, holding nothing but the grant, for as long as the
        // zero runs. Its badge stays taken and its node charged.
        assert_eq!(l.begin_teardown(child), 0);
        let one = TeardownBudget {
            steps: 1,
            cost: u64::MAX,
        };
        assert_eq!(l.teardown(2, one, |_| 1, pool_all, |_| {}), Teardown::More);
        for _ in 0..2
        {
            assert_eq!(
                l.teardown(2, one, |_| 1, pool_all, |_| {}),
                Teardown::Zeroing
            );
        }
        assert_eq!(l.find_dying(2), Some(child));
        assert!(l.find_front(2).is_none());
        assert!(l.key_in_use(2));
        assert_eq!(l.pool.free_pages(), 48 + 3);
        let c = budget::node(&l.arena, child_node).unwrap();
        let cc = budget::counts(&l.arena, child_node);
        assert_eq!((c.refs, cc.own, cc.subtree), (1, 16, 16));
        assert_eq!(usage(&l, parent), (0, 16));
        // The zero ends: the grant's section releases the charge and the
        // count, finds no live requester, and returns the runs to the pool.
        l.uncharge_in_flight(child, child_node, 16);
        assert!(l.find_front(2).is_none());
        for &(cap, pages, phys) in grant.entries()
        {
            l.pool
                .push(
                    &mut l.arena,
                    FreeRun {
                        cap_slot: cap,
                        page_count: u64::from(pages),
                        phys_base: phys,
                    },
                )
                .unwrap();
        }
        // Only now does the teardown end, every page back in the pool, the
        // badge free and the node gone.
        assert_eq!(l.teardown(2, one, |_| 1, pool_all, |_| {}), Teardown::Gone);
        assert_eq!(l.pool.free_pages(), 64 + 3);
        assert!(!l.key_in_use(2));
        assert!(budget::node(&l.arena, child_node).is_none());
        assert_eq!(usage(&l, parent), (0, 0));
        assert_eq!(l.held_pages(), 0);
    }

    #[test]
    fn a_grant_charged_in_flight_is_counted_on_its_record_until_it_ends()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let node = l.record(rec).unwrap().budget;
        assert!(l.charge_in_flight(rec, node, 2));
        assert!(l.charge_in_flight(rec, node, 3));
        let r = l.record(rec).unwrap();
        assert_eq!(r.region_ids.zeroing(), 2);
        assert_eq!(r.region_ids.next(), RegionIds::FIRST.next());
        assert_eq!(budget::counts(&l.arena, node).own, 5);
        l.uncharge_in_flight(rec, node, 2);
        l.uncharge_in_flight(rec, node, 3);
        assert_eq!(l.record(rec).unwrap().region_ids, RegionIds::FIRST);
        assert_eq!(budget::counts(&l.arena, node).own, 0);
        // A slot that holds no record counts nothing and charges nothing.
        assert!(!l.charge_in_flight(node, node, 1));
        assert_eq!(budget::counts(&l.arena, node).own, 0);
    }

    #[test]
    fn a_charge_over_a_max_is_a_limit_and_lowering_it_reclaims_nothing()
    {
        let mut l = ledger_with_pool(1000);
        let parent = l
            .insert_process(
                1,
                NodeSpec {
                    parent: NODE_NULL,
                    max: 10,
                    reserve: false,
                },
            )
            .unwrap();
        let child = l
            .insert_process(
                2,
                NodeSpec {
                    parent: l.record(parent).unwrap().budget,
                    max: NO_MAX,
                    reserve: false,
                },
            )
            .unwrap();
        assert!(
            l.push_grant(child, 1, 6, 0x1000, UNMAPPED, GrantCharge::Own)
                .is_some()
        );
        // The ancestor's max limits the child, which has none of its own.
        assert_eq!(l.admit(child, 4, 0, 0), Ok(()));
        assert_eq!(l.admit(child, 5, 0, 0), Err(ChargeError::Limit));
        assert_eq!(l.admit(parent, 5, 0, 0), Err(ChargeError::Limit));
        // Lowering the child's max below its usage keeps the usage and
        // refuses every new charge.
        l.set_max(child, 2);
        assert_eq!(usage(&l, child), (6, 6));
        assert_eq!(l.admit(child, 1, 0, 0), Err(ChargeError::Limit));
        assert_eq!(l.budget(child).map(|b| b.max), Some(2));
    }

    #[test]
    fn a_reserve_node_is_served_after_an_ordinary_client_drains_the_pool()
    {
        let mut l = ledger_with_pool(640);
        let reserve = reserve_pages(640);
        let core = l.insert_process(1, NodeSpec::TOP_RESERVE).unwrap();
        let client = l.insert_process(2, NodeSpec::TOP).unwrap();
        let take = |l: &mut Ledger<VecStore, VecWords>, rec, pages: u32| {
            l.admit(rec, u64::from(pages), 0, reserve)?;
            let grant = l
                .pool
                .select(&mut l.arena, pages, crate::Fit::Contiguous, |cap, _| {
                    Some(cap + 1)
                })
                .unwrap();
            let (cap, pages, phys) = grant.entries[0];
            l.push_grant(rec, cap, pages, phys, UNMAPPED, GrantCharge::Own)
                .unwrap();
            Ok(())
        };
        assert_eq!(reserve, 10);
        // The client drains every page outside the reserve, and no more.
        assert_eq!(take(&mut l, client, 631), Err(ChargeError::Reserve));
        assert_eq!(take(&mut l, client, 630), Ok(()));
        assert_eq!(l.pool.free_pages(), reserve);
        assert_eq!(take(&mut l, client, 1), Err(ChargeError::Reserve));
        // The core's charge is served from the reserve.
        assert_eq!(take(&mut l, core, 10), Ok(()));
        assert_eq!(l.pool.free_pages(), 0);
        assert_eq!(usage(&l, core), (reserve, reserve));
    }

    #[test]
    fn insert_process_refuses_a_reserve_child_of_a_client_unchanged()
    {
        let mut l = ledger();
        let client = l.insert_process(1, NodeSpec::TOP).unwrap();
        let free = l.arena.free_count();
        let spec = NodeSpec {
            parent: l.record(client).unwrap().budget,
            max: NO_MAX,
            reserve: true,
        };
        assert_eq!(l.insert_process(2, spec), Err(NodeError::Parent));
        assert_eq!(l.arena.free_count(), free);
        assert!(l.find(2).is_none());
        // One slot short of the record and its node: refused whole.
        fill_arena_but(&mut l, 1);
        assert_eq!(l.insert_process(3, NodeSpec::TOP), Err(NodeError::NoSlot));
        assert_eq!(l.arena.available(), 1);
    }
    /// Take a run of `pages` pages from the pool as `fit` selects it.
    fn take(l: &mut Ledger<VecStore, VecWords>, pages: u32, fit: crate::Fit) -> (u64, u32, u64)
    {
        let grant = l
            .pool
            .select(&mut l.arena, pages, fit, |cap, _| Some(cap + 1))
            .unwrap();
        grant.entries[0]
    }

    /// Back chunk `c` of the region `reg` of `rec` at `BASE` whole, from the pool.
    fn back_whole(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, reg: NodeIdx, c: u64)
    {
        let (cap, pages, phys) = take(l, 16, crate::Fit::Contiguous);
        l.back_chunk(rec, reg, frame(cap, pages, phys, BASE + c * CHUNK))
            .unwrap();
    }

    /// [`ledger_with_pool`], with room in the arena for a few hundred slots.
    fn roomy_ledger(pages: u64) -> Ledger<VecStore, VecWords>
    {
        let mut l = ledger_with_pool(pages);
        for _ in 0..9
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        l
    }

    /// Check every budget node's evictable resident counts
    /// ([`budget::BudgetCells`]) against the resident chunks of the records of its
    /// subtree.
    fn check_resident(l: &Ledger<VecStore, VecWords>)
    {
        let slots = l.arena.pages() * crate::SLOTS_PER_PAGE;
        for node in (0..slots).filter(|&i| budget::node(&l.arena, i).is_some())
        {
            let mut want = (0, 0);
            for idx in 0..slots
            {
                let Node::Process(r) = l.arena.get(idx).node
                else
                {
                    continue;
                };
                if !in_subtree(l, r.budget, node)
                {
                    continue;
                }
                let mut reg = l.first_region(idx).unwrap_or(NODE_NULL);
                while let Some(have) = l.region_node(reg)
                {
                    if let Some((_, commit)) = l.resident_class(idx, &have)
                    {
                        let height = chunk::table_height(chunk_count(&have.region()));
                        let mut pages = 0;
                        let mut from = 0;
                        while let Some((i, e)) =
                            chunk::next_entry(&l.arena, have.table, height, from)
                        {
                            pages += resident_pages(e);
                            from = i + 1;
                        }
                        match commit
                        {
                            Commit::Committed => want.1 += pages,
                            Commit::Uncommitted => want.0 += pages,
                        }
                    }
                    reg = aa::after::<RegionNode, _>(&l.arena, r.region_root, reg)
                        .unwrap_or(NODE_NULL);
                }
            }
            let r = budget::counts(&l.arena, node);
            assert_eq!((r.resident, r.resident_committed), want, "node {node}");
        }
    }

    /// Whether the budget node `node` is `cur` or one of its ancestors.
    fn in_subtree(l: &Ledger<VecStore, VecWords>, mut cur: NodeIdx, node: NodeIdx) -> bool
    {
        while let Some(b) = budget::node(&l.arena, cur)
        {
            if cur == node
            {
                return true;
            }
            cur = b.parent;
        }
        false
    }

    /// The pool's pages wherever they are: free, in the store, in a run a
    /// record or a chunk holds, or deferred. Every page the tests take comes
    /// from the pool, so this stays the pool's total. Checks `held_pages`
    /// against the frame records and the deferred list's count against its
    /// runs, so the accounts `QUERY_POOL_STATUS` reports sum to the pool's
    /// total, and checks `store_pages`
    /// against the store runs of every compressed chunk, `swapped_pages`
    /// against the pages of every swapped chunk, `raw_chunks` against the
    /// raw chunks waiting for a slot, and every node's evictable resident
    /// counts ([`check_resident`]).
    fn pool_pages(l: &Ledger<VecStore, VecWords>) -> u64
    {
        check_resident(l);
        let mut frames = 0;
        let mut deferred = 0;
        let mut store = 0;
        let mut swapped = 0;
        let mut lent = 0;
        let mut raw = 0;
        for idx in 0..l.arena.pages() * crate::SLOTS_PER_PAGE
        {
            match l.arena.get(idx).node
            {
                Node::Frame(f) => frames += u64::from(f.page_count),
                Node::Deferred(d) => deferred += d.run.page_count,
                Node::Region(have) =>
                {
                    swapped += swapped_in(l, &have);
                    lent += lent_in(l, &have);
                    raw += raw_in(l, &have);
                    let height = chunk::table_height(chunk_count(&have.region()));
                    for c in 0..chunk_count(&have.region())
                    {
                        l.for_each_store_run(chunk::entry(&l.arena, have.table, height, c), |r| {
                            store += r.page_count;
                        });
                    }
                }
                // Free runs count in `free_pages`, store runs on their chunk.
                Node::Free
                | Node::Run(_)
                | Node::Pooled(_)
                | Node::Budget(_)
                | Node::Process(_)
                | Node::Caps(_)
                | Node::Commit(_)
                | Node::Handle(_)
                | Node::Limit(_)
                | Node::Badge(_)
                | Node::Owned(_)
                | Node::Disk(_)
                | Node::Object(_)
                | Node::ZeroFrame(_)
                | Node::Reclaim(_)
                | Node::Cache(_)
                | Node::Grant(_)
                | Node::Cells(_)
                | Node::Holder(_)
                | Node::Reserve(_)
                | Node::ChunkDir(_)
                | Node::Chunk(_) => (),
            }
        }
        assert_eq!(l.store_pages(), store);
        assert_eq!(l.swapped_pages(), swapped);
        assert_eq!(l.lent_pages(), lent);
        assert_eq!(l.raw_chunks(), raw);
        assert_eq!(l.held_pages(), frames + l.in_flight.load(Ordering::Relaxed));
        assert_eq!(l.deferred.pages(), deferred);
        l.pool.free_pages() + store + frames + l.in_flight.load(Ordering::Relaxed) + deferred
    }

    /// A store run of `pages` pages taken from the pool.
    fn store_run(l: &mut Ledger<VecStore, VecWords>, pages: u32) -> FreeRun
    {
        let (cap_slot, pages, phys_base) = take(l, pages, crate::Fit::Contiguous);
        FreeRun {
            cap_slot,
            page_count: u64::from(pages),
            phys_base,
        }
    }

    /// Evict chunk `c` of the region `reg` of `rec` at `BASE` under the job
    /// slot `job` into a store of `pages` pages taken from the pool.
    fn swap_out(
        l: &mut Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        c: u64,
        job: u8,
        pages: u32,
    )
    {
        let va = BASE + c * CHUNK;
        l.begin_evict(rec, reg, va, job, None).unwrap();
        let store: Vec<FreeRun> = (pages > 0)
            .then(|| store_run(l, pages))
            .into_iter()
            .collect();
        l.finish_evict(rec, reg, va, job, &store, pool_all).unwrap();
    }

    /// A roomy ledger with a record holding an uncommitted region of four
    /// chunks at `BASE`, the first `backed` backed whole from the pool.
    fn swap_ledger(backed: u64) -> (Ledger<VecStore, VecWords>, NodeIdx, NodeIdx)
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        for c in 0..backed
        {
            back_whole(&mut l, rec, reg, c);
        }
        (l, rec, reg)
    }

    #[test]
    fn the_eviction_count_moves_only_when_an_eviction_begins()
    {
        let (mut l, rec, reg) = swap_ledger(2);
        assert_eq!(l.evictions(), 0);
        l.begin_evict(rec, reg, BASE, 1, None).unwrap();
        assert_eq!(l.evictions(), 1);
        // A refusal and a cancel move nothing: a chunk already evicting, an
        // unbacked chunk, a page outside the region.
        assert!(matches!(
            l.begin_evict(rec, reg, BASE, 2, None),
            Err(SwapError::Chunk(_))
        ));
        assert!(matches!(
            l.begin_evict(rec, reg, BASE + 2 * CHUNK, 2, None),
            Err(SwapError::Chunk(_))
        ));
        assert_eq!(
            l.begin_evict(rec, reg, BASE + 4 * CHUNK, 2, None),
            Err(SwapError::NoRegion)
        );
        l.cancel_evict(rec, reg, BASE).unwrap();
        assert_eq!(l.evictions(), 1);
        // An eviction begun and stored moves it once.
        swap_out(&mut l, rec, reg, 1, 2, 2);
        assert_eq!(l.evictions(), 2);
        // The cancelled chunk, resident again, begins another.
        l.begin_evict(rec, reg, BASE, 3, None).unwrap();
        assert_eq!(l.evictions(), 3);
    }

    #[test]
    fn an_evicted_chunk_keeps_its_charge_and_a_restore_returns_its_store()
    {
        let (mut l, rec, reg) = swap_ledger(2);
        let total = pool_pages(&l);
        assert_eq!(usage(&l, rec).0, 32);
        let resident = l.chunk_at(reg, BASE);
        let evicting = l.begin_evict(rec, reg, BASE + PAGE_SIZE, 3, None).unwrap();
        assert_eq!(evicting.state(), ChunkState::Evicting);
        assert_eq!(evicting.job(), Some(3));
        assert_eq!(evicting.runs(), resident.runs());
        // Refusals change nothing: a chunk already evicting, an unbacked
        // chunk, a slot that is not the record's region, a page outside it.
        assert!(matches!(
            l.begin_evict(rec, reg, BASE, 4, None),
            Err(SwapError::Chunk(_))
        ));
        assert!(matches!(
            l.begin_evict(rec, reg, BASE + 2 * CHUNK, 4, None),
            Err(SwapError::Chunk(_))
        ));
        assert_eq!(
            l.begin_evict(rec, rec, BASE, 4, None),
            Err(SwapError::NoRegion)
        );
        assert_eq!(
            l.begin_evict(rec, reg, BASE + 4 * CHUNK, 4, None),
            Err(SwapError::NoRegion)
        );
        assert_eq!(l.chunk_at(reg, BASE), evicting);
        // A completion under another job slot is stale.
        let store = [store_run(&mut l, 2)];
        assert_eq!(
            l.finish_evict(rec, reg, BASE, 4, &store, pool_all),
            Err(SwapError::Stale)
        );
        assert_eq!(l.chunk_at(reg, BASE), evicting);
        // The runs return to the pool; the store holds two pages; the charge
        // stays.
        assert_eq!(l.finish_evict(rec, reg, BASE, 3, &store, pool_all), Ok(16));
        let compressed = l.chunk_at(reg, BASE);
        assert_eq!(compressed.state(), ChunkState::Compressed);
        assert_eq!(compressed.backed(), 0xFFFF);
        assert_eq!(l.store_pages(), 2);
        assert_eq!(l.swapped_pages(), 16);
        assert_eq!(l.swapped_of(rec), 16);
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
        let mut seen = Vec::new();
        l.for_each_store_run(compressed, |r| seen.push(*r));
        assert_eq!(seen, store);
        // A restore needs runs that back exactly the chunk's pages.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        for bad in [
            frame(cap, pages, phys, BASE + PAGE_SIZE),
            frame(cap, pages - 1, phys, BASE),
            frame(cap, pages, phys, BASE + 0x800),
            frame(cap, pages, phys, BASE - CHUNK),
        ]
        {
            assert_eq!(
                l.restore_chunk(rec, reg, BASE, &[bad]),
                Err(SwapError::Runs),
                "{bad:?}"
            );
        }
        let halves = [
            frame(cap, 8, phys, BASE),
            frame(cap, 8, phys, BASE + 4 * PAGE_SIZE),
        ];
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &halves),
            Err(SwapError::Runs)
        );
        assert!(matches!(
            l.restore_chunk(
                rec,
                reg,
                BASE + CHUNK,
                &[frame(cap, pages, phys, BASE + CHUNK)]
            ),
            Err(SwapError::Chunk(_))
        ));
        assert_eq!(l.chunk_at(reg, BASE), compressed);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(2)
        );
        let back = l.chunk_at(reg, BASE);
        assert_eq!(back.state(), ChunkState::Resident);
        assert_eq!(back.backed(), 0xFFFF);
        let mut runs = Vec::new();
        l.for_each_run(back, |f| runs.push(f.cap_slot));
        assert_eq!(runs, [cap]);
        assert_eq!(l.store_pages(), 0);
        assert_eq!(l.swapped_pages(), 0);
        assert_eq!(l.swapped_of(rec), 0);
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn growth_leaves_the_restore_headroom_while_chunks_are_compressed()
    {
        // A pool of 1280 pages: a reserve of 20.
        const TOTAL: u64 = 1280;
        let reserve = reserve_pages(TOTAL);
        let (mut l, rec, reg) = swap_ledger(2);
        let core = l.insert_process(2, NodeSpec::TOP_RESERVE).unwrap();
        assert_eq!(l.growth_floor(TOTAL), reserve);
        // Admission against the floor: a node outside the reserve leaves it,
        // a reserve node may take every free page.
        let at_floor = |l: &Ledger<VecStore, VecWords>| {
            let floor = l.growth_floor(TOTAL);
            let free = l.uncommitted_free();
            assert_eq!(l.admit(rec, free - floor, 0, floor), Ok(()));
            assert_eq!(
                l.admit(rec, free - floor + 1, 0, floor),
                Err(ChargeError::Reserve)
            );
            assert_eq!(l.admissible(rec, free, floor), Ok(free - floor));
            assert_eq!(l.admit(core, free, 0, floor), Ok(()));
            floor
        };
        assert_eq!(at_floor(&l), reserve);
        // One chunk compressed: the headroom is its 16 pages.
        l.begin_evict(rec, reg, BASE, 1, None).unwrap();
        let store = [store_run(&mut l, 2)];
        assert_eq!(l.finish_evict(rec, reg, BASE, 1, &store, pool_all), Ok(16));
        assert_eq!(at_floor(&l), reserve + 16);
        // Two: 32 swapped pages, the headroom held at the reserve's 20.
        l.begin_evict(rec, reg, BASE + CHUNK, 2, None).unwrap();
        let store = [store_run(&mut l, 2)];
        assert_eq!(
            l.finish_evict(rec, reg, BASE + CHUNK, 2, &store, pool_all),
            Ok(16)
        );
        assert_eq!(l.swapped_pages(), 32);
        assert_eq!(at_floor(&l), 2 * reserve);
        // Each restore lowers it with the swapped pages.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(2)
        );
        assert_eq!(at_floor(&l), reserve + 16);
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(
                rec,
                reg,
                BASE + CHUNK,
                &[frame(cap, pages, phys, BASE + CHUNK)]
            ),
            Ok(2)
        );
        assert_eq!(at_floor(&l), reserve);
    }

    #[test]
    fn a_fault_cancels_an_eviction_and_a_completion_after_it_or_a_teardown_is_stale()
    {
        let (mut l, rec, reg) = swap_ledger(2);
        let total = pool_pages(&l);
        let resident = l.chunk_at(reg, BASE);
        l.begin_evict(rec, reg, BASE, 1, None).unwrap();
        assert_eq!(l.cancel_evict(rec, reg, BASE), Ok(resident));
        assert_eq!(l.chunk_at(reg, BASE), resident);
        assert!(matches!(
            l.cancel_evict(rec, reg, BASE),
            Err(SwapError::Chunk(_))
        ));
        let store = [store_run(&mut l, 1)];
        assert_eq!(
            l.finish_evict(rec, reg, BASE, 1, &store, pool_all),
            Err(SwapError::Stale)
        );
        // Evicted again under another job, the first job's completion is
        // still stale.
        l.begin_evict(rec, reg, BASE, 2, None).unwrap();
        assert_eq!(
            l.finish_evict(rec, reg, BASE, 1, &store, pool_all),
            Err(SwapError::Stale)
        );
        // A discard frees the evicting chunk's runs; its completion is stale.
        assert_eq!(
            l.discard_range(rec, BASE, CHUNK, pool_all, no_split),
            Ok(16)
        );
        assert_eq!(l.chunk_at(reg, BASE), ChunkEntry::UNBACKED);
        assert_eq!(
            l.finish_evict(rec, reg, BASE, 2, &store, pool_all),
            Err(SwapError::Stale)
        );
        assert_eq!(usage(&l, rec).0, 16);
        // An unregister frees the region; a completion then finds none.
        l.begin_evict(rec, reg, BASE + CHUNK, 3, None).unwrap();
        assert!(l.remove_region(rec, reg, pool_all).is_some());
        assert_eq!(
            l.finish_evict(rec, reg, BASE + CHUNK, 3, &store, pool_all),
            Err(SwapError::NoRegion)
        );
        assert_eq!(usage(&l, rec).0, 0);
        assert_eq!(l.store_pages(), 0);
        // The refused store run stays the caller's.
        assert_eq!(pool_pages(&l) + store[0].page_count, total);
    }

    #[test]
    fn a_teardown_returns_each_compressed_chunks_store_and_releases_its_charge()
    {
        let (mut l, rec, reg) = swap_ledger(4);
        let total = pool_pages(&l);
        swap_out(&mut l, rec, reg, 0, 1, 1);
        swap_out(&mut l, rec, reg, 1, 2, 3);
        // An all-zero chunk is the empty stream, which takes no store page.
        swap_out(&mut l, rec, reg, 2, 3, 0);
        assert_eq!(l.store_pages(), 4);
        assert_eq!(l.swapped_pages(), 48);
        assert_eq!(usage(&l, rec).0, 64);
        assert_eq!(pool_pages(&l), total);
        // A discard of the first chunk.
        assert_eq!(
            l.discard_range(rec, BASE, CHUNK, pool_all, no_split),
            Ok(16)
        );
        assert_eq!(l.store_pages(), 3);
        assert_eq!(l.swapped_of(rec), 32);
        assert_eq!(usage(&l, rec).0, 48);
        assert_eq!(pool_pages(&l), total);
        // An unregister of the region: the store, the compressed chunks' charge,
        // and the resident chunk's run.
        assert!(l.remove_region(rec, reg, pool_all).is_some());
        assert_eq!(l.store_pages(), 0);
        assert_eq!(l.swapped_pages(), 0);
        assert_eq!(l.swapped_of(rec), 0);
        assert_eq!(usage(&l, rec).0, 0);
        assert_eq!(pool_pages(&l), total);
        // A process's teardown frees its compressed chunks' store.
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        back_whole(&mut l, rec, reg, 3);
        swap_out(&mut l, rec, reg, 3, 4, 2);
        assert_eq!(l.store_pages(), 2);
        assert!(l.remove_process(1, pool_all, |_| ()).is_some());
        assert_eq!(l.store_pages(), 0);
        assert_eq!(l.swapped_pages(), 0);
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn outside_a_short_draw_a_slice_keeps_and_orders_its_victims_by_the_preference_rule()
    {
        use crate::short_draw::Selection;
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(rec, 7);
        register_slots(&mut l, 64);
        let open = l
            .add_region(rec, region(BASE, 3 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let com = l
            .add_region(rec, region(BASE + 4 * CHUNK, 2 * CHUNK), Commit::Committed)
            .unwrap();
        let tail = l
            .add_region(
                rec,
                region(BASE + 8 * CHUNK, 2 * CHUNK),
                Commit::Uncommitted,
            )
            .unwrap();
        for c in 0..3
        {
            back_whole(&mut l, rec, open, c);
        }
        back_whole(&mut l, rec, com, 4);
        back_whole(&mut l, rec, com, 5);
        back_whole(&mut l, rec, tail, 8);
        let mut harvest = |_: u64, _: u64, _: u64, _: &mut [u8]| true;
        // Every chunk, in the order a sweep finds it.
        let mut all = [Victim::default(); 8];
        let n = l.sweep(&mut ClockHand::default(), 1000, &mut harvest, &mut all, 0);
        assert_eq!(n, 6);
        let all = &all[..n];
        // The rule a slice applies outside a short draw: once the list is
        // full, a victim of a preferred region takes the place of the first of
        // a region not preferred, and the job slots take the list in order.
        let prefer = |reg: NodeIdx| reg == com;
        for size in 1..=6
        {
            let mut expect = Vec::new();
            for v in all
            {
                if expect.len() < size
                {
                    expect.push(*v);
                }
                else if prefer(v.reg)
                    && let Some(at) = expect.iter().position(|k: &Victim| !prefer(k.reg))
                {
                    expect[at] = *v;
                }
            }
            let mut victims = [Victim::default(); 6];
            let rank = |_: &Ledger<VecStore, VecWords>, v: &Victim| u8::from(prefer(v.reg));
            let found = l.sweep_ranked(
                &mut ClockHand::default(),
                1000,
                &mut harvest,
                &mut victims[..size],
                0,
                rank,
            );
            let found = &mut victims[..found];
            Selection::Sweep.order(found, |v| rank(&l, v));
            assert_eq!(found, &expect[..], "a list of {size}");
        }
    }

    #[test]
    fn a_full_sweep_gives_a_victim_of_a_preferred_region_the_place_of_another()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(rec, 7);
        register_slots(&mut l, 64);
        let open = l
            .add_region(rec, region(BASE, 2 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let com = l
            .add_region(rec, region(BASE + 4 * CHUNK, 2 * CHUNK), Commit::Committed)
            .unwrap();
        for c in 0..2
        {
            back_whole(&mut l, rec, open, c);
        }
        back_whole(&mut l, rec, com, 4);
        let mut harvest = |_: u64, _: u64, _: u64, _: &mut [u8]| true;
        let mut victims = [Victim::default(); 1];
        // In address order the uncommitted region's first chunk fills the
        // array.
        let mut hand = ClockHand::default();
        assert_eq!(l.sweep(&mut hand, 1000, &mut harvest, &mut victims, 0), 1);
        assert_eq!((victims[0].reg, victims[0].page_base), (open, BASE));
        // Preferring the committed region, its chunk takes that place.
        let mut hand = ClockHand::default();
        let rank = |_: &Ledger<VecStore, VecWords>, v: &Victim| u8::from(v.reg == com);
        assert_eq!(
            l.sweep_ranked(&mut hand, 1000, &mut harvest, &mut victims, 0, rank),
            1
        );
        assert_eq!(
            (victims[0].reg, victims[0].page_base),
            (com, BASE + 4 * CHUNK)
        );
    }

    /// A ledger of a pool of `total` pages, its reserve four chunks, holding
    /// a record with three uncommitted chunks at `BASE`, short of a full
    /// restore headroom, and a committed region from `BASE + 8 * CHUNK` drawn
    /// down until its draw room is short of a chunk, a draw then found short
    /// (a held commit overrun). Returns the record, the uncommitted and
    /// committed regions, and the chunk after the last committed one backed.
    fn short_draw_ledger(total: u64) -> (Ledger<VecStore, VecWords>, [NodeIdx; 3], u64)
    {
        let mut l = roomy_ledger(total);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(rec, 7);
        register_slots(&mut l, total);
        let open = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let com = l
            .add_region(
                rec,
                region(BASE + 8 * CHUNK, 256 * CHUNK),
                Commit::Committed,
            )
            .unwrap();
        for c in 0..3
        {
            back_whole(&mut l, rec, open, c);
        }
        let mut c = 8;
        while l.draw_room(l.draw_floor(total)) >= 16
        {
            back_whole(&mut l, rec, com, c);
            c += 1;
        }
        l.note_short_draw(None);
        (l, [rec, open, com], c)
    }

    #[test]
    fn an_idle_chunk_its_node_floor_keeps_does_not_hold_off_a_hot_victim()
    {
        let total = 4096;
        let (mut l, _, _) = short_draw_ledger(total);
        let band = crate::band(total).max(16);
        // Another process's two idle committed chunks, under a floor that
        // lets the clock sweep its node but keeps either chunk from eviction.
        let b = l.insert_process(2, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(b, 8);
        let b_reg = l
            .add_region(b, region(BASE, 2 * CHUNK), Commit::Committed)
            .unwrap();
        back_whole(&mut l, b, b_reg, 0);
        back_whole(&mut l, b, b_reg, 1);
        let b_node = l.record(b).unwrap().budget;
        l.set_node_reclaim(b_node, 20, 100);
        assert!(!l.above_floor(b, b_reg, BASE));
        // The writer touches every chunk of its own.
        let mut harvest = |aspace: u64, _: u64, _: u64, bitmap: &mut [u8]| {
            if aspace == 7
            {
                bitmap.fill(0xff);
            }
            true
        };
        let mut victims = [Victim::default(); 8];
        let mut found_b = false;
        for _ in 0..3
        {
            let mut hand = ClockHand::default();
            let found = l.sweep(&mut hand, 100_000, &mut harvest, &mut victims, 1);
            for v in &victims[..found]
            {
                found_b |= v.rec == b;
                let w = l.weigh(v, total, PressureLevel::Critical, band);
                assert!(!w.opens);
                l.note_found(&w);
            }
        }
        // The floored chunks are found, and the wait for a hot victim ends
        // all the same.
        assert!(found_b);
        assert!(l.short_draw_takes_hot());
    }

    #[test]
    fn a_short_draw_with_no_cold_chunk_opens_its_room_with_a_younger_committed_one()
    {
        use crate::short_draw::{Take, take, warm_budget};
        let total = 4096;
        let (mut l, [rec, open, com], drawn) = short_draw_ledger(total);
        let band = crate::band(total).max(16);
        assert!(l.frames_short(l.growth_floor(total), band));
        assert!(!l.short_draw_takes_hot());
        // The uncommitted chunks are evicted, none for the draw, so none lent:
        // each raised the committed draws' floor with the free pages, and the
        // room stays short.
        let room = l.draw_room(l.draw_floor(total));
        assert!(room < 16);
        for (c, job) in (0..3).zip(1..)
        {
            swap_out(&mut l, rec, open, c, job, 0);
            assert_eq!(l.draw_room(l.draw_floor(total)), room);
        }
        assert_eq!(l.lent_pages(), 0);
        // The writer touches every committed chunk between sweeps.
        let com_va = BASE + 8 * CHUNK..BASE + 264 * CHUNK;
        let mut harvest = |_: u64, va: u64, _: u64, bitmap: &mut [u8]| {
            if com_va.contains(&va)
            {
                bitmap.fill(0xff);
            }
            true
        };
        let weigh = |l: &Ledger<VecStore, VecWords>, v: &Victim| {
            l.weigh(v, total, PressureLevel::Critical, band)
        };
        let rank = |l: &Ledger<VecStore, VecWords>, v: &Victim| weigh(l, v).rank();
        // Two whole passes idle for a sweep find no victim: the clock alone
        // never serves the draw.
        let mut victims = [Victim::default(); 8];
        for _ in 0..2
        {
            let mut hand = ClockHand::default();
            let found = l.sweep_ranked(&mut hand, 100_000, &mut harvest, &mut victims, 1, rank);
            assert_eq!(found, 0);
        }
        // With a whole pass gone by finding no opening victim idle for a sweep,
        // the clock takes a committed chunk accessed since the last sweep, one
        // at a time within the room's deficit, until the room opens.
        assert!(l.short_draw_takes_hot());
        let mut evicted = 0;
        while l.draw_room(l.draw_floor(total)) < 16
        {
            let mut hand = ClockHand::default();
            let found = l.sweep_ranked(&mut hand, 100_000, &mut harvest, &mut victims, 0, rank);
            let budget = warm_budget(l.draw_room(l.draw_floor(total)), 16, 0);
            let v = *victims[..found]
                .iter()
                .find(|v| take(weigh(&l, v), budget) == Take::Warm)
                .unwrap();
            // Without a short draw's budget the same victim is no job.
            assert_eq!(take(weigh(&l, &v), 0), Take::No);
            let c = (v.page_base - BASE) / CHUNK;
            assert!(v.reg == com && (8..drawn).contains(&c));
            swap_out(&mut l, rec, com, c, 4, 4);
            evicted += 1;
            assert!(evicted <= 2);
        }
        // A chunk the short draw protects is not taken.
        let spare = BASE + 8 * CHUNK;
        l.note_short_draw(Some((com, spare)));
        let v = Victim {
            rec,
            reg: com,
            page_base: spare,
        };
        assert_eq!(take(weigh(&l, &v), 1), Take::No);
        l.clear_short_draw();
        assert!(!l.short_draw_protects(com, spare));
    }

    /// Evict chunk `c` of the region `reg` of `rec` at `BASE` under the job
    /// slot `job` for a committed draw that found too few free pages in a pool
    /// of `total` pages, its store taking `pages` pages, and return whether
    /// it was lent.
    fn evict_for_draw(
        l: &mut Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        reg: NodeIdx,
        c: u64,
        job: u8,
        pages: u32,
        total: u64,
    ) -> bool
    {
        let va = BASE + c * CHUNK;
        let evicting = l.begin_evict(rec, reg, va, job, Some(total)).unwrap();
        let store: Vec<FreeRun> = (pages > 0)
            .then(|| store_run(l, pages))
            .into_iter()
            .collect();
        l.finish_evict(rec, reg, va, job, &store, pool_all).unwrap();
        assert_eq!(l.chunk_at(reg, va).is_lent(), evicting.is_lent());
        evicting.is_lent()
    }

    // Defect guarded: with no swap slot registered, an eviction for a short
    // committed draw lent its uncommitted chunk, whose restore, a committed
    // draw, then took any free page, the reserve's and `promised`'s included.
    #[test]
    fn no_chunk_is_lent_while_no_swap_slot_is_registered()
    {
        let total = 4096;
        let mut l = roomy_ledger(total);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let open = l
            .add_region(rec, region(BASE, 2 * CHUNK), Commit::Uncommitted)
            .unwrap();
        back_whole(&mut l, rec, open, 0);
        back_whole(&mut l, rec, open, 1);
        l.note_short_draw(None);
        assert!(!l.overcommits());
        assert!(!l.lends(rec, open, total) && !l.evicting_opens(rec, open, total));
        assert!(!evict_for_draw(&mut l, rec, open, 0, 1, 0, total));
        assert_eq!(l.lent_pages(), 0);
        // Once a swap service registers slots, the same eviction lends.
        register_slots(&mut l, total);
        assert!(l.lends(rec, open, total) && l.evicting_opens(rec, open, total));
        assert!(evict_for_draw(&mut l, rec, open, 1, 2, 0, total));
    }

    // Defect guarded: with a committed draw short, nothing swapped and only
    // uncommitted chunks evictable, an uncommitted chunk's eviction raised the
    // committed draws' floor by every page it freed, so no eviction opened the
    // draw room, the clock took no victim, and the draw stayed a commit
    // overrun.
    #[test]
    fn a_short_draw_with_only_uncommitted_chunks_evictable_opens_its_room_by_lending_one()
    {
        use crate::short_draw::{Take, take, warm_budget};
        let total = 4096;
        let (mut l, [rec, open, com], _) = short_draw_ledger(total);
        let (mut m, [m_rec, m_open, _], _) = short_draw_ledger(total);
        let band = crate::band(total).max(16);
        assert_eq!(l.swapped_pages(), 0);
        let room = l.draw_room(l.draw_floor(total));
        assert!(room < 16);
        // The writer touches every committed chunk between sweeps: the clock
        // finds the uncommitted chunks alone, and each is a victim of the draw.
        let com_va = BASE + 8 * CHUNK..BASE + 264 * CHUNK;
        let mut harvest = |_: u64, va: u64, _: u64, bitmap: &mut [u8]| {
            if com_va.contains(&va)
            {
                bitmap.fill(0xff);
            }
            true
        };
        let mut victims = [Victim::default(); 8];
        let mut hand = ClockHand::default();
        let found = l.sweep(&mut hand, 100_000, &mut harvest, &mut victims, 1);
        assert_eq!(found, 3);
        for v in &victims[..found]
        {
            let w = l.weigh(v, total, PressureLevel::Critical, band);
            assert!(v.reg == open && w.opens && w.background);
            assert_ne!(take(w, warm_budget(room, 16, 0)), Take::No);
        }
        // A committed chunk is never lent: its eviction moves no floor.
        assert!(l.lends(rec, open, total) && !l.lends(rec, com, total));
        // Evicted for the draw, the chunk is lent: the free pages rise by its
        // frames, the committed draws' floor stays, and the room opens. Evicted
        // otherwise (`m`), the floor rises with the free pages.
        assert!(evict_for_draw(&mut l, rec, open, 0, 1, 0, total));
        swap_out(&mut m, m_rec, m_open, 0, 1, 0);
        assert!(!m.chunk_at(m_open, BASE).is_lent());
        assert_eq!((l.lent_pages(), m.lent_pages()), (16, 0));
        assert_eq!(l.draw_room(l.draw_floor(total)), room + 16);
        assert_eq!(m.draw_room(m.draw_floor(total)), room);
        assert_eq!(l.draw_floor(total) + 16, m.draw_floor(total));
        // Nothing else reads the loan: growth's floor counts the lent pages,
        // and `promised`, the committed swap and the allowance are as they
        // are for a chunk not lent.
        let facts = |l: &Ledger<VecStore, VecWords>| {
            (
                l.growth_floor(total),
                l.uncommitted_swapped(),
                l.uncommitted_free(),
                l.promised(),
                l.committed_swapped(),
                l.allowance(),
                l.pool.free_pages(),
            )
        };
        assert_eq!(facts(&l), facts(&m));
        assert_eq!(l.growth_floor(total), l.draw_floor(total) + 16);
        // Its restore is a committed draw; the chunk not lent's is not.
        assert!(l.restore_draws(open, l.chunk_at(open, BASE)));
        assert!(!m.restore_draws(m_open, m.chunk_at(m_open, BASE)));
        assert_eq!(pool_pages(&l), pool_pages(&m));
    }

    // The defect caught: memmgr not signalling the draw room's opening to the
    // registrations that asked for it, or signalling it short of a demand
    // chunk or on its closing, after a committed draw was found short (the
    // commit overrun the crash service holds until the opening), so the held
    // fault times out, or is resumed into another decline.
    #[test]
    fn a_short_draw_closes_the_draw_room_unsignalled_and_each_opening_is_signalled_once()
    {
        let total = 4096;
        let (mut l, [rec, open, _], _) = short_draw_ledger(total);
        l.set_pressure(
            rec,
            40,
            PressureBits {
                level: 0b01,
                draw_room: 0b10,
            },
        )
        .unwrap();
        // The draw room taken to 0 pages: the turn reads it closed, and its
        // closing is signalled to no one.
        let room = l.draw_room(l.draw_floor(total));
        if room > 0
        {
            take(&mut l, u32::try_from(room).unwrap(), crate::Fit::Contiguous);
        }
        assert_eq!(l.draw_room(l.draw_floor(total)), 0);
        let level = l.pressure_level(PressureLevel::Normal, total);
        let mut last = PressureState {
            level,
            draw_open: true,
        };
        let mut turn = |l: &mut Ledger<VecStore, VecWords>| {
            let now = l.pressure_state(last, total);
            let signal = last.signal(now);
            last = now;
            (now.draw_open, pressure_sends(l, signal))
        };
        assert_eq!(turn(&mut l), (false, vec![]));
        // An eviction for the draw lends an uncommitted chunk and frees its
        // frames: the room is a demand chunk, open, and the opening is
        // signalled with the draw-room bits, once.
        assert!(evict_for_draw(&mut l, rec, open, 0, 1, 0, total));
        assert_eq!(l.draw_room(l.draw_floor(total)), 16);
        assert_eq!(turn(&mut l), (true, vec![(40, 0b10)]));
        assert_eq!(turn(&mut l), (true, vec![]));
        // A page short of a demand chunk is closed again, unsignalled, and the
        // next opening is signalled again.
        take(&mut l, 1, crate::Fit::Contiguous);
        assert_eq!(turn(&mut l), (false, vec![]));
        assert!(evict_for_draw(&mut l, rec, open, 1, 2, 0, total));
        assert_eq!(turn(&mut l), (true, vec![(40, 0b10)]));
        assert_eq!(l.pressure_level(level, total), level);
    }

    // Defect guarded: a chunk of a process that declared itself undebuggable
    // was lent to a short committed draw, and memmgr's code-11 decline of its
    // restore killed the crash service, or held a process it waits on.
    #[test]
    fn a_short_draw_lends_no_chunk_of_a_record_marked_no_lend()
    {
        let total = 4096;
        let (mut l, [rec, open, com], _) = short_draw_ledger(total);
        let (mut m, [m_rec, m_open, _], _) = short_draw_ledger(total);
        let band = crate::band(total).max(16);
        assert!(!l.no_lend(rec));
        mark_no_lend_all(&mut l, rec);
        assert!(l.no_lend(rec) && !l.no_lend(NODE_NULL));
        assert!(l.mark_no_lend(NODE_NULL, 0).is_none());
        let room = l.draw_room(l.draw_floor(total));
        // The clock finds the uncommitted chunks alone, as in the test above,
        // and none opens the draw room: not lent, its eviction would raise
        // the committed draws' floor by its pages. A committed chunk still
        // opens it.
        let com_va = BASE + 8 * CHUNK..BASE + 264 * CHUNK;
        let mut harvest = |_: u64, va: u64, _: u64, bitmap: &mut [u8]| {
            if com_va.contains(&va)
            {
                bitmap.fill(0xff);
            }
            true
        };
        let mut victims = [Victim::default(); 8];
        let mut hand = ClockHand::default();
        let found = l.sweep(&mut hand, 100_000, &mut harvest, &mut victims, 1);
        assert_eq!(found, 3);
        for v in &victims[..found]
        {
            let w = l.weigh(v, total, PressureLevel::Critical, band);
            assert!(v.reg == open && !w.opens && !w.background);
        }
        assert!(l.evicting_opens(rec, com, total) && !l.evicting_opens(rec, open, total));
        assert!(!l.lends(rec, open, total) && m.lends(m_rec, m_open, total));
        // Evicted for the draw, the chunk is not lent: the committed draws'
        // floor rises with the free pages, as for an eviction not made for a
        // draw (`m`), and its restore draws on the restore headroom.
        assert!(!evict_for_draw(&mut l, rec, open, 0, 1, 0, total));
        swap_out(&mut m, m_rec, m_open, 0, 1, 0);
        assert_eq!((l.lent_pages(), m.lent_pages()), (0, 0));
        assert_eq!(l.draw_floor(total), m.draw_floor(total));
        assert_eq!(l.draw_room(l.draw_floor(total)), room);
        assert!(!l.restore_draws(open, l.chunk_at(open, BASE)));
        assert_eq!(pool_pages(&l), pool_pages(&m));
    }

    #[test]
    fn marking_a_record_no_lend_unlends_its_lent_chunks_in_every_evicted_state()
    {
        let size = 4096;
        let mut l = roomy_ledger(size);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 6 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let other_reg = l
            .add_region(other, region(BASE, CHUNK), Commit::Uncommitted)
            .unwrap();
        for c in 0..6
        {
            back_whole(&mut l, rec, reg, c);
        }
        back_whole(&mut l, other, other_reg, 0);
        let total = pool_pages(&l);
        register_slots(&mut l, 8);
        let va = |c: u64| BASE + c * CHUNK;
        // Compressed (0), writing from its store (1), on disk (2), raw (3),
        // evicting (4) and lost (5), each lent; and another record's, lent.
        for (c, job) in [(0, 1), (1, 2), (2, 3), (5, 4)]
        {
            assert!(evict_for_draw(&mut l, rec, reg, c, job, 3, size));
        }
        let disk = l.begin_write(rec, reg, va(2), 1, 100, None).unwrap();
        l.finish_write(disk, pool_all).unwrap();
        let lost = l.begin_write(rec, reg, va(5), 4, 100, None).unwrap();
        l.finish_write(lost, pool_all).unwrap();
        l.lose_chunk(lost).unwrap();
        let writing = l.begin_write(rec, reg, va(1), 2, 100, None).unwrap();
        assert!(
            l.begin_evict(rec, reg, va(3), 3, Some(size))
                .unwrap()
                .is_lent()
        );
        l.finish_raw(rec, reg, va(3), 3).unwrap();
        assert!(
            l.begin_evict(rec, reg, va(4), 5, Some(size))
                .unwrap()
                .is_lent()
        );
        assert!(evict_for_draw(&mut l, other, other_reg, 0, 6, 3, size));
        let states: Vec<ChunkState> = (0..6).map(|c| l.chunk_at(reg, va(c)).state()).collect();
        assert_eq!(
            states,
            [
                ChunkState::Compressed,
                ChunkState::Writing,
                ChunkState::OnDisk,
                ChunkState::Raw,
                ChunkState::Evicting,
                ChunkState::Lost,
            ]
        );
        assert_eq!(l.lent_pages(), 5 * 16);
        assert_eq!(pool_pages(&l), total);
        // Regions below the lent chunks, more than one step visits: the first
        // step sets the mark and stops among them, leaving every lent chunk
        // lent, and none is lent anew while the walk is between steps.
        for k in 1..=u64::from(NO_LEND_VISITS) + 6
        {
            l.add_region(rec, region(k * PAGE_SIZE, PAGE_SIZE), Commit::Uncommitted)
                .unwrap();
        }
        let floor = l.draw_floor(size);
        let Some(NoLendStep::From(at)) = l.mark_no_lend(rec, 0)
        else
        {
            panic!("one step walked more regions than its bound");
        };
        assert_eq!(at, (u64::from(NO_LEND_VISITS) + 1) * PAGE_SIZE);
        assert!(l.no_lend(rec) && !l.lends(rec, reg, size));
        assert!((0..6).all(|c| l.chunk_at(reg, va(c)).is_lent()));
        assert_eq!(l.lent_pages(), 5 * 16);
        assert_eq!(l.draw_floor(size), floor);
        // The mark unlends each, in the step that reaches it: the four that
        // hold no frame of their own take their pages off `lent_pages`, the
        // raw and the evicting one had none counted. The other record's stays
        // lent.
        assert_eq!(l.mark_no_lend(rec, at), Some(NoLendStep::Done));
        assert!((0..6).all(|c| !l.chunk_at(reg, va(c)).is_lent()));
        assert!(l.chunk_at(other_reg, BASE).is_lent());
        assert_eq!(l.lent_pages(), 16);
        assert!(l.draw_floor(size) > floor);
        assert!(!l.restore_draws(reg, l.chunk_at(reg, va(0))));
        assert_eq!(pool_pages(&l), total);
        // Their later transitions count nothing as lent.
        l.finish_write(writing, pool_all).unwrap();
        let raw = l
            .begin_write(rec, reg, va(3), 3, RAW_LEN, Some(TAG))
            .unwrap();
        l.finish_write(raw, pool_all).unwrap();
        l.finish_evict(rec, reg, va(4), 5, &[], pool_all).unwrap();
        assert_eq!(l.lent_pages(), 16);
        assert_eq!(pool_pages(&l), total);
        // Teardown takes back no lent page of the marked record.
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!(l.lent_pages(), 16);
        l.remove_process(2, pool_all, |_| {}).unwrap();
        assert_eq!((l.lent_pages(), l.swapped_pages()), (0, 0));
        assert_eq!(l.pool.free_pages(), total);
    }

    #[test]
    fn lending_goes_on_past_a_full_restore_headroom_until_the_draws_headroom_fills()
    {
        let total = 4096;
        let r = reserve_pages(total);
        let mut l = roomy_ledger(total);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        register_slots(&mut l, total);
        let open = l
            .add_region(rec, region(BASE, 16 * CHUNK), Commit::Uncommitted)
            .unwrap();
        for c in 0..16
        {
            back_whole(&mut l, rec, open, c);
        }
        let pool = pool_pages(&l);
        // Lent chunks past growth's full restore headroom leave the committed
        // draws' empty, so lending goes on.
        let lent = r / 16 + 1;
        for c in 0..lent
        {
            assert!(evict_for_draw(&mut l, rec, open, c, 1, 0, total));
        }
        assert_eq!(l.lent_pages(), lent * 16);
        assert!(l.uncommitted_swapped() > r);
        assert_eq!((l.growth_floor(total), l.draw_floor(total)), (2 * r, r));
        assert!(l.lends(rec, open, total));
        // Chunks evicted not for a draw fill the committed draws' headroom; one
        // chunk short of the reserve, lending goes on.
        let unlent = r / 16 - 1;
        for c in lent..lent + unlent
        {
            swap_out(&mut l, rec, open, c, 1, 0);
        }
        let h_d = unlent * 16;
        assert_eq!(l.draw_floor(total), r + h_d);
        assert!(!l.draw_headroom_full(total) && l.lends(rec, open, total));
        assert_eq!(pool_pages(&l), pool);
        // Growth drained to its floor: the free frames are growth's floor,
        // and a lent chunk's restore, a committed draw, finds the reserve less
        // the draws' headroom above the draws' floor.
        while l.pool.selectable_pages() > l.growth_floor(total)
        {
            let excess = l.pool.selectable_pages() - l.growth_floor(total);
            take(
                &mut l,
                u32::try_from(excess.min(16)).unwrap(),
                crate::Fit::Contiguous,
            );
        }
        assert_eq!(l.pool.selectable_pages(), 2 * r);
        assert_eq!(l.draw_room(l.draw_floor(total)), r - h_d);
        let lent_chunk = l.chunk_at(open, BASE);
        assert!(lent_chunk.is_lent() && l.restore_draws(open, lent_chunk));
        assert!(l.draw_room(l.draw_floor(total)) >= 16);
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, open, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(0)
        );
        assert!(!l.chunk_at(open, BASE).is_lent());
        assert_eq!(l.lent_pages(), (lent - 1) * 16);
        assert_eq!(l.draw_floor(total), r + h_d);
        // The last chunk short of the reserve fills the draws' headroom: an
        // eviction for a draw then lends nothing.
        swap_out(&mut l, rec, open, lent + unlent, 1, 0);
        assert!(l.draw_headroom_full(total) && !l.lends(rec, open, total));
        assert!(!evict_for_draw(
            &mut l,
            rec,
            open,
            lent + unlent + 1,
            1,
            0,
            total
        ));
        assert_eq!(l.lent_pages(), (lent - 1) * 16);
        assert_eq!(l.draw_floor(total), 2 * r);
    }

    #[test]
    fn a_lent_chunk_stays_counted_through_every_transition_until_resident_or_freed()
    {
        let size = 4096;
        let mut l = roomy_ledger(size);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        for c in 0..4
        {
            back_whole(&mut l, rec, reg, c);
        }
        let total = pool_pages(&l);
        register_slots(&mut l, 8);
        let lent_of =
            |l: &Ledger<VecStore, VecWords>, c: u64| l.chunk_at(reg, BASE + c * CHUNK).is_lent();
        // An eviction not made for a draw lends nothing.
        swap_out(&mut l, rec, reg, 3, 1, 3);
        assert!(!lent_of(&l, 3));
        // A fault cancels a lent eviction: the chunk is resident and not lent.
        let evicting = l.begin_evict(rec, reg, BASE, 1, Some(size)).unwrap();
        assert!(evicting.is_lent());
        assert_eq!(l.lent_pages(), 0);
        l.cancel_evict(rec, reg, BASE).unwrap();
        assert!(!lent_of(&l, 0));
        assert_eq!(pool_pages(&l), total);
        // Compressed: its pages count as lent.
        assert!(evict_for_draw(&mut l, rec, reg, 0, 1, 3, size));
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::Compressed);
        assert_eq!(l.lent_pages(), 16);
        assert_eq!(pool_pages(&l), total);
        // Writing, then on disk: still lent.
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        assert!(lent_of(&l, 0));
        assert_eq!(l.lent_pages(), 16);
        l.finish_write(slot, pool_all).unwrap();
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::OnDisk);
        assert!(lent_of(&l, 0));
        assert_eq!(l.lent_pages(), 16);
        assert_eq!(pool_pages(&l), total);
        // An abandoned write leaves it compressed and lent.
        assert!(evict_for_draw(&mut l, rec, reg, 1, 2, 3, size));
        let slot = l.begin_write(rec, reg, BASE + CHUNK, 2, 100, None).unwrap();
        l.abandon_write(slot).unwrap();
        assert_eq!(
            l.chunk_at(reg, BASE + CHUNK).state(),
            ChunkState::Compressed
        );
        assert_eq!(l.lent_pages(), 32);
        assert_eq!(pool_pages(&l), total);
        // A raw chunk keeps its frames: lent, its pages count once written.
        let va = BASE + 2 * CHUNK;
        assert!(
            l.begin_evict(rec, reg, va, 3, Some(size))
                .unwrap()
                .is_lent()
        );
        l.finish_raw(rec, reg, va, 3).unwrap();
        assert!(lent_of(&l, 2));
        assert_eq!(l.lent_pages(), 32);
        assert_eq!(pool_pages(&l), total);
        let raw_slot = l.begin_write(rec, reg, va, 3, RAW_LEN, Some(TAG)).unwrap();
        assert_eq!(l.lent_pages(), 32);
        l.finish_write(raw_slot, pool_all).unwrap();
        assert!(lent_of(&l, 2));
        assert_eq!(l.lent_pages(), 48);
        assert_eq!(pool_pages(&l), total);
        // A restore makes it resident and not lent.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, reg, va, &[frame(cap, pages, phys, va)]),
            Ok(0)
        );
        assert!(!lent_of(&l, 2));
        assert_eq!(l.lent_pages(), 32);
        assert_eq!(pool_pages(&l), total);
        // A lost chunk stays lent and counted until its region goes.
        let slot = l.begin_write(rec, reg, BASE + CHUNK, 4, 100, None).unwrap();
        l.finish_write(slot, pool_all).unwrap();
        l.lose_chunk(slot).unwrap();
        assert_eq!(l.chunk_at(reg, BASE + CHUNK).state(), ChunkState::Lost);
        assert!(lent_of(&l, 1));
        assert_eq!(l.lent_pages(), 32);
        assert_eq!(pool_pages(&l), total);
        // A teardown frees every lent chunk, on disk or lost.
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!((l.lent_pages(), l.swapped_pages()), (0, 0));
        assert_eq!(l.pool.free_pages(), total);
    }

    #[test]
    fn a_sweep_reports_the_chunks_idle_for_the_sweeps_it_is_given()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(rec, 7);
        let open = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        for va in [BASE, BASE + CHUNK]
        {
            let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
            l.back_chunk(rec, open, frame(cap, pages, phys, va))
                .unwrap();
        }
        // Every harvest sees page 0 of chunk 1 accessed.
        let mut harvest = |_: u64, _: u64, _: u64, bitmap: &mut [u8]| {
            bitmap[2] |= 1;
            true
        };
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 4];
        // After one sweep chunk 0 is idle for one sweep, not for two, and the
        // accessed chunk 1 for none.
        assert_eq!(l.sweep(&mut hand, 1000, &mut harvest, &mut victims, 1), 1);
        assert_eq!(victims[0].page_base, BASE);
        assert_eq!(l.chunk_at(open, BASE).age(), 1);
        assert_eq!(l.chunk_at(open, BASE + CHUNK).age(), 0);
        assert!(!l.chunk_at(open, BASE).is_cold());
        // A sweep for no sweeps reports every resident chunk, accessed or not;
        // the second sweep makes chunk 0 cold.
        assert_eq!(l.sweep(&mut hand, 1000, &mut harvest, &mut victims, 0), 2);
        assert!(l.chunk_at(open, BASE).is_cold());
        assert_eq!(
            l.sweep(&mut hand, 1000, &mut harvest, &mut victims, COLD_SWEEPS),
            1
        );
        // A chunk that is not resident is never reported.
        l.begin_evict(rec, open, BASE, 1, None).unwrap();
        assert_eq!(l.sweep(&mut hand, 1000, &mut harvest, &mut victims, 0), 1);
        assert_eq!(victims[0].page_base, BASE + CHUNK);
    }

    #[test]
    fn a_pass_ages_each_chunk_once_whatever_lookups_reorder_the_index_between_slices()
    {
        let mut l = roomy_ledger(10_000);
        let badges: Vec<u64> = (1..=48).collect();
        let regs: Vec<NodeIdx> = badges
            .iter()
            .map(|&b| charged_under(&mut l, NODE_NULL, b, 1).1)
            .collect();
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 4];
        let pass = l.pass;
        let mut slices = 0;
        while l.pass == pass
        {
            // One step a slice, so the pass spans many slices, and between
            // two of them a fault's or a grant's lookup of every process,
            // the hand's last, moves each record to the head of its chain.
            l.sweep(&mut hand, 1, |_, _, _, _| true, &mut victims, u8::MAX);
            for &b in badges.iter().rev()
            {
                l.find_front(b);
            }
            if let Some(b) = hand.badge
            {
                l.find_front(b);
            }
            slices += 1;
            assert!(slices < 10_000, "the pass never ended");
        }
        let ages: Vec<u8> = regs.iter().map(|&r| l.chunk_at(r, BASE).age()).collect();
        assert!(
            ages.iter().all(|&a| a == 1),
            "ages after one pass: {ages:?}"
        );
    }

    #[test]
    fn a_walk_of_the_records_meets_each_once_whatever_lookups_reorder_the_index()
    {
        let mut l = roomy_ledger(10_000);
        let badges: Vec<u64> = (1..=48).collect();
        for &b in &badges
        {
            l.insert_process(b, NodeSpec::TOP).unwrap();
        }
        let mut seen = Vec::new();
        let mut at = l.next_record(None);
        while let Some(rec) = at
        {
            let badge = l.record(rec).unwrap().badge;
            seen.push(badge);
            assert!(
                seen.len() <= badges.len(),
                "the walk met a record twice: {seen:?}"
            );
            for &b in badges.iter().rev()
            {
                l.find_front(b);
            }
            l.find_front(badge);
            at = l.next_record(Some(badge));
        }
        seen.sort_unstable();
        assert_eq!(seen, badges);
    }

    #[test]
    fn a_pass_goes_on_past_a_process_gone_between_slices()
    {
        let mut l = roomy_ledger(10_000);
        let badges: Vec<u64> = (1..=8).collect();
        let regs: Vec<NodeIdx> = badges
            .iter()
            .map(|&b| charged_under(&mut l, NODE_NULL, b, 1).1)
            .collect();
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 4];
        let pass = l.pass;
        let mut gone = None;
        let mut slices = 0;
        while l.pass == pass
        {
            l.sweep(&mut hand, 1, |_, _, _, _| true, &mut victims, u8::MAX);
            // The process the hand rests on halfway through the pass dies.
            if gone.is_none()
                && let Some(b) = hand.badge
                && b > 4
            {
                l.remove_process(b, pool_all, |_| {}).unwrap();
                gone = Some(b);
            }
            slices += 1;
            assert!(slices < 10_000, "the pass never ended");
        }
        let gone = gone.unwrap();
        let ages: Vec<u8> = badges
            .iter()
            .zip(&regs)
            .filter(|&(&b, _)| b != gone)
            .map(|(_, &r)| l.chunk_at(r, BASE).age())
            .collect();
        assert!(
            ages.iter().all(|&a| a == 1),
            "ages after one pass: {ages:?}"
        );
    }

    /// No victims, as [`stop_slice`] returns them.
    const NONE: [u64; 0] = [];

    /// A harvest that reads the chunks at `accessed` as accessed, every page
    /// of each, and the rest as not.
    fn harvest_accessing(accessed: &[u64]) -> impl FnMut(u64, u64, u64, &mut [u8]) -> bool + '_
    {
        move |_, va, pages, bitmap| {
            for &c in accessed
            {
                let at = BASE + c * CHUNK;
                if at >= va && at < va + pages * PAGE_SIZE
                {
                    let byte = usize::try_from((at - va) / PAGE_SIZE / 8).unwrap();
                    bitmap[byte] = 0xff;
                    bitmap[byte + 1] = 0xff;
                }
            }
            true
        }
    }

    /// [`Ledger::sweep_finding`] of a slice for the chunks idle for
    /// `COLD_SWEEPS` sweeps, in which background eviction takes each victim
    /// and `room` of them lead the list. The chunks of the victims, in the
    /// list's order.
    fn stop_slice(
        l: &mut Ledger<VecStore, VecWords>,
        hand: &mut ClockHand,
        harvest: impl FnMut(u64, u64, u64, &mut [u8]) -> bool,
        victims: &mut [Victim],
        room: usize,
    ) -> Vec<u64>
    {
        let finds = Finds {
            idle_sweeps: COLD_SWEEPS,
            rank: |_: &Ledger<VecStore, VecWords>, _: &Victim| 0,
            takes: |_: &Ledger<VecStore, VecWords>, _: &Victim| true,
            room,
        };
        let found = l.sweep_finding(hand, 10_000, harvest, victims, finds);
        victims[..found]
            .iter()
            .map(|v| (v.page_base - BASE) / CHUNK)
            .collect()
    }

    /// The chunk the hand rests at, in a region at `BASE`.
    fn hand_chunk(hand: &ClockHand) -> u64
    {
        (hand.va - BASE) / CHUNK
    }

    #[test]
    fn a_slice_stops_at_a_victim_it_has_no_room_for_and_the_next_ages_no_chunk_twice()
    {
        let mut l = roomy_ledger(10_000);
        let (_, reg, _) = charged_under(&mut l, NODE_NULL, 1, 4);
        let ages = |l: &Ledger<VecStore, VecWords>| -> Vec<u8> {
            (0..4)
                .map(|c| l.chunk_at(reg, BASE + c * CHUNK).age())
                .collect()
        };
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 4];
        // A first pass ages every chunk by one, short of cold.
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1),
            NONE
        );
        let pass = l.pass;
        // The second makes every chunk cold, leads the list with chunk 0 and
        // stops at 1, its one span swept whole and the rest of it recorded.
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1),
            [0, 1, 2, 3]
        );
        assert_eq!(hand_chunk(&hand), 1);
        assert_eq!(ages(&l), [2, 2, 2, 2]);
        assert_eq!(l.pass, pass, "the stopped slice did not end the pass");
        // A slice with no room leaves the hand at chunk 1.
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 0),
            [1, 2, 3]
        );
        assert_eq!(hand_chunk(&hand), 1);
        assert_eq!(ages(&l), [2, 2, 2, 2]);
        assert_eq!(l.pass, pass);
        // The next reads chunks 1 to 3 again without ageing them: chunk 3,
        // accessed since, is young again; chunk 1 leads and it stops at 2.
        assert_eq!(
            stop_slice(&mut l, &mut hand, harvest_accessing(&[3]), &mut victims, 1),
            [1, 2]
        );
        assert_eq!(hand_chunk(&hand), 2);
        assert_eq!(ages(&l), [2, 2, 2, 0]);
        // With room, the slice records chunk 2 and ends the pass.
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 4),
            [2]
        );
        assert_eq!(l.pass, pass + 1);
        assert_eq!(ages(&l), [2, 2, 2, 0]);
        // The pass after ages each chunk once more.
        stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 4);
        assert_eq!(ages(&l), [3, 3, 3, 1]);
    }

    #[test]
    fn a_victim_background_eviction_takes_displaces_one_it_does_not_from_a_full_list()
    {
        let mut l = roomy_ledger(10_000);
        let (_, reg, _) = charged_under(&mut l, NODE_NULL, 1, 4);
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 2];
        let finds = |room| Finds {
            idle_sweeps: 0,
            rank: |_: &Ledger<VecStore, VecWords>, _: &Victim| 0,
            takes: move |_: &Ledger<VecStore, VecWords>, v: &Victim| {
                v.page_base >= BASE + 2 * CHUNK
            },
            room,
        };
        // Chunks 0 and 1 fill the list; chunk 2, taken, leads it in the place
        // of one; chunk 3, taken past the room, stops the hand and takes the
        // place of the other.
        let found = l.sweep_finding(&mut hand, 10_000, |_, _, _, _| true, &mut victims, finds(1));
        assert_eq!(found, 2);
        let at: Vec<u64> = victims
            .iter()
            .map(|v| (v.page_base - BASE) / CHUNK)
            .collect();
        assert_eq!(at, [2, 3]);
        assert_eq!(hand_chunk(&hand), 3);
        assert!(victims.iter().all(|v| v.reg == reg));
    }

    #[test]
    fn a_slice_of_victims_weighs_each_once_and_not_the_full_list_for_each()
    {
        const CHUNKS: u64 = 64;
        const LIST: usize = 4;
        let slice = |rank: fn(u64) -> u8| -> (Vec<u64>, u64) {
            let mut l = roomy_ledger(10_000);
            charged_under(&mut l, NODE_NULL, 1, CHUNKS);
            let weighed = core::cell::Cell::new(0u64);
            let mut victims = [Victim::default(); LIST];
            let finds = Finds {
                idle_sweeps: 0,
                rank: |_: &Ledger<VecStore, VecWords>, v: &Victim| {
                    rank((v.page_base - BASE) / CHUNK)
                },
                takes: |_: &Ledger<VecStore, VecWords>, _: &Victim| {
                    weighed.set(weighed.get() + 1);
                    false
                },
                room: usize::MAX,
            };
            let mut hand = ClockHand::default();
            let found = l.sweep_finding(&mut hand, 10_000, |_, _, _, _| true, &mut victims, finds);
            let mut at: Vec<u64> = victims[..found]
                .iter()
                .map(|v| (v.page_base - BASE) / CHUNK)
                .collect();
            at.sort_unstable();
            (at, weighed.get())
        };
        // Every chunk a victim no better than the list's: the first four stay,
        // and the list is weighed once beside each chunk.
        let (at, weighed) = slice(|_| 0);
        assert_eq!(at, [0, 1, 2, 3]);
        assert_eq!(weighed, CHUNKS + LIST as u64);
        // Each better than those before it: every one takes the lowest's
        // place, so the lowest is found anew each time.
        let (at, _) = slice(|c| u8::try_from(c).unwrap());
        assert_eq!(at, [60, 61, 62, 63]);
    }

    #[test]
    fn a_stopped_hand_goes_on_past_a_victim_evicted_or_freed_before_its_post()
    {
        let mut l = roomy_ledger(10_000);
        let (rec, reg, _) = charged_under(&mut l, NODE_NULL, 1, 4);
        let (_, other, _) = charged_under(&mut l, NODE_NULL, 2, 1);
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 4];
        stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1);
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1),
            [0, 1, 2, 3]
        );
        assert_eq!(hand_chunk(&hand), 1);
        // The victim the hand stopped at is evicted by another path: the next
        // slice passes it over, leads with chunk 2 and stops at 3.
        l.begin_evict(rec, reg, BASE + CHUNK, 1, None).unwrap();
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1),
            [2, 3]
        );
        assert_eq!(hand_chunk(&hand), 3);
        // The region the hand stopped in is unmapped: the slice goes on at the
        // next process, whose chunk this pass ages once, and stops at it.
        let before = l.chunk_at(other, BASE).age();
        l.cancel_evict(rec, reg, BASE + CHUNK).unwrap();
        l.remove_region(rec, reg, pool_all).unwrap();
        let pass = l.pass;
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 0),
            [0]
        );
        assert_eq!(hand.badge, Some(2));
        assert_eq!(l.chunk_at(other, BASE).age(), before + 1);
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 4),
            [0]
        );
        assert_eq!(l.chunk_at(other, BASE).age(), before + 1);
        assert_eq!(l.pass, pass + 1);
    }

    #[test]
    fn a_stopped_hand_goes_on_past_a_process_gone_before_its_victim_is_posted()
    {
        let mut l = roomy_ledger(10_000);
        charged_under(&mut l, NODE_NULL, 1, 4);
        let (_, other, _) = charged_under(&mut l, NODE_NULL, 2, 4);
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 8];
        stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 8);
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1),
            [0, 1, 2, 3]
        );
        assert_eq!((hand.badge, hand_chunk(&hand)), (Some(1), 1));
        // The process exits with the hand stopped in its region: the next
        // slice sweeps the next process's chunks, ageing each once, from its
        // first, and ends the pass.
        l.remove_process(1, pool_all, |_| {}).unwrap();
        let pass = l.pass;
        assert_eq!(
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 8),
            [0, 1, 2, 3]
        );
        assert_eq!(l.pass, pass + 1);
        let ages: Vec<u8> = (0..4)
            .map(|c| l.chunk_at(other, BASE + c * CHUNK).age())
            .collect();
        assert_eq!(ages, [2, 2, 2, 2]);
    }

    #[test]
    fn a_short_draw_sweeps_on_from_a_hand_stopped_for_background_eviction()
    {
        let mut l = roomy_ledger(10_000);
        let (_, reg, _) = charged_under(&mut l, NODE_NULL, 1, 4);
        let (_, other, _) = charged_under(&mut l, NODE_NULL, 2, 2);
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 8];
        stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 8);
        stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 1);
        assert_eq!(hand_chunk(&hand), 1);
        // No job slot frees: the hand waits at chunk 1, slice after slice.
        let pass = l.pass;
        for _ in 0..3
        {
            stop_slice(&mut l, &mut hand, |_, _, _, _| true, &mut victims, 0);
            assert_eq!(hand_chunk(&hand), 1);
        }
        assert_eq!(l.pass, pass);
        // A short draw's slice, which never stops (Selection::ShortDraw),
        // finds the chunks past the stop, ages the next process's once and
        // ends the pass.
        let found = l.sweep_ranked(
            &mut hand,
            10_000,
            |_, _, _, _| true,
            &mut victims,
            1,
            |_, _| 0,
        );
        let mut at: Vec<(NodeIdx, u64)> = victims[..found]
            .iter()
            .map(|v| (v.reg, (v.page_base - BASE) / CHUNK))
            .collect();
        at.sort_unstable();
        let mut want = vec![(reg, 1), (reg, 2), (reg, 3), (other, 0), (other, 1)];
        want.sort_unstable();
        assert_eq!(at, want);
        assert_eq!(l.pass, pass + 1);
        assert_eq!(l.chunk_at(reg, BASE + CHUNK).age(), 2);
        assert_eq!(l.chunk_at(other, BASE).age(), 2);
    }

    #[test]
    fn a_pass_that_finds_a_chunk_unaccessed_for_one_sweep_notes_its_node()
    {
        let mut l = roomy_ledger(10_000);
        let (_, reg, node) = charged_under(&mut l, NODE_NULL, 1, 1);
        let rate = budget::rate(&l.arena, node, l.evict_scope());
        assert!(rate > 0);
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 1];
        // A pass that finds the chunk accessed notes nothing.
        l.sweep(
            &mut hand,
            10_000,
            harvest_accessing(&[0]),
            &mut victims,
            COLD_SWEEPS,
        );
        assert_eq!(l.q_max, 0);
        // One that finds it unaccessed for one sweep, short of cold, notes the
        // node's rate for the next pass's credit.
        l.sweep(
            &mut hand,
            10_000,
            |_, _, _, _| true,
            &mut victims,
            COLD_SWEEPS,
        );
        assert_eq!(l.chunk_at(reg, BASE).age(), 1);
        assert_eq!(l.q_max, rate);
    }

    #[test]
    fn a_hand_does_not_stop_at_a_cold_chunk_a_floor_keeps_from_eviction()
    {
        use crate::short_draw::{Take, take};
        let mut l = roomy_ledger(10_000);
        let (rec, reg, node) = charged_under(&mut l, NODE_NULL, 1, 4);
        // A floor one chunk below the node's evictable resident pages.
        l.set_node_reclaim(node, 3 * u64::from(DEMAND_CHUNK_PAGES), 100)
            .unwrap();
        let takes = |l: &Ledger<VecStore, VecWords>, v: &Victim| {
            take(l.weigh(v, 10_000, PressureLevel::Low, 0), 0) == Take::Cold
        };
        let slice = |l: &mut Ledger<VecStore, VecWords>, hand: &mut ClockHand, room| {
            let mut victims = [Victim::default(); 8];
            let finds = Finds {
                idle_sweeps: COLD_SWEEPS,
                rank: |_: &Ledger<VecStore, VecWords>, _: &Victim| 0,
                takes,
                room,
            };
            let found = l.sweep_finding(hand, 10_000, |_, _, _, _| true, &mut victims, finds);
            victims[..found]
                .iter()
                .map(|v| (v.page_base - BASE) / CHUNK)
                .collect::<Vec<u64>>()
        };
        let mut hand = ClockHand::default();
        slice(&mut l, &mut hand, 1);
        // Every chunk is cold and above the floor: chunk 0 leads, the hand
        // stops at 1.
        assert_eq!(slice(&mut l, &mut hand, 1), [0, 1, 2, 3]);
        assert_eq!(hand_chunk(&hand), 1);
        // Chunk 0's eviction brings the node to its floor: the next slice
        // takes none of the rest, and ends the pass rather than stopping.
        l.begin_evict(rec, reg, BASE, 1, None).unwrap();
        let pass = l.pass;
        assert_eq!(slice(&mut l, &mut hand, 1), [1, 2, 3]);
        assert_eq!(l.pass, pass + 1);
    }

    /// A record of badge `badge` under the budget node `parent` (a top-level
    /// node for [`NODE_NULL`]), delegated an address space, with an
    /// uncommitted region of `chunks` chunks at `BASE`, each backed whole
    /// from the pool. Returns the record, the region and the record's node.
    fn charged_under(
        l: &mut Ledger<VecStore, VecWords>,
        parent: NodeIdx,
        badge: u64,
        chunks: u64,
    ) -> (NodeIdx, NodeIdx, NodeIdx)
    {
        let spec = NodeSpec {
            parent,
            max: NO_MAX,
            reserve: false,
        };
        let rec = l.insert_process(badge, spec).unwrap();
        l.set_aspace_cap(rec, badge);
        let reg = l
            .add_region(rec, region(BASE, chunks * CHUNK), Commit::Uncommitted)
            .unwrap();
        for c in 0..chunks
        {
            back_whole(l, rec, reg, c);
        }
        (rec, reg, l.record(rec).unwrap().budget)
    }

    /// The victims of each of `recs` the clock reports over `passes` whole
    /// passes in which no page is accessed, each chunk a victim when swept.
    fn victims_per_pass(
        l: &mut Ledger<VecStore, VecWords>,
        recs: &[NodeIdx],
        passes: usize,
    ) -> Vec<usize>
    {
        let mut seen = vec![0; recs.len()];
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 64];
        for _ in 0..passes
        {
            let pass = l.pass;
            let found = l.sweep(&mut hand, 10_000, |_, _, _, _| true, &mut victims, 0);
            assert_eq!(l.pass, pass + 1, "a slice is one whole pass");
            for v in &victims[..found]
            {
                if let Some(i) = recs.iter().position(|&r| r == v.rec)
                {
                    seen[i] += 1;
                }
            }
        }
        seen
    }

    #[test]
    fn the_resident_counts_follow_every_chunk_transition_up_the_chain()
    {
        let mut l = roomy_ledger(10_000);
        let top = l.insert_process(1, NodeSpec::TOP).unwrap();
        let top_node = l.record(top).unwrap().budget;
        let spec = NodeSpec {
            parent: top_node,
            max: NO_MAX,
            reserve: false,
        };
        let rec = l.insert_process(2, spec).unwrap();
        let node = l.record(rec).unwrap().budget;
        let open = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let com = l
            .add_region(rec, region(BASE + 8 * CHUNK, 2 * CHUNK), Commit::Committed)
            .unwrap();
        let kept = DemandRegion {
            evict: Evict::Never,
            ..region(BASE + 16 * CHUNK, CHUNK)
        };
        let kept = l.add_region(rec, kept, Commit::Uncommitted).unwrap();
        for c in 0..3
        {
            back_whole(&mut l, rec, open, c);
        }
        back_whole(&mut l, rec, com, 8);
        back_whole(&mut l, rec, com, 9);
        // A no-evict region's chunks count in no node.
        back_whole(&mut l, rec, kept, 16);
        let counts = |l: &Ledger<VecStore, VecWords>, n| {
            budget::node(&l.arena, n)
                .map(|_| budget::counts(&l.arena, n))
                .map(|c| (c.resident, c.resident_committed))
        };
        assert_eq!(counts(&l, node), Some((48, 32)));
        assert_eq!(counts(&l, top_node), Some((48, 32)));
        // The committed chunks are evictable only once a swap service has
        // registered slots.
        assert_eq!(l.node_reclaim(node), Some((0, budget::WEIGHT_DEFAULT, 48)));
        register_slots(&mut l, 64);
        assert_eq!(
            l.node_reclaim(top_node),
            Some((0, budget::WEIGHT_DEFAULT, 80))
        );
        check_resident(&l);
        // An eviction takes a chunk off the count and a cancel puts it back.
        l.begin_evict(rec, open, BASE, 1, None).unwrap();
        assert_eq!(counts(&l, top_node), Some((32, 32)));
        l.cancel_evict(rec, open, BASE).unwrap();
        assert_eq!(counts(&l, top_node), Some((48, 32)));
        // A chunk evicted whole counts again once restored.
        swap_out(&mut l, rec, open, 0, 1, 3);
        assert_eq!(counts(&l, top_node), Some((32, 32)));
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        l.restore_chunk(rec, open, BASE, &[frame(cap, pages, phys, BASE)])
            .unwrap();
        assert_eq!(counts(&l, top_node), Some((48, 32)));
        check_resident(&l);
        // A discard, a cut and an unregister each take their chunks off.
        l.discard_range(rec, BASE + CHUNK, CHUNK, pool_all, no_split)
            .unwrap();
        assert_eq!(counts(&l, top_node), Some((32, 32)));
        l.shrink_region(rec, com, CHUNK, pool_all).unwrap();
        assert_eq!(counts(&l, top_node), Some((32, 16)));
        l.remove_region(rec, open, pool_all).unwrap();
        assert_eq!(counts(&l, node), Some((0, 16)));
        check_resident(&l);
        // The process's death takes the rest.
        l.remove_process(2, pool_all, |_| {}).unwrap();
        assert_eq!(counts(&l, top_node), Some((0, 0)));
        check_resident(&l);
    }

    #[test]
    fn a_floor_keeps_the_clock_and_eviction_off_the_pages_it_covers()
    {
        let mut l = roomy_ledger(10_000);
        let (a, a_reg, a_node) = charged_under(&mut l, NODE_NULL, 1, 4);
        let (b, _, _) = charged_under(&mut l, NODE_NULL, 2, 4);
        // A floor of all 64 of a's evictable resident pages keeps the clock
        // off a; b's chunks are victims all the same.
        assert_eq!(l.set_node_reclaim(a_node, 64, 100), Some(100));
        assert_eq!(l.node_reclaim(a_node), Some((64, 100, 64)));
        assert_eq!(victims_per_pass(&mut l, &[a, b], 4), [0, 16]);
        assert_eq!(
            l.begin_evict(a, a_reg, BASE, 1, None),
            Err(SwapError::Ineligible)
        );
        assert!(!l.above_floor(a, a_reg, BASE));
        // Under a floor of 48 the clock sweeps a again, and one chunk of it may
        // go, but no second.
        l.set_node_reclaim(a_node, 48, 100);
        assert!(victims_per_pass(&mut l, &[a], 8)[0] > 0);
        l.begin_evict(a, a_reg, BASE, 1, None).unwrap();
        assert_eq!(l.node_reclaim(a_node), Some((48, 100, 48)));
        assert_eq!(
            l.begin_evict(a, a_reg, BASE + CHUNK, 2, None),
            Err(SwapError::Ineligible)
        );
        // At its floor again, a is passed over.
        assert_eq!(victims_per_pass(&mut l, &[a, b], 4), [0, 16]);
        check_resident(&l);
    }

    #[test]
    fn the_clock_reclaims_in_proportion_to_the_pages_above_the_floor_over_the_weight()
    {
        let mut l = roomy_ledger(10_000);
        let (a, _, _) = charged_under(&mut l, NODE_NULL, 1, 8);
        let (b, _, b_node) = charged_under(&mut l, NODE_NULL, 2, 8);
        // At equal weights, with no floor, each is swept every pass.
        assert_eq!(victims_per_pass(&mut l, &[a, b], 8), [64, 64]);
        // Four times a's weight: b is swept one pass in four.
        l.set_node_reclaim(b_node, 0, 400);
        assert_eq!(victims_per_pass(&mut l, &[a, b], 8), [64, 16]);
        // a's weight, with half of b's 128 pages under its floor: the rate is
        // (128 - 64) / (128 * 100), half of a's, so one pass in two.
        l.set_node_reclaim(b_node, 64, 100);
        assert_eq!(victims_per_pass(&mut l, &[a, b], 8), [64, 32]);
        // A node's weight covers its subtree: a record under b's node is
        // swept at b's rate, the least of its chain.
        l.set_node_reclaim(b_node, 0, 400);
        let (c, _, _) = charged_under(&mut l, b_node, 3, 8);
        assert_eq!(victims_per_pass(&mut l, &[a, b, c], 8), [64, 16, 16]);
        check_resident(&l);
    }

    #[test]
    fn a_floor_reserves_no_free_page_and_under_it_reclaim_finds_nothing()
    {
        let mut l = roomy_ledger(400);
        let total = pool_pages(&l);
        let (a, a_reg, a_node) = charged_under(&mut l, NODE_NULL, 1, 8);
        let (b, _, b_node) = charged_under(&mut l, NODE_NULL, 2, 8);
        let c = l.insert_process(3, NodeSpec::TOP).unwrap();
        let free = l.pool.free_pages();
        let before = (l.admit(c, free, 0, 0), l.admit(c, free + 1, 0, 0));
        // Floors over every evictable page leave admission as it was: the
        // free pages are admitted to another node, and no page more.
        l.set_node_reclaim(a_node, 128, 100);
        l.set_node_reclaim(b_node, 128, 100);
        assert_eq!((l.admit(c, free, 0, 0), l.admit(c, free + 1, 0, 0)), before);
        assert_eq!(before, (Ok(()), Err(ChargeError::Reserve)));
        // With every free page taken, the clock finds no victim and eviction
        // takes nothing, so the next admission fails as it does with nothing
        // evictable, and every page is still accounted.
        let (cap, pages, phys) = take(&mut l, u32::try_from(free).unwrap(), crate::Fit::Contiguous);
        assert!(l.push_frame(c, frame(cap, pages, phys, UNMAPPED)));
        assert_eq!(victims_per_pass(&mut l, &[a, b], 4), [0, 0]);
        assert_eq!(
            l.begin_evict(a, a_reg, BASE, 1, None),
            Err(SwapError::Ineligible)
        );
        assert_eq!(l.admit(c, 1, 0, 0), Err(ChargeError::Reserve));
        assert_eq!(pool_pages(&l), total);
        // Lifting a floor lets the clock reclaim again.
        l.set_node_reclaim(b_node, 0, 100);
        assert_eq!(victims_per_pass(&mut l, &[a, b], 1), [0, 8]);
    }

    #[test]
    fn the_clock_sweeps_only_evictable_chunks_and_reports_the_cold_ones()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        l.set_aspace_cap(rec, 7);
        let open = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let committed = l
            .add_region(rec, region(BASE + 0x100_0000, 4 * CHUNK), Commit::Committed)
            .unwrap();
        let pinned = l
            .add_region(
                rec,
                DemandRegion {
                    evict: Evict::Never,
                    ..region(BASE + 0x200_0000, 4 * CHUNK)
                },
                Commit::Uncommitted,
            )
            .unwrap();
        let reserve = l.insert_process(2, NodeSpec::TOP_RESERVE).unwrap();
        l.set_aspace_cap(reserve, 8);
        let boot = l
            .add_region(reserve, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        // A process with no delegated address space cannot be harvested.
        let bare = l.insert_process(3, NodeSpec::TOP).unwrap();
        let unmapped = l
            .add_region(bare, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        for (r, g, va) in [
            (rec, open, BASE),
            (rec, open, BASE + 2 * CHUNK),
            (rec, committed, BASE + 0x100_0000),
            (rec, pinned, BASE + 0x200_0000),
            (reserve, boot, BASE),
            (bare, unmapped, BASE),
        ]
        {
            let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
            l.back_chunk(r, g, frame(cap, pages, phys, va)).unwrap();
        }
        // Only the open region's chunks may be evicted.
        assert!(l.evictable(rec, open));
        for (r, g, va) in [
            (rec, committed, BASE + 0x100_0000),
            (rec, pinned, BASE + 0x200_0000),
            (reserve, boot, BASE),
        ]
        {
            assert!(!l.evictable(r, g));
            assert_eq!(l.begin_evict(r, g, va, 1, None), Err(SwapError::Ineligible));
        }
        // Each harvest reads the open region's span, from its first chunk
        // with an entry to its end, and sees page 3 of chunk 2 accessed.
        let calls = core::cell::RefCell::new(Vec::new());
        let mut harvest = |aspace: u64, va: u64, pages: u64, bitmap: &mut [u8]| {
            calls.borrow_mut().push((aspace, va, pages));
            bitmap[(2 * 16 + 3) / 8] |= 1 << ((2 * 16 + 3) % 8);
            true
        };
        let mut hand = ClockHand::default();
        let mut victims = [Victim::default(); 4];
        let idle = COLD_SWEEPS;
        assert_eq!(
            l.sweep(&mut hand, 1000, &mut harvest, &mut victims, idle),
            0
        );
        // The second pass finds chunk 0 cold; chunk 2 stays warm.
        assert_eq!(
            l.sweep(&mut hand, 1000, &mut harvest, &mut victims, idle),
            1
        );
        assert_eq!(
            victims[0],
            Victim {
                rec,
                reg: open,
                page_base: BASE,
            }
        );
        assert_eq!(*calls.borrow(), [(7, BASE, 64); 2]);
        assert_eq!(l.chunk_at(boot, BASE).state(), ChunkState::Resident);
        assert!(!l.chunk_at(boot, BASE).is_cold());
        // A slice of one step harvests one span, sweeps it whole, and leaves
        // the hand past it; a harvest that fails passes the region over.
        // A step may pass another record first.
        calls.borrow_mut().clear();
        let mut found = 0;
        for _ in 0..8
        {
            found = l.sweep(&mut hand, 1, &mut harvest, &mut victims, idle);
            if !calls.borrow().is_empty()
            {
                break;
            }
        }
        assert_eq!(found, 1);
        assert_eq!(*calls.borrow(), [(7, BASE, 64)]);
        assert_eq!(
            l.sweep(&mut hand, 1000, |_, _, _, _| false, &mut victims, idle),
            0
        );
        // Evicting, the cold chunk is no longer reported.
        l.begin_evict(rec, open, BASE, 1, None).unwrap();
        assert_eq!(
            l.sweep(&mut hand, 1000, &mut harvest, &mut victims, idle),
            0
        );
    }

    #[test]
    fn a_committed_region_is_charged_and_promised_whole_and_its_runs_charge_nothing_more()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = 64 * CHUNK;
        let need = commit::grow_need(0, len);
        let reg = l
            .add_region(rec, region(BASE, len), Commit::Committed)
            .unwrap();
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(promised(&l), need.promised());
        assert_eq!(l.pt_reserve(reg), need.pt);
        // A fault's run takes its pages off `promised`; the charge stands, and
        // the free pages outside `promised` are as they were.
        let free = l.uncommitted_free();
        back_whole(&mut l, rec, reg, 0);
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(promised(&l), need.promised() - 16);
        assert_eq!(l.uncommitted_free(), free);
        // A page-table donation drawn from the reservation is charged once.
        assert!(l.push_frame(rec, frame(50, 4, 0x50_0000, UNMAPPED)));
        assert!(l.draw_pt_reserve(rec, reg, 4));
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(promised(&l), need.promised() - 20);
        assert_eq!(l.pt_reserve(reg), need.pt - 4);
        // No more than the reservation holds is drawn, and only from a
        // committed region.
        assert!(!l.draw_pt_reserve(rec, reg, need.pt));
        assert!(!l.draw_pt_reserve(rec, NODE_NULL, 1));
        let plain = l
            .add_region(rec, region(BASE + len, CHUNK), Commit::Uncommitted)
            .unwrap();
        assert!(!l.draw_pt_reserve(rec, plain, 1));
        assert_eq!(l.pt_reserve(plain), 0);
        // Unregistering pools the run and releases the rest of the commitment;
        // the donation stays on the record.
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(usage(&l, rec), (4, 4));
        assert_eq!(promised(&l), 0);
        assert_eq!(l.uncommitted_free(), 10_000);
    }

    #[test]
    fn the_allowance_lets_a_commitment_promise_past_the_free_pool_and_no_other_charge()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let need = commit::grow_need(0, 64 * CHUNK);
        assert!(need.promised() > 1000);
        // With no swap slot there is no allowance: a commitment is promised
        // only free pages.
        assert_eq!(l.allowance(), 0);
        assert_eq!(l.admit_commit(rec, need, 0), Err(ChargeError::Reserve));
        assert_eq!(l.draw_room(16), 1000);
        // Short of `promised` with no allowance, as memmgr's own metadata can
        // leave the pool, a draw still takes every free page.
        let tight = l
            .add_region(
                rec,
                region(BASE + 128 * CHUNK, 1024 * PAGE_SIZE),
                Commit::Committed,
            )
            .unwrap();
        assert!(l.promised() > l.pool.free_pages());
        assert_eq!(l.draw_room(16), 1000);
        l.remove_region(rec, tight, pool_all).unwrap();
        // With 32 free slots, past them by up to a chunk's pages a slot.
        register_slots(&mut l, 32);
        assert_eq!(l.allowance(), 512);
        assert_eq!(l.promise_free(), 1512);
        assert_eq!(l.uncommitted_free(), 1000);
        assert_eq!(l.admit_commit(rec, need, 0), Ok(()));
        let reg = l
            .add_region(rec, region(BASE, 64 * CHUNK), Commit::Committed)
            .unwrap();
        assert_eq!(promised(&l), need.promised());
        // A charge that takes frames now reads the lesser of what a commitment
        // may still promise and the free pool.
        let left = 1512 - need.promised();
        assert_eq!(l.promise_free(), left);
        assert_eq!(l.uncommitted_free(), left);
        assert_eq!(l.admit(rec, left + 1, 0, 0), Err(ChargeError::Reserve));
        assert_eq!(l.admit(rec, left, 0, 0), Ok(()));
        assert_eq!(l.admit_commit(rec, need, 0), Err(ChargeError::Reserve));
        assert_eq!(l.admit_commit(rec, commit::grow_need(0, CHUNK), 0), Ok(()));
        // The pool no longer covers `promised`, so a committed draw keeps off
        // the reserve; a reserve node's draw takes every free page.
        assert_eq!(l.draw_room(16), 1000 - 16);
        assert_eq!(l.draw_room(0), 1000);
        // A draw takes its pages off `promised` and the free pool alike, so
        // what a commitment may still promise does not move.
        back_whole(&mut l, rec, reg, 0);
        assert_eq!(promised(&l), need.promised() - 16);
        assert_eq!(l.promise_free(), left);
        assert_eq!(l.draw_room(16), 1000 - 16 - 16);
        // With every slot taken the allowance is spent, and a pool still short
        // of `promised` keeps a committed draw off the reserve, its committed
        // chunks evictable for frames.
        let taken: Vec<u32> = (0..32).map(|_| l.slots.take(rec).unwrap()).collect();
        assert_eq!(l.allowance(), 0);
        assert!(l.promised() > l.pool.free_pages());
        assert!(l.overcommits());
        assert_eq!(l.draw_room(16), 1000 - 16 - 16);
        assert!(l.evictable(rec, reg));
        for s in taken
        {
            assert!(l.slots.release(s));
        }
        // With the allowance above what the region promises, the free pool is
        // the lesser.
        register_slots(&mut l, 625);
        assert_eq!(l.allowance(), 10_000);
        assert_eq!(l.uncommitted_free(), 1000 - 16);
        assert_eq!(l.draw_room(16), 1000 - 16 - 16);
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!((promised(&l), l.pool.free_pages()), (0, 1000));
        // With slots registered a draw keeps off the reserve whatever `promised`
        // holds.
        assert_eq!(l.draw_room(16), 1000 - 16);
    }

    #[test]
    fn a_committed_draw_keeps_off_the_floor_while_the_free_frames_cover_promised()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        register_slots(&mut l, 625);
        let reg = l
            .add_region(rec, region(BASE, 32 * CHUNK), Commit::Committed)
            .unwrap();
        // A reserve of 600 pages and a restore headroom of a chunk: the free
        // frames cover `promised` but not `promised` and the floor, as the
        // allowance lets admission leave them.
        let (reserve, floor) = (600, 616);
        assert!(l.pool.free_pages() >= promised(&l));
        assert!(l.pool.free_pages() < promised(&l) + floor);
        assert_eq!(l.draw_room(floor), 1000 - floor);
        assert!(!l.frames_short(floor, 16));
        // A reserve node's draw takes any free page.
        assert_eq!(l.draw_room(0), 1000);
        // Draws to the end of the draw room leave the floor free, the frames
        // still covering `promised`: the restore of an uncommitted chunk is
        // admitted against the reserve, and memmgr evicts for frames.
        let mut c = 0;
        while l.draw_room(floor) >= 16
        {
            back_whole(&mut l, rec, reg, c);
            c += 1;
        }
        assert_eq!(c, (1000 - floor) / 16);
        assert_eq!(l.pool.free_pages(), floor);
        assert!(l.pool.free_pages() >= promised(&l));
        assert_eq!(l.draw_room(floor), 0);
        assert!(l.restore_fits(16, reserve));
        // With the frames covering `promised`, memmgr evicts for frames only
        // once a draw found too few, and until the draw room opens.
        assert!(!l.frames_short(floor, 16));
        l.note_short_draw(None);
        assert!(l.frames_short(floor, 16));
        assert!(!l.frames_short(floor - 1, 0));
        l.clear_short_draw();
        assert!(!l.frames_short(floor, 16));
        l.remove_region(rec, reg, pool_all).unwrap();
    }

    #[test]
    fn an_uncommitted_restore_reads_free_frames_under_a_bounding_allowance()
    {
        let mut l = roomy_ledger(10_000);
        // With no slot registered an uncommitted chunk's eviction raises the
        // free pages outside `promised`.
        assert!(l.evicting_frees());
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let plain = l
            .add_region(rec, region(BASE, CHUNK), Commit::Uncommitted)
            .unwrap();
        back_whole(&mut l, rec, plain, 0);
        l.add_region(rec, region(BASE + CHUNK, 8 * CHUNK), Commit::Committed)
            .unwrap();
        // With no slot registered a restore reads the free pages outside
        // `promised`, so every promised page keeps its frame.
        let outside = l.uncommitted_free();
        assert!(outside < l.pool.free_pages());
        assert!(l.restore_fits(16, outside - 16));
        assert!(!l.restore_fits(16, outside - 15));
        register_slots(&mut l, 4);
        // `promised` past the allowance: the pages a commitment may still
        // promise bound the free pages outside `promised`.
        assert!(promised(&l) > l.allowance());
        let outside = l.uncommitted_free();
        assert!(outside < l.pool.free_pages());
        assert!(!l.evicting_frees());
        let free = l.pool.free_pages();
        swap_out(&mut l, rec, plain, 0, 1, 2);
        // The eviction freed frames, took swap the allowance offered, and
        // left the free pages outside `promised` as they were.
        assert_eq!(l.pool.free_pages(), free + 16 - 2);
        assert_eq!(l.uncommitted_free(), outside);
        // Its restore reads the free frames.
        let free = l.pool.free_pages();
        assert!(l.restore_fits(16, free - 16));
        assert!(!l.restore_fits(16, free - 15));
        assert!(l.restore_fits(16, outside));
    }

    #[test]
    fn a_committed_chunk_is_evicted_only_under_an_allowance_and_its_pages_are_promised_again()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = 4 * CHUNK;
        let reg = l
            .add_region(rec, region(BASE, len), Commit::Committed)
            .unwrap();
        for c in 0..3
        {
            back_whole(&mut l, rec, reg, c);
        }
        let total = pool_pages(&l);
        let charged = usage(&l, rec).0;
        let held = promised(&l);
        // With no allowance a committed chunk is not evicted.
        assert!(!l.evictable(rec, reg));
        assert_eq!(
            l.begin_evict(rec, reg, BASE, 1, None),
            Err(SwapError::Ineligible)
        );
        let slots = (held + 16).div_ceil(16);
        register_slots(&mut l, slots);
        assert!(l.allowance() >= held + 16);
        assert!(l.evictable(rec, reg));
        // An eviction raises the free pages outside `promised` only while a
        // chunk's pages more in `promised` stay within the allowance.
        assert!(l.evicting_frees());
        register_slots(&mut l, slots - 1);
        assert!(l.allowance() < held + 16);
        assert!(!l.evicting_frees());
        let plain = l
            .add_region(rec, region(BASE + len, CHUNK), Commit::Uncommitted)
            .unwrap();
        // An eviction returns the runs and promises the chunk's pages again:
        // its restore draws from `promised`. The commitment's charge stands.
        // A committed chunk's eviction opens the draw room; an uncommitted
        // one's raises the restore headroom as far as it frees, short of the
        // reserve.
        assert!(l.evicting_opens(rec, reg, total));
        assert!(!l.evicting_opens(rec, plain, total));
        let free = l.pool.free_pages();
        let floor = l.growth_floor(total);
        swap_out(&mut l, rec, reg, 0, 1, 2);
        // Its restore draws from `promised`, so it takes no restore headroom,
        // and the level reads it so: in a pool whose reserve stands 8 pages
        // below the free pages, the 16 swapped pages leave it short of
        // `CRITICAL`.
        assert_eq!((l.uncommitted_swapped(), l.growth_floor(total)), (0, floor));
        let near = 64 * (l.uncommitted_free() - 8);
        assert_eq!(
            l.pressure_level(PressureLevel::Normal, near),
            PressureLevel::Low
        );
        assert_eq!(promised(&l), held + 16);
        assert_eq!(l.pool.free_pages(), free + 16 - 2);
        assert_eq!(
            l.promise_free(),
            l.pool.free_pages() + l.allowance() - held - 16
        );
        assert_eq!((usage(&l, rec).0, pool_pages(&l)), (charged, total));
        // A restore takes them off `promised` again, as a fault's run does.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(2)
        );
        assert_eq!(promised(&l), held);
        assert_eq!(l.pool.free_pages(), free);
        assert_eq!((usage(&l, rec).0, pool_pages(&l)), (charged, total));
        // A discard of an evicted chunk frees its store; its pages are in
        // `promised` already, and a run's join it.
        swap_out(&mut l, rec, reg, 0, 1, 3);
        assert_eq!(
            l.discard_range(rec, BASE, 2 * CHUNK, pool_all, no_split),
            Ok(32)
        );
        assert_eq!(promised(&l), held + 32);
        assert_eq!((l.store_pages(), l.swapped_pages()), (0, 0));
        assert_eq!((usage(&l, rec).0, pool_pages(&l)), (charged, total));
        // A cut of an evicted chunk, and the region's release with one, leave
        // `promised` what the committed regions hold.
        swap_out(&mut l, rec, reg, 2, 1, 1);
        l.shrink_region(rec, reg, 2 * CHUNK, pool_all).unwrap();
        promised(&l);
        assert_eq!(l.swapped_pages(), 0);
        assert_eq!(pool_pages(&l), total);
        back_whole(&mut l, rec, reg, 1);
        swap_out(&mut l, rec, reg, 1, 1, 4);
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(promised(&l), 0);
        assert_eq!((l.store_pages(), l.swapped_pages()), (0, 0));
        l.remove_region(rec, plain, pool_all).unwrap();
        assert_eq!(usage(&l, rec), (0, 0));
        assert_eq!(l.pool.free_pages(), 10_000);
    }

    #[test]
    fn every_admission_reads_the_free_pages_outside_promised_and_the_reserve()
    {
        let mut l = roomy_ledger(1000);
        let reserve = 10;
        let core = l.insert_process(1, NodeSpec::TOP_RESERVE).unwrap();
        let client = l.insert_process(2, NodeSpec::TOP).unwrap();
        let other = l.insert_process(3, NodeSpec::TOP).unwrap();
        // The client commits the most it may: free - promised - R >= what
        // the commitment promises.
        let need_for = |pages: u64| commit::grow_need(0, pages * PAGE_SIZE);
        let mut most = 0;
        while need_for(most + 1).promised() + reserve <= 1000
        {
            most += 1;
        }
        assert_eq!(
            l.admit_commit(client, need_for(most + 1), reserve),
            Err(ChargeError::Reserve)
        );
        let need = need_for(most);
        assert_eq!(l.admit_commit(client, need, reserve), Ok(()));
        let reg = l
            .add_region(client, region(BASE, most * PAGE_SIZE), Commit::Committed)
            .unwrap();
        // Every page is still free, but a grant to another client is refused
        // past what lies outside `promised` and the reserve.
        let left = l.uncommitted_free();
        assert_eq!((l.pool.free_pages(), left), (1000, 1000 - need.promised()));
        assert_eq!(
            l.admit(other, left - reserve + 1, 0, reserve),
            Err(ChargeError::Reserve)
        );
        assert_eq!(l.admit(other, left - reserve, 0, reserve), Ok(()));
        assert_eq!(
            l.admissible(other, 16, reserve),
            if left > reserve
            {
                Ok((left - reserve).min(16))
            }
            else
            {
                Err(ChargeError::Reserve)
            }
        );
        // A reserve node takes the reserve, never a promised page.
        assert_eq!(l.admit(core, left, 0, reserve), Ok(()));
        assert_eq!(
            l.admit(core, left + 1, 0, reserve),
            Err(ChargeError::Reserve)
        );
        assert_eq!(l.admissible(core, left + 5, reserve), Ok(left));
        // The client's faults are admitted against nothing: they take their
        // runs from `promised`, so what lies outside it does not move.
        for c in 0..(most / 16)
        {
            back_whole(&mut l, client, reg, c);
            assert_eq!(l.uncommitted_free(), left);
        }
        assert_eq!(promised(&l), need.promised() - most / 16 * 16);
        l.remove_region(client, reg, pool_all).unwrap();
        assert_eq!((l.pool.free_pages(), promised(&l)), (1000, 0));
    }

    #[test]
    fn a_committed_chunk_backed_in_pieces_on_a_fragmented_pool_keeps_its_promise()
    {
        let mut l = ledger();
        for _ in 0..8
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        // A pool of one-page runs, none adjacent to another.
        for i in 0..64
        {
            l.pool
                .push(
                    &mut l.arena,
                    FreeRun {
                        cap_slot: 900 + i,
                        page_count: 1,
                        phys_base: 0x1000_0000 + i * 2 * PAGE_SIZE,
                    },
                )
                .unwrap();
        }
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, CHUNK), Commit::Committed)
            .unwrap();
        let free = l.uncommitted_free();
        // No run covers a fault's span, so the largest free run, one page,
        // backs the faulting page (`Fit::UpTo`, `fault_window`), and each
        // page of the chunk faults in turn.
        for p in 0..16
        {
            let at = |page: u32| BASE + u64::from(page) * PAGE_SIZE;
            let (start, end) = l.chunk_at(reg, at(p)).unbacked_span(p, 16).unwrap();
            assert_eq!((start, end), (p, 16));
            let (cap, pages, phys) = take(&mut l, end - start, crate::Fit::UpTo);
            assert_eq!(pages, 1);
            let va = crate::fault_window(at(start), at(end), at(p), pages);
            assert_eq!(va, at(p));
            l.back_chunk(rec, reg, frame(cap, pages, phys, va)).unwrap();
            assert_eq!(l.uncommitted_free(), free);
        }
        assert_eq!(l.chunk_at(reg, BASE).backed(), 0xFFFF);
        let need = commit::grow_need(0, CHUNK);
        assert_eq!(promised(&l), need.pt + need.meta);
        assert_eq!(usage(&l, rec).0, need.charged());
    }

    #[test]
    fn extend_and_shrink_move_the_top_and_keep_the_charge_of_what_the_region_holds()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 6 * CHUNK), Commit::Committed)
            .unwrap();
        back_whole(&mut l, rec, reg, 0);
        back_whole(&mut l, rec, reg, 5);
        // Grown to 40 chunks, the table gains a level and keeps its entries.
        l.extend_region(rec, reg, 40 * CHUNK).unwrap();
        assert_eq!(usage(&l, rec).0, commit::grow_need(0, 40 * CHUNK).charged());
        assert_eq!(
            promised(&l),
            commit::grow_need(0, 40 * CHUNK).promised() - 32
        );
        assert_eq!(l.chunk_at(reg, BASE + 5 * CHUNK).backed(), 0xFFFF);
        back_whole(&mut l, rec, reg, 39);
        // Refusals change nothing.
        let other = l
            .add_region(rec, region(BASE + 50 * CHUNK, CHUNK), Commit::Uncommitted)
            .unwrap();
        let before = (usage(&l, rec), promised(&l));
        assert_eq!(
            l.extend_region(rec, reg, 51 * CHUNK),
            Err(ResizeError::Overlap)
        );
        assert_eq!(
            l.extend_region(rec, reg, 20 * CHUNK),
            Err(ResizeError::Length)
        );
        assert_eq!(
            l.extend_region(rec, reg, 40 * CHUNK + 1),
            Err(ResizeError::Length)
        );
        assert_eq!(
            l.extend_region(rec, other, 2 * CHUNK),
            Err(ResizeError::NotCommitted)
        );
        assert_eq!(
            l.extend_region(rec, NODE_NULL, 2 * CHUNK),
            Err(ResizeError::NoRegion)
        );
        assert_eq!(l.extend_region(rec, reg, 40 * CHUNK), Ok(()));
        // A top inside chunk 5, which holds pages past it, is refused.
        assert_eq!(
            l.shrink_region(rec, reg, 5 * CHUNK + PAGE_SIZE, pool_all),
            Err(ResizeError::Length)
        );
        assert_eq!(
            l.shrink_region(rec, reg, 0, pool_all),
            Err(ResizeError::Length)
        );
        assert_eq!(
            l.shrink_region(rec, reg, 41 * CHUNK, pool_all),
            Err(ResizeError::Length)
        );
        assert_eq!(
            l.shrink_region(rec, other, CHUNK, pool_all),
            Err(ResizeError::NotCommitted)
        );
        assert_eq!((usage(&l, rec), promised(&l)), before);
        // Cut to 5 chunks: the runs of chunks 5 and 39 go back, and the region
        // holds what one of 5 chunks with chunk 0 backed holds.
        // The page-table reservation stays that of 40 chunks.
        let free = l.pool.free_pages();
        l.shrink_region(rec, reg, 5 * CHUNK, pool_all).unwrap();
        assert_eq!(l.pool.free_pages(), free + 32);
        let five = commit::grow_need(0, 5 * CHUNK);
        let forty = commit::grow_need(0, 40 * CHUNK);
        assert_eq!(usage(&l, rec).0, five.pages + forty.pt);
        assert_eq!(promised(&l), five.pages - 16 + forty.pt + five.meta);
        assert_eq!(l.pt_reserve(reg), forty.pt);
        assert_eq!(l.chunk_at(reg, BASE).backed(), 0xFFFF);
        assert!(l.region_for(rec, BASE + 5 * CHUNK).is_none());
        // Grown back to 40 chunks, it adds no reservation; undone, the growth
        // releases what it added, which here is none.
        l.extend_region(rec, reg, 40 * CHUNK).unwrap();
        assert_eq!(usage(&l, rec).0, forty.charged());
        assert_eq!(promised(&l), forty.promised() - 16);
        l.undo_extend(rec, reg, 5 * CHUNK, 40 * CHUNK, pool_all)
            .unwrap();
        assert_eq!(usage(&l, rec).0, five.pages + forty.pt);
        assert_eq!(l.pt_reserve(reg), forty.pt);
        // A top inside a chunk that holds nothing past it is accepted.
        l.shrink_region(rec, reg, 4 * CHUNK + PAGE_SIZE, pool_all)
            .unwrap();
        usage(&l, rec);
        promised(&l);
        // Death releases the rest.
        let node = l.record(rec).unwrap().budget;
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!((l.pool.free_pages(), promised(&l)), (10_000, 0));
        assert!(budget::node(&l.arena, node).is_none());
    }

    #[test]
    fn a_run_a_shrink_cannot_pool_stays_charged_until_a_recheck_pools_it()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Committed)
            .unwrap();
        back_whole(&mut l, rec, reg, 3);
        l.shrink_region(rec, reg, 2 * CHUNK, |_| false).unwrap();
        assert_eq!(l.deferred.pages(), 16);
        let (two, four) = (
            commit::grow_need(0, 2 * CHUNK),
            commit::grow_need(0, 4 * CHUNK),
        );
        assert_eq!(usage(&l, rec).0, two.pages + four.pt + 16);
        assert_eq!(promised(&l), two.pages + four.pt + two.meta);
        l.recheck_deferred(RecheckBudget::UNBOUNDED, |_| 1, pool_all);
        assert_eq!(usage(&l, rec).0, two.pages + four.pt);
    }

    #[test]
    fn a_committed_discard_keeps_the_charge_and_promises_its_pages_again()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let len = 8 * CHUNK;
        let reg = l
            .add_region(rec, region(BASE, len), Commit::Committed)
            .unwrap();
        let need = commit::grow_need(0, len);
        for c in 0..8
        {
            back_whole(&mut l, rec, reg, c);
        }
        // The arena's growth for the faults spent the whole metadata bound.
        l.draw_meta(reg, need.meta);
        assert_eq!(promised(&l), need.pt);
        let free = l.pool.free_pages();
        // Chunks 2 to 4: their runs return to the pool, the charge stands, and
        // `promised` takes their pages and their metadata back.
        assert_eq!(
            l.discard_range(rec, BASE + 2 * CHUNK, 3 * CHUNK, pool_all, no_split),
            Ok(48)
        );
        assert_eq!(l.pool.free_pages(), free + 48);
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(promised(&l), need.pt + 48 + commit::meta_of_chunks(3));
        for c in 0..8
        {
            let backed = l.chunk_at(reg, BASE + c * CHUNK).backed();
            assert_eq!(backed == 0, (2..5).contains(&c), "chunk {c}");
        }
        // A repeat finds nothing to take and changes nothing.
        let before = (usage(&l, rec), promised(&l), l.pool.free_pages());
        assert_eq!(
            l.discard_range(rec, BASE + 2 * CHUNK, 3 * CHUNK, pool_all, no_split),
            Ok(0)
        );
        assert_eq!((usage(&l, rec), promised(&l), l.pool.free_pages()), before);
        // A refault draws on `promised` as the first touch did: the free pages
        // outside it do not move, and the charge stands.
        let outside = l.uncommitted_free();
        back_whole(&mut l, rec, reg, 3);
        assert_eq!(l.uncommitted_free(), outside);
        assert_eq!(usage(&l, rec).0, need.charged());
        // The metadata bound rises at most to the bound of the region's length.
        assert_eq!(
            l.discard_range(rec, BASE, len, pool_all, no_split),
            Ok(6 * 16)
        );
        assert_eq!(l.commitment(reg).unwrap().meta_left, need.meta);
        assert_eq!(promised(&l), need.promised());
        // Death releases the rest.
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!((l.pool.free_pages(), promised(&l)), (10_000, 0));
    }

    #[test]
    fn a_discarded_run_the_check_refuses_waits_charged_to_no_node_in_a_committed_region()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Committed)
            .unwrap();
        let need = commit::grow_need(0, 4 * CHUNK);
        back_whole(&mut l, rec, reg, 1);
        assert_eq!(
            l.discard_range(rec, BASE + CHUNK, CHUNK, |_| false, no_split),
            Ok(16)
        );
        assert_eq!(l.deferred.pages(), 16);
        // The commitment alone carries the pages' charge.
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(promised(&l), need.promised());
        l.recheck_deferred(RecheckBudget::UNBOUNDED, |_| 1, pool_all);
        assert_eq!(l.deferred.pages(), 0);
        assert_eq!(l.pool.free_pages(), 1000);
        assert_eq!(usage(&l, rec).0, need.charged());
    }

    #[test]
    fn an_uncommitted_discard_uncharges_its_runs_as_they_rejoin_the_pool()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        // Two chunks and three pages.
        let len = 2 * CHUNK + 3 * PAGE_SIZE;
        let reg = l
            .add_region(rec, region(BASE, len), Commit::Uncommitted)
            .unwrap();
        back_whole(&mut l, rec, reg, 0);
        back_whole(&mut l, rec, reg, 1);
        let (cap, pages, phys) = take(&mut l, 3, crate::Fit::Contiguous);
        l.back_chunk(rec, reg, frame(cap, pages, phys, BASE + 2 * CHUNK))
            .unwrap();
        assert_eq!(usage(&l, rec).0, 35);
        // Refusals change nothing: an empty range, one off a chunk boundary,
        // one ending off a chunk boundary short of the region's end, one past
        // the end, and an address no region holds.
        let invalid = [
            (BASE, 0),
            (BASE + PAGE_SIZE, CHUNK),
            (BASE, CHUNK + PAGE_SIZE),
            (BASE + 2 * CHUNK, CHUNK),
            (BASE + CHUNK, u64::MAX),
        ];
        for (va, n) in invalid
        {
            assert_eq!(
                l.discard_range(rec, va, n, pool_all, no_split),
                Err(ResizeError::Length),
                "{va:#x}+{n:#x}"
            );
        }
        assert_eq!(
            l.discard_range(rec, BASE + len, CHUNK, pool_all, no_split),
            Err(ResizeError::NoRegion)
        );
        assert_eq!(usage(&l, rec).0, 35);
        // A range reaching the region's end may end inside a chunk; a run the
        // check refuses stays charged until a recheck pools it.
        assert_eq!(
            l.discard_range(
                rec,
                BASE + CHUNK,
                CHUNK + 3 * PAGE_SIZE,
                |r| r.page_count != 3,
                no_split
            ),
            Ok(19)
        );
        assert_eq!(usage(&l, rec).0, 16 + 3);
        assert_eq!(promised(&l), 0);
        l.recheck_deferred(RecheckBudget::UNBOUNDED, |_| 1, pool_all);
        assert_eq!(usage(&l, rec).0, 16);
        assert_eq!(l.chunk_at(reg, BASE).backed(), 0xFFFF);
        assert_eq!(l.chunk_at(reg, BASE + CHUNK).backed(), 0);
        assert_eq!(l.pool.free_pages(), 1000 - 16);
    }

    #[test]
    fn an_undone_extension_releases_the_reservation_it_added()
    {
        let mut l = roomy_ledger(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Committed)
            .unwrap();
        back_whole(&mut l, rec, reg, 1);
        let before = (usage(&l, rec), promised(&l), l.pt_reserve(reg));
        l.extend_region(rec, reg, 600 * CHUNK).unwrap();
        assert_eq!(l.pt_reserve(reg), commit::grow_need(0, 600 * CHUNK).pt);
        l.undo_extend(rec, reg, 4 * CHUNK, 4 * CHUNK, pool_all)
            .unwrap();
        assert_eq!((usage(&l, rec), promised(&l), l.pt_reserve(reg)), before);
        // Repeated, the growth is charged once.
        l.extend_region(rec, reg, 600 * CHUNK).unwrap();
        assert_eq!(
            usage(&l, rec).0,
            commit::grow_need(0, 600 * CHUNK).charged()
        );
    }
    /// Grow the arena by one page taken from the pool, as memmgr's arena
    /// growth does.
    fn grow_from_pool(l: &mut Ledger<VecStore, VecWords>) -> bool
    {
        take(l, 1, crate::Fit::Contiguous);
        // SAFETY: VecStore grows on write.
        unsafe { l.arena.add_page() };
        true
    }

    #[test]
    fn the_arena_growth_a_committed_fault_needs_is_drawn_from_its_metadata_bound()
    {
        let mut l = ledger_with_pool(10_000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let chunks = 200;
        let need = commit::grow_need(0, chunks * CHUNK);
        let reg = l
            .add_region(rec, region(BASE, chunks * CHUNK), Commit::Committed)
            .unwrap();
        let (free, pages) = (l.uncommitted_free(), l.arena.pages());
        // Each chunk's fault takes its run, then grows the arena from the pool
        // for the run's descriptor and the chunk's path in the table, as
        // memmgr's fault does: the pages the growth takes leave the region's
        // metadata bound, so the free pages outside `promised` do not move.
        for c in 0..chunks
        {
            let at = BASE + c * CHUNK;
            let (cap, n, phys) = take(&mut l, 16, crate::Fit::Contiguous);
            let slots = l.back_slots(reg, at);
            assert!(l.ensure_slots(slots, Some(reg), grow_from_pool));
            l.back_chunk(rec, reg, frame(cap, n, phys, at)).unwrap();
            assert_eq!(l.uncommitted_free(), free);
        }
        let grown = l.arena.pages() - pages;
        assert!(grown > 0 && grown <= need.meta);
        assert_eq!(l.commitment(reg).unwrap().meta_left, need.meta - grown);
        assert_eq!(promised(&l), need.pt + need.meta - grown);
        assert_eq!(usage(&l, rec).0, need.charged());
        // A growth undone gives back the bound it added and no more.
        assert!(l.ensure_slots(1, Some(reg), grow_from_pool));
        let before = (promised(&l), l.commitment(reg));
        l.extend_region(rec, reg, 2 * chunks * CHUNK).unwrap();
        l.undo_extend(rec, reg, chunks * CHUNK, chunks * CHUNK, pool_all)
            .unwrap();
        assert_eq!((promised(&l), l.commitment(reg)), before);
        // A cut releases the bound of the chunks cut, at most what is left.
        l.shrink_region(rec, reg, CHUNK, pool_all).unwrap();
        let meta_left = before.1.unwrap().meta_left;
        let cut = need.meta - commit::meta_bound(CHUNK);
        assert_eq!(
            l.commitment(reg).unwrap().meta_left,
            meta_left.saturating_sub(cut)
        );
        promised(&l);
        // Unregistering releases what is left; the arena keeps its pages.
        l.remove_region(rec, reg, pool_all).unwrap();
        let grown = l.arena.pages() - pages;
        assert_eq!((promised(&l), l.pool.free_pages()), (0, 10_000 - grown));
    }

    #[test]
    fn a_growth_draws_no_more_than_the_bound_holds_and_only_for_a_committed_region()
    {
        let mut l = ledger_with_pool(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, CHUNK), Commit::Committed)
            .unwrap();
        let plain = l
            .add_region(rec, region(BASE + CHUNK, CHUNK), Commit::Uncommitted)
            .unwrap();
        let meta = commit::meta_bound(CHUNK);
        assert_eq!(l.commitment(reg).unwrap().meta_left, meta);
        assert!(l.commitment(plain).is_none());
        // A growth of more pages than the bound holds draws the bound; the
        // pages past it come from outside `promised`.
        fill_arena(&mut l);
        let (free, promised0) = (l.uncommitted_free(), promised(&l));
        let want = (meta + 1) * crate::SLOTS_PER_PAGE;
        assert!(l.ensure_slots(want, Some(reg), grow_from_pool));
        assert_eq!(promised(&l), promised0 - meta);
        assert_eq!(l.uncommitted_free(), free - 1);
        assert_eq!(l.commitment(reg).unwrap().meta_left, 0);
        // A growth for an uncommitted region, or for none, draws nothing.
        fill_arena(&mut l);
        let free = l.uncommitted_free();
        assert!(l.ensure_slots(1, Some(plain), grow_from_pool));
        fill_arena(&mut l);
        assert!(l.ensure_slots(1, None, grow_from_pool));
        assert_eq!(l.uncommitted_free(), free - 2);
        // A growth that fails reports it, and draws what it took before.
        let mut grows = 0;
        let mut fail_second = |l: &mut Ledger<VecStore, VecWords>| {
            grows += 1;
            grows == 1 && grow_from_pool(l)
        };
        fill_arena(&mut l);
        assert!(!l.ensure_slots(2 * crate::SLOTS_PER_PAGE, None, &mut fail_second));
        assert_eq!(l.uncommitted_free(), free - 3);
        promised(&l);
    }

    // Defect caught: the pages a selection inside a region's arena growth
    // donated to memmgr's own `CSpace` drawn from the region's metadata bound,
    // which then no longer covered the region's own growth.
    #[test]
    fn a_cspace_donation_inside_a_growth_is_not_drawn_from_the_region()
    {
        let mut l = ledger_with_pool(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let chunks = 200;
        let reg = l
            .add_region(rec, region(BASE, chunks * CHUNK), Commit::Committed)
            .unwrap();
        let meta = l.commitment(reg).unwrap().meta_left;
        assert!(meta > 1);
        let promised0 = promised(&l);
        fill_arena(&mut l);
        assert!(l.ensure_slots(1, Some(reg), |l| {
            let (_, pages, _) = take(l, 16, crate::Fit::Contiguous);
            l.add_cspace_pages(u64::from(pages));
            grow_from_pool(l)
        }));
        assert_eq!(l.commitment(reg).unwrap().meta_left, meta - 1);
        assert_eq!(promised(&l), promised0 - 1);
    }

    #[test]
    fn a_committed_region_takes_a_slot_for_its_commitment_or_nothing()
    {
        let mut l = ledger_with_pool(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let taken = fill_arena_but(&mut l, 1);
        assert_eq!(
            l.add_region(rec, region(BASE, CHUNK), Commit::Committed),
            Err(RegionError::NoSlot)
        );
        assert_eq!(
            (l.arena.available(), promised(&l), usage(&l, rec).0),
            (1, 0, 0)
        );
        let plain = l
            .add_region(rec, region(BASE, CHUNK), Commit::Uncommitted)
            .unwrap();
        l.remove_region(rec, plain, pool_all).unwrap();
        l.arena.free(taken[0]);
        let reg = l
            .add_region(rec, region(BASE, CHUNK), Commit::Committed)
            .unwrap();
        assert_eq!(l.arena.available(), 0);
        // Unregistering frees both slots.
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(l.arena.available(), 2);
    }

    #[test]
    fn a_region_charges_its_slots_to_its_node_a_page_at_a_time()
    {
        let mut l = ledger_with_pool(1000);
        for _ in 0..3
        {
            // SAFETY: as in `ledger`.
            unsafe { l.arena.add_page() };
        }
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let node = l.record(rec).unwrap().budget;
        let meta = |l: &Ledger<VecStore, VecWords>| {
            let c = budget::counts(&l.arena, node);
            (c.meta, c.own)
        };
        // The first region charges a page, the next 63 fit it, the 65th
        // charges the second.
        let mut regs = Vec::new();
        for i in 0..crate::SLOTS_PER_PAGE
        {
            assert_eq!(l.admit_region(rec, CHUNK, Commit::Uncommitted, 0), Ok(()));
            regs.push(
                l.add_region(rec, region(BASE + i * CHUNK, CHUNK), Commit::Uncommitted)
                    .unwrap(),
            );
            assert_eq!(meta(&l), (i + 1, 1));
        }
        let top = BASE + crate::SLOTS_PER_PAGE * CHUNK;
        assert_eq!(budget::meta_cost(&l.arena, node, 1), 1);
        let last = l
            .add_region(rec, region(top, CHUNK), Commit::Uncommitted)
            .unwrap();
        assert_eq!(meta(&l), (crate::SLOTS_PER_PAGE + 1, 2));
        // Unregistering it returns the page; a committed region charges its
        // commitment's slot too, beside its commitment.
        l.remove_region(rec, last, pool_all).unwrap();
        assert_eq!(meta(&l), (crate::SLOTS_PER_PAGE, 1));
        let committed = l
            .add_region(rec, region(top, CHUNK), Commit::Committed)
            .unwrap();
        assert_eq!(
            budget::counts(&l.arena, node).meta,
            crate::SLOTS_PER_PAGE + 2
        );
        assert_eq!(
            usage(&l, rec).0,
            CHUNK / PAGE_SIZE + commit::grow_need(0, CHUNK).pt
        );
        l.remove_region(rec, committed, pool_all).unwrap();
        // A region cut to nothing in spans returns its slots as an
        // unregistration does.
        assert_eq!(l.cut_region(rec, regs[0], 0, pool_all, no_split), Ok(0));
        assert_eq!(meta(&l), (crate::SLOTS_PER_PAGE - 1, 1));
        for reg in regs.drain(1..)
        {
            l.remove_region(rec, reg, pool_all).unwrap();
        }
        assert_eq!(meta(&l), (0, 0));
        check_meta(&l);
    }

    #[test]
    fn a_region_over_the_max_or_the_growth_floor_is_refused()
    {
        let mut l = ledger_with_pool(10);
        // SAFETY: as in `ledger`.
        unsafe { l.arena.add_page() };
        let rec = l.insert_process(1, spec_max(1)).unwrap();
        for i in 0..crate::SLOTS_PER_PAGE
        {
            assert_eq!(l.admit_region(rec, CHUNK, Commit::Uncommitted, 0), Ok(()));
            l.add_region(rec, region(BASE + i * CHUNK, CHUNK), Commit::Uncommitted)
                .unwrap();
        }
        // The max of one page holds 64 slots and no more.
        assert_eq!(
            l.admit_region(rec, CHUNK, Commit::Uncommitted, 0),
            Err(ChargeError::Limit)
        );
        // A node outside the system reserve leaves the growth floor; a
        // reserve node may take the pages under it.
        let outside = l.insert_process(2, NodeSpec::TOP).unwrap();
        let inside = l.insert_process(3, NodeSpec::TOP_RESERVE).unwrap();
        assert_eq!(
            l.admit_region(outside, CHUNK, Commit::Uncommitted, 10),
            Err(ChargeError::Reserve)
        );
        assert_eq!(
            l.admit_region(inside, CHUNK, Commit::Uncommitted, 10),
            Ok(())
        );
        // An attachment admits its two slots' page with its charge.
        assert_eq!(
            l.admit_attach(rec, CHUNK, Share::Shared, 0),
            Err(ChargeError::Limit)
        );
    }

    #[test]
    fn a_teardown_returns_the_metadata_charge_of_every_region()
    {
        let mut l = ledger_with_pool(1000);
        let parent = l.insert_process(1, NodeSpec::TOP).unwrap();
        let parent_node = l.record(parent).unwrap().budget;
        let child = l
            .insert_process(
                2,
                NodeSpec {
                    parent: parent_node,
                    max: NO_MAX,
                    reserve: false,
                },
            )
            .unwrap();
        l.add_region(child, region(BASE, CHUNK), Commit::Uncommitted)
            .unwrap();
        l.add_region(child, region(BASE + CHUNK, CHUNK), Commit::Committed)
            .unwrap();
        assert_eq!(budget::counts(&l.arena, parent_node).subtree, {
            let c = l.counts(child).unwrap();
            assert_eq!(c.meta, 3);
            c.own
        });
        assert_eq!(l.begin_teardown(child), 0);
        assert_eq!(
            l.teardown(2, TeardownBudget::UNBOUNDED, |_| 0, pool_all, |_| {}),
            Teardown::Gone
        );
        assert_eq!(budget::counts(&l.arena, parent_node).subtree, 0);
        check_meta(&l);
    }

    /// A random history of processes, regions, sub-nodes and teardowns
    /// ([`the_metadata_charge_follows_regions_and_sub_nodes_through_a_random_history`]).
    struct MetaHistory
    {
        l: Ledger<VecStore, VecWords>,
        procs: Vec<(u64, NodeIdx)>,
        handles: Vec<NodeIdx>,
        key: u64,
        rng: u64,
    }

    impl MetaHistory
    {
        /// A next random value (xorshift64).
        fn next(&mut self) -> u64
        {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            self.rng
        }

        /// A random index below `n`, which is not 0.
        fn at(&mut self, n: usize) -> usize
        {
            usize::try_from(self.next() % n as u64).unwrap()
        }

        /// A random live process's record.
        fn rec(&mut self) -> NodeIdx
        {
            let i = self.at(self.procs.len());
            self.procs[i].1
        }

        /// Register a region of a random process at a random base, committed
        /// one time in three; a taken base refuses as an overlap, changing
        /// nothing.
        fn register(&mut self)
        {
            let rec = self.rec();
            let commit = if self.next() % 3 == 0
            {
                Commit::Committed
            }
            else
            {
                Commit::Uncommitted
            };
            let va = BASE + (self.next() % 48) * CHUNK;
            let _ = self.l.add_region(rec, region(va, CHUNK), commit);
        }

        /// Unregister a random process's first region, whole or cut in spans.
        fn unregister(&mut self)
        {
            let rec = self.rec();
            if let Some(reg) = self.l.first_region(rec)
            {
                if self.next() % 2 == 0
                {
                    self.l.remove_region(rec, reg, pool_all).unwrap();
                }
                else
                {
                    assert_eq!(self.l.cut_region(rec, reg, 0, pool_all, no_split), Ok(0));
                }
            }
        }

        /// Make a sub-node owned by a random process, under its node or under
        /// the node of a live handle state.
        fn sub_node(&mut self)
        {
            let rec = self.rec();
            let own = self.l.record(rec).unwrap().budget;
            let parent = if self.handles.is_empty()
            {
                own
            }
            else
            {
                let i = self.at(self.handles.len());
                self.l.handle(self.handles[i]).map_or(own, |s| s.node)
            };
            if self.l.index.wants_page()
            {
                // SAFETY: the test word store grows on write.
                unsafe { self.l.index.add_page(&mut self.l.arena) };
            }
            self.key += 1;
            if let Ok(h) = self.l.create_sub_node(
                rec,
                parent,
                NO_MAX,
                (1 << 62) | self.key,
                Membership::Outside,
            )
            {
                self.handles.push(h);
            }
        }

        /// Remove the process of `badge`, and run the retire step to its end.
        fn remove(&mut self, badge: u64)
        {
            self.l.remove_process(badge, pool_all, |_| {}).unwrap();
            let l = &self.l;
            self.handles.retain(|&h| l.handle(h).is_some());
            self.retire();
        }

        /// Run the retire step until nothing is due.
        fn retire(&mut self)
        {
            while self.l.retire_due()
            {
                let _ = self.l.retire_released(u64::MAX, |_, _| {});
            }
        }

        /// One random step.
        fn step(&mut self, step: u64)
        {
            match self.next() % 8
            {
                0 if self.procs.len() < 6 =>
                {
                    let badge = 10 + step;
                    let rec = self.l.insert_process(badge, NodeSpec::TOP).unwrap();
                    self.procs.push((badge, rec));
                }
                1..=3 if !self.procs.is_empty() => self.register(),
                4 if !self.procs.is_empty() => self.unregister(),
                5 if !self.procs.is_empty() => self.sub_node(),
                6 if !self.handles.is_empty() =>
                {
                    let i = self.at(self.handles.len());
                    let h = self.handles.swap_remove(i);
                    let _ = self.l.drop_handle(h);
                    self.retire();
                }
                7 if !self.procs.is_empty() =>
                {
                    let i = self.at(self.procs.len());
                    let (badge, _) = self.procs.swap_remove(i);
                    self.remove(badge);
                }
                _ =>
                {}
            }
        }
    }

    /// Every node's metadata count checked against the regions and sub-nodes
    /// charged to it after each step of a random history ([`check_meta`]),
    /// and every node freed once every process is gone.
    #[test]
    fn the_metadata_charge_follows_regions_and_sub_nodes_through_a_random_history()
    {
        for seed in 1..=12u64
        {
            let mut l = ledger_with_pool(1 << 20);
            for _ in 0..15
            {
                // SAFETY: as in `ledger`.
                unsafe { l.arena.add_page() };
            }
            let mut h = MetaHistory {
                l,
                procs: Vec::new(),
                handles: Vec::new(),
                key: 0x100,
                rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15),
            };
            for step in 0..300
            {
                h.step(step);
                check_meta(&h.l);
            }
            while let Some((badge, _)) = h.procs.pop()
            {
                h.remove(badge);
                check_meta(&h.l);
            }
            let all = h.l.arena.pages() * crate::SLOTS_PER_PAGE;
            assert!(
                (0..all).all(|i| budget::node(&h.l.arena, i).is_none()),
                "seed {seed}: a node outlived every process"
            );
        }
    }

    const KEY_A: u64 = (1 << 62) | 0xA;
    const KEY_B: u64 = (1 << 62) | 0xB;
    const KEY_C: u64 = (1 << 62) | 0xC;

    fn spec_max(max: u64) -> NodeSpec
    {
        NodeSpec {
            parent: NODE_NULL,
            max,
            reserve: false,
        }
    }

    #[test]
    fn a_handle_state_is_found_by_its_key_and_never_as_a_record()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let node = l.record(rec).unwrap().budget;
        let refs = l.budget(rec).unwrap().refs;
        let h = l.attach_record_handle(rec, KEY_A).unwrap();
        assert_eq!(l.find_handle(KEY_A), Some(h));
        assert_eq!(l.node_handle(node), Some(h));
        assert!(l.key_in_use(KEY_A));
        // The record lookup and the handle lookup each see only their own kind.
        assert_eq!(l.find(KEY_A), None);
        assert_eq!(l.find_handle(1), None);
        // A second attach finds the state the node has and takes no reference.
        assert_eq!(l.attach_record_handle(rec, KEY_B), Ok(h));
        assert!(!l.key_in_use(KEY_B));
        assert_eq!(l.budget(rec).unwrap().refs, refs + 1);
        let s = l.handle(h).unwrap();
        assert_eq!(
            (s.key, s.node, s.owner, s.limit),
            (KEY_A, node, 1, NODE_NULL)
        );
    }

    #[test]
    fn a_sub_node_lives_while_its_handle_state_or_a_charge_does()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let free = l.arena.free_count();
        let parent_refs = l.budget(rec).unwrap().refs;

        // A sub-node with no charge goes with its handle state.
        let h = l
            .create_sub_node(rec, parent, 8, KEY_A, Membership::Outside)
            .unwrap();
        let node = l.handle(h).unwrap().node;
        assert_eq!(budget::node(&l.arena, node).unwrap().refs, 1);
        assert_eq!(l.budget(rec).unwrap().refs, parent_refs + 1);
        assert_eq!(l.drop_handle(h), Some(0));
        assert_eq!(l.find_handle(KEY_A), None);
        assert!(budget::node(&l.arena, node).is_none());
        assert_eq!(l.budget(rec).unwrap().refs, parent_refs);
        assert_eq!(l.arena.free_count(), free);

        // A charged one outlives it until the charge is released.
        let h = l
            .create_sub_node(rec, parent, 8, KEY_B, Membership::Outside)
            .unwrap();
        let node = l.handle(h).unwrap().node;
        budget::charge(&mut l.arena, node, 3);
        assert_eq!(l.drop_handle(h), Some(0));
        assert_eq!(l.find_handle(KEY_B), None);
        assert_eq!(budget::counts(&l.arena, node).own, 3);
        assert_eq!(budget::reclaim(&l.arena, node).unwrap().handle, NODE_NULL);
        budget::uncharge(&mut l.arena, node, 3);
        assert!(budget::node(&l.arena, node).is_none());
        assert_eq!(l.arena.free_count(), free);
        assert_eq!(l.drop_handle(h), None);
    }

    #[test]
    fn create_sub_node_refuses_a_bad_parent_or_owner_and_leaks_nothing()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let free = l.arena.free_count();
        assert_eq!(
            l.create_sub_node(rec, rec, NO_MAX, KEY_A, Membership::Outside),
            Err(NodeError::Parent)
        );
        let parent = l.record(rec).unwrap().budget;
        assert_eq!(
            l.create_sub_node(parent, parent, NO_MAX, KEY_A, Membership::Outside),
            Err(NodeError::Parent)
        );
        assert_eq!(l.arena.free_count(), free);
        assert!(!l.key_in_use(KEY_A));
    }

    #[test]
    fn a_node_at_the_depth_bound_takes_no_sub_node_or_process_and_leaks_nothing()
    {
        // A node takes `budget::NODE_SLOTS` slots, and each page holds 64.
        let mut l = ledger_with_arena_pages(16);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let mut deepest = l.record(rec).unwrap().budget;
        for _ in 1..budget::MAX_NODE_DEPTH
        {
            deepest = budget::create(
                &mut l.arena,
                NodeSpec {
                    parent: deepest,
                    max: NO_MAX,
                    reserve: false,
                },
            )
            .unwrap();
        }
        let free = l.arena.free_count();
        let held = budget::node(&l.arena, deepest);
        assert_eq!(
            l.create_sub_node(rec, deepest, NO_MAX, KEY_A, Membership::Outside),
            Err(NodeError::Depth)
        );
        assert!(!l.key_in_use(KEY_A));
        let spec = NodeSpec {
            parent: deepest,
            max: NO_MAX,
            reserve: false,
        };
        assert_eq!(l.insert_process(2, spec), Err(NodeError::Depth));
        assert!(l.find(2).is_none());
        assert_eq!(l.arena.free_count(), free);
        assert_eq!(budget::node(&l.arena, deepest), held);
    }

    #[test]
    fn a_reserve_sub_node_needs_a_reserve_parent_and_keeps_a_max()
    {
        let mut l = ledger();
        let plain = l.insert_process(1, NodeSpec::TOP).unwrap();
        let core = l.insert_process(2, NodeSpec::TOP_RESERVE).unwrap();
        let plain_node = l.record(plain).unwrap().budget;
        let core_node = l.record(core).unwrap().budget;
        let free = l.arena.free_count();
        // Refused under a parent outside the reserve, and without a max.
        assert_eq!(
            l.create_sub_node(plain, plain_node, 4, KEY_A, Membership::Reserve),
            Err(NodeError::Parent)
        );
        assert_eq!(
            l.create_sub_node(core, core_node, NO_MAX, KEY_A, Membership::Reserve),
            Err(NodeError::Parent)
        );
        assert_eq!(l.arena.free_count(), free);
        assert!(!l.key_in_use(KEY_A));
        // Under a reserve parent with a max: a reserve node, which may take
        // the pages a node outside the reserve must leave, up to its max.
        let h = l
            .create_sub_node(core, core_node, 4, KEY_A, Membership::Reserve)
            .unwrap();
        let node = l.handle(h).unwrap().node;
        assert!(budget::node(&l.arena, node).unwrap().reserve());
        assert_eq!(budget::admit(&l.arena, node, 4, 0, 10, 10), Ok(()));
        assert_eq!(
            budget::admit(&l.arena, node, 5, 0, 10, 10),
            Err(ChargeError::Limit)
        );
        let outside = l
            .create_sub_node(core, core_node, 4, KEY_B, Membership::Outside)
            .unwrap();
        let outside = l.handle(outside).unwrap().node;
        assert!(!budget::node(&l.arena, outside).unwrap().reserve());
        assert_eq!(
            budget::admit(&l.arena, outside, 1, 0, 10, 10),
            Err(ChargeError::Reserve)
        );
        // A reserve sub-node may hold reserve sub-nodes of its own, each with
        // a max, inside its own.
        assert_eq!(
            l.create_sub_node(core, node, NO_MAX, KEY_C, Membership::Reserve),
            Err(NodeError::Parent)
        );
        let inner = l
            .create_sub_node(core, node, 2, KEY_C, Membership::Reserve)
            .unwrap();
        let inner = l.handle(inner).unwrap().node;
        assert!(budget::node(&l.arena, inner).unwrap().reserve());
        // Each one's max only falls: a later max may lower it, never raise
        // it. A node outside the reserve, and a top-level reserve node, may
        // drop theirs.
        assert_eq!(l.set_node_max(node, NO_MAX), Some(4));
        assert_eq!(l.set_node_max(node, NO_MAX - 1), Some(4));
        assert_eq!(l.set_node_max(node, 1 << 40), Some(4));
        assert_eq!(l.set_node_max(inner, NO_MAX), Some(2));
        assert_eq!(l.set_node_max(node, 3), Some(3));
        assert_eq!(l.set_node_max(node, 4), Some(3));
        assert_eq!(budget::node(&l.arena, node).unwrap().max, 3);
        assert_eq!(l.set_node_max(outside, NO_MAX), Some(NO_MAX));
        assert_eq!(l.set_node_max(core_node, NO_MAX), Some(NO_MAX));
    }

    #[test]
    fn remove_process_drops_every_handle_state_it_owns()
    {
        let mut l = ledger();
        let free = l.arena.free_count();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let other_free = l.arena.free_count();
        let parent = l.record(rec).unwrap().budget;
        let own = l.attach_record_handle(rec, KEY_A).unwrap();
        let a = l
            .create_sub_node(rec, parent, 8, KEY_B, Membership::Outside)
            .unwrap();
        let b = l
            .create_sub_node(rec, parent, NO_MAX, KEY_C, Membership::Outside)
            .unwrap();
        assert_eq!(l.set_limit(own, rec, 40, 1), Ok(0));
        assert_eq!(l.set_limit(b, rec, 42, 4), Ok(0));
        assert_eq!(l.set_limit(b, rec, 43, 8), Ok(42));
        // Dropping one from the middle of the owner's list keeps the rest
        // linked.
        assert_eq!(l.set_limit(a, rec, 41, 2), Ok(0));
        assert_eq!(l.drop_handle(a), Some(41));
        let mut released = Vec::new();
        l.remove_process(1, pool_all, |c| released.push(c)).unwrap();
        released.sort_unstable();
        assert_eq!(released, [40, 43]);
        for key in [KEY_A, KEY_B, KEY_C]
        {
            assert!(!l.key_in_use(key));
        }
        // Every slot of the process and its handles is free again; the other
        // process is untouched.
        assert_eq!(l.find(2), Some(other));
        l.remove_process(2, pool_all, |_| {}).unwrap();
        assert_eq!(l.arena.free_count(), free);
        assert!(other_free < free);
    }

    #[test]
    fn set_node_max_grows_only_into_the_parent_chains_headroom()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, spec_max(10)).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let h = l
            .create_sub_node(rec, parent, NO_MAX, KEY_A, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        budget::charge(&mut l.arena, sub, 2);
        // Usage 2 plus the parent's 7 left, the page charged to it for the
        // sub-node's slots taken.
        assert_eq!(l.set_node_max(sub, 50), Some(9));
        assert_eq!(l.set_node_max(sub, 6), Some(6));
        // A max below the usage is kept: it reclaims nothing.
        assert_eq!(l.set_node_max(sub, 1), Some(1));
        assert_eq!(budget::counts(&l.arena, sub).own, 2);
        assert_eq!(l.set_node_max(sub, NO_MAX), Some(NO_MAX));
        // The top node has no parent to bound it.
        assert_eq!(l.set_node_max(parent, 1 << 40), Some(1 << 40));
        assert_eq!(l.set_node_max(rec, 5), None);
    }

    #[test]
    fn for_each_limit_names_each_registered_node_of_the_chain_at_its_limit()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, spec_max(10)).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let top = l.attach_record_handle(rec, KEY_A).unwrap();
        let h = l
            .create_sub_node(rec, parent, 4, KEY_B, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        assert_eq!(l.set_limit(top, rec, 41, 1), Ok(0));
        let limits = |l: &Ledger<VecStore, VecWords>, refused| {
            let mut seen = Vec::new();
            l.for_each_limit(sub, refused, |cap, bits| seen.push((cap, bits)));
            seen
        };
        budget::charge(&mut l.arena, sub, 3);
        assert_eq!(limits(&l, 0), Vec::<(u64, u64)>::new());
        // A refused charge of 2 would take the sub-node over its max; one of
        // 8 would take both nodes over theirs. Only registered nodes count.
        assert_eq!(limits(&l, 2), Vec::<(u64, u64)>::new());
        assert_eq!(limits(&l, 8), [(41, 1)]);
        assert_eq!(l.set_limit(h, rec, 42, 2), Ok(0));
        assert_eq!(limits(&l, 2), [(42, 2)]);
        budget::charge(&mut l.arena, sub, 1);
        assert_eq!(limits(&l, 0), [(42, 2)]);
        assert_eq!(limits(&l, 7), [(42, 2), (41, 1)]);
    }

    /// The limit list of the record `rec`, walked forward, each link's back
    /// link checked against the walk.
    fn limit_list(l: &Ledger<VecStore, VecWords>, rec: NodeIdx) -> Vec<(NodeIdx, LimitReg)>
    {
        let mut out = Vec::new();
        let mut prev = NODE_NULL;
        let mut cur = l.caps(rec).unwrap().limits;
        while let Some(reg) = l.limit_reg(cur)
        {
            assert_eq!(reg.by_prev, prev, "a back link that is not the walk's");
            assert_eq!(reg.by, rec);
            out.push((cur, reg));
            prev = cur;
            cur = reg.by_next;
        }
        assert_eq!(cur, NODE_NULL);
        out
    }

    /// Under limit registrations set, replaced and taken in any order, and a
    /// donation-end registration set and replaced, the registrant's list is
    /// linked both ways, holds every registration once, keeps the
    /// donation-end one at its head, and a teardown's drop of each frees
    /// every slot.
    #[test]
    fn the_limit_list_stays_doubly_linked_with_the_donation_end_at_its_head()
    {
        let mut l = ledger_with_arena_pages(2);
        let rec = l.insert_process(1, spec_max(64)).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let mut states = vec![l.attach_record_handle(rec, KEY_A).unwrap()];
        for key in 0..5
        {
            let h = l
                .create_sub_node(rec, parent, 4, KEY_B + (key << 8), Membership::Outside)
                .unwrap();
            states.push(h);
        }
        let free = l.arena.free_count();
        // The model: the cap each state's registration holds, and the
        // donation-end cap.
        let mut caps: Vec<u64> = vec![0; states.len()];
        let mut donation = 0;
        let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
        for step in 1..=400u64
        {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let i = usize::try_from(seed % 6).unwrap();
            match (seed >> 8) % 3
            {
                0 =>
                {
                    assert_eq!(l.set_limit(states[i], rec, step, 1), Ok(caps[i]));
                    caps[i] = step;
                }
                1 =>
                {
                    assert_eq!(l.clear_limit(states[i]), caps[i]);
                    caps[i] = 0;
                }
                _ =>
                {
                    assert_eq!(l.set_donation_end(rec, step, 2), Ok(donation));
                    donation = step;
                }
            }
            let list = limit_list(&l, rec);
            let mut want: Vec<u64> = caps.iter().copied().filter(|&c| c != 0).collect();
            if donation != 0
            {
                want.push(donation);
                assert_eq!(list[0].1.handle, NODE_NULL);
                assert_eq!(l.donation_end_reg(rec).map(|(_, r)| r.cap), Some(donation));
            }
            else
            {
                assert!(l.donation_end_reg(rec).is_none());
            }
            assert!(list.iter().skip(1).all(|(_, r)| r.handle != NODE_NULL));
            let mut have: Vec<u64> = list.iter().map(|(_, r)| r.cap).collect();
            have.sort_unstable();
            want.sort_unstable();
            assert_eq!(have, want);
        }
        let mut released = Vec::new();
        while let Some(reg) = l.caps(rec).map(|c| c.limits).filter(|&r| r != NODE_NULL)
        {
            l.drop_first_limit(rec, reg, &mut |cap| released.push(cap));
            let _ = limit_list(&l, rec);
        }
        assert_eq!(l.caps(rec).unwrap().limits, NODE_NULL);
        assert_eq!(
            released.len(),
            caps.iter().filter(|&&c| c != 0).count() + usize::from(donation != 0)
        );
        assert_eq!(l.arena.free_count(), free);
    }

    /// Under grants and releases by many holders in any order, the holder
    /// tree holds one link per holder with frames, in badge order, with its
    /// count; once the state is dropped, the retire step sends each holder
    /// that registered one its donation-end Notification and frees every
    /// link.
    #[test]
    fn the_holder_tree_counts_each_holder_and_retires_whole()
    {
        let mut l = ledger_with_arena_pages(3);
        let owner = l.insert_process(1, spec_max(64)).unwrap();
        let parent = l.record(owner).unwrap().budget;
        let h = l
            .create_sub_node(owner, parent, 64, KEY_A, Membership::Outside)
            .unwrap();
        let node = l.handle(h).unwrap().node;
        for badge in 10..30
        {
            let rec = l.insert_process(badge, NodeSpec::TOP).unwrap();
            if badge % 3 == 0
            {
                l.set_donation_end(rec, 100 + badge, 1).unwrap();
            }
        }
        let free = l.arena.free_count();
        let mut model = std::collections::BTreeMap::<u64, u64>::new();
        let mut seed: u64 = 0x94D0_49BB_1331_11EB;
        for _ in 0..600
        {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let badge = 10 + seed % 20;
            if (seed >> 8) % 2 == 0
            {
                assert!(l.note_holder(node, badge));
                *model.entry(badge).or_default() += 1;
            }
            else
            {
                l.drop_holder_frame(node, badge);
                if let Some(n) = model.get_mut(&badge)
                {
                    *n -= 1;
                    if *n == 0
                    {
                        let _ = model.remove(&badge);
                    }
                }
            }
            let want: Vec<(u64, u64)> = model.iter().map(|(&b, &n)| (b, n)).collect();
            assert_eq!(holders(&l, h), want);
        }
        let used = u64::try_from(model.len()).unwrap();
        assert_eq!(l.arena.free_count(), free - used);
        let want_sent: Vec<u64> = model
            .keys()
            .filter(|&&b| b % 3 == 0)
            .map(|&b| 100 + b)
            .collect();
        assert_eq!(l.drop_handle(h), Some(0));
        let mut sent = Vec::new();
        while l.retire_released(1, |cap, _| sent.push(cap)) > 0
        {}
        sent.sort_unstable();
        assert_eq!(sent, want_sent);
        // The holder links, the state and its owned link are freed, and the
        // node, which nothing charges.
        assert_eq!(l.arena.free_count(), free + SUB_NODE_SLOTS);
    }

    /// The states the owned links of the record `rec` name, head first, each
    /// link checked to name the one before it and to be the one its state
    /// names.
    fn owned(l: &Ledger<VecStore, VecWords>, rec: NodeIdx) -> Vec<NodeIdx>
    {
        let mut out = Vec::new();
        let mut prev = NODE_NULL;
        let mut cur = l.caps(rec).unwrap().handles;
        while let Node::Owned(o) = l.arena.get(cur).node
        {
            assert_eq!(o.prev, prev);
            let back = l
                .handle(o.state)
                .map(|s| s.owned)
                .or_else(|| l.object(o.state).map(|ob| ob.owned));
            assert_eq!(back, Some(cur));
            out.push(o.state);
            prev = cur;
            cur = l.arena.get(cur).next;
        }
        assert_eq!(cur, NODE_NULL);
        out
    }

    /// As node handle states and memory objects are made and dropped in any
    /// order, the owner's list holds a link for each live one, newest first,
    /// linked both ways; a teardown's drops from the head empty it.
    #[test]
    fn the_owned_list_stays_doubly_linked_as_states_come_and_go()
    {
        let mut l = ledger_with_arena_pages(16);
        // SAFETY: the test word store grows on write.
        unsafe { l.index.add_page(&mut l.arena) };
        let rec = l.insert_process(1, spec_max(1 << 20)).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let mut model: Vec<NodeIdx> = Vec::new();
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        let mut key = 0x100;
        let mut id = 0;
        for _ in 0..400
        {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if model.is_empty() || seed % 3 != 0
            {
                key += 1;
                if l.index.wants_page()
                {
                    // SAFETY: the test word store grows on write.
                    unsafe { l.index.add_page(&mut l.arena) };
                }
                let s = if seed % 4 == 1
                {
                    let g = l
                        .push_grant(rec, id, 1, id * PAGE_SIZE, UNMAPPED, GrantCharge::Own)
                        .unwrap();
                    id += 1;
                    l.seal_object(rec, &[g], key).unwrap()
                }
                else
                {
                    l.create_sub_node(rec, parent, 1, key, Membership::Outside)
                        .unwrap()
                };
                model.insert(0, s);
            }
            else
            {
                let i = usize::try_from(seed >> 8).unwrap() % model.len();
                let s = model.remove(i);
                if !l.release_object(s)
                {
                    assert_eq!(l.drop_handle(s), Some(0));
                }
            }
            assert_eq!(owned(&l, rec), model);
        }
        while let Some(head) = l.caps(rec).map(|c| c.handles).filter(|&h| h != NODE_NULL)
        {
            l.drop_first_owned(rec, head, &mut |_| panic!("no limit cap"));
            let _ = model.remove(0);
            assert_eq!(owned(&l, rec), model);
        }
        assert_eq!(model, Vec::<NodeIdx>::new());
    }

    /// The slots a drop of a node handle state reads at most, whatever its
    /// owner owns: the state, its owned link and the links beside it, the
    /// index chain its key is on, and its node's slots.
    const OWNED_DROP_READS: u64 = 64;

    /// The slots a drop of the oldest of `n` node handle states of one owner,
    /// the deepest on its list, reads.
    fn owned_drop_reads(n: u64) -> u64
    {
        let mut l = Ledger::new(
            CountingStore::default(),
            VecWords::default(),
            VecWords::default(),
            refuse_merge,
        );
        for _ in 0..(8 * n / crate::SLOTS_PER_PAGE + 8)
        {
            // SAFETY: the counting store's vector grows on write.
            unsafe { l.arena.add_page() };
        }
        // SAFETY: the test word store grows on write.
        unsafe { l.index.add_page(&mut l.arena) };
        let rec = l.insert_process(1, spec_max(1 << 20)).unwrap();
        let parent = l.record(rec).unwrap().budget;
        let mut first = NODE_NULL;
        for i in 0..n
        {
            if l.index.wants_page()
            {
                // SAFETY: the test word store grows on write.
                unsafe { l.index.add_page(&mut l.arena) };
            }
            let h = l
                .create_sub_node(rec, parent, 1, 0x100 + i, Membership::Outside)
                .unwrap();
            if i == 0
            {
                first = h;
            }
        }
        let before = l.arena.store().reads.get();
        assert_eq!(l.drop_handle(first), Some(0));
        l.arena.store().reads.get() - before
    }

    // The defect caught: a drop of a node handle state, or a release of a
    // memory object, that walks its owner's list to unlink it, so the time it
    // holds the ledger lock grows with what the owner owns (#2063).
    #[test]
    fn a_handle_state_leaves_its_owners_list_in_a_bounded_number_of_slots()
    {
        for n in [2, 64, 4096]
        {
            let reads = owned_drop_reads(n);
            assert!(reads <= OWNED_DROP_READS, "{n} states: {reads} reads");
        }
    }

    /// The holder links of the handle state `h`, as (badge, frames).
    fn holders(l: &Ledger<VecStore, VecWords>, h: NodeIdx) -> Vec<(u64, u64)>
    {
        let mut out = Vec::new();
        let root = l.handle(h).unwrap().holders;
        let mut cur = aa::first::<HolderLink, _>(&l.arena, root);
        while let Some(link) = cur
        {
            let (hl, _, _) = aa::read::<HolderLink, _>(&l.arena, link).unwrap();
            out.push((hl.badge, hl.frames));
            cur = aa::after::<HolderLink, _>(&l.arena, root, link);
        }
        out
    }

    #[test]
    fn a_charged_grant_lands_on_the_named_node_and_returns_on_release()
    {
        let mut l = ledger_with_pool(64);
        let client = l.insert_process(1, NodeSpec::TOP_RESERVE).unwrap();
        let server = l.insert_process(2, NodeSpec::TOP).unwrap();
        let parent = l.record(client).unwrap().budget;
        let h = l
            .create_sub_node(client, parent, 8, KEY_A, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        let other = l
            .create_sub_node(client, parent, 8, KEY_B, Membership::Outside)
            .unwrap();
        let other = l.handle(other).unwrap().node;

        let first = l
            .push_grant(server, 5, 3, 0x5000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        assert_eq!(l.granted_frame(server, first).unwrap().1.charge, sub);
        // The charge is the node's and its chain's, never the holder's, and
        // leaves a sibling untouched.
        // The client's own count holds a page for its two sub-nodes' slots.
        assert_eq!(budget::counts(&l.arena, sub).own, 3);
        assert_eq!(l.counts(client).unwrap().subtree, 3 + 1);
        assert_eq!(l.counts(server).unwrap().subtree, 0);
        assert_eq!(budget::counts(&l.arena, other).subtree, 0);
        // The node's max admits what it has left and refuses more as a limit.
        assert_eq!(l.admit_node(sub, 5, 0, 0), Ok(()));
        assert_eq!(l.admit_node(sub, 6, 0, 0), Err(ChargeError::Limit));
        assert_eq!(l.admit_node(other, 8, 0, 0), Ok(()));
        // The growth floor is the named node's: a sub-node is outside the
        // system reserve, whatever its owner's node is.
        assert_eq!(l.admit(client, 1, 0, 64), Ok(()));
        assert_eq!(l.admit_node(sub, 1, 0, 64), Err(ChargeError::Reserve));

        // One link per holder, counting its frames.
        let second = l
            .push_grant(server, 6, 2, 0x8000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        assert_eq!(holders(&l, h), [(2, 2)]);
        assert_eq!(budget::counts(&l.arena, sub).own, 5);

        assert!(l.release_frame_by_region(server, first, pool_all));
        assert_eq!(budget::counts(&l.arena, sub).own, 2);
        assert_eq!(holders(&l, h), [(2, 1)]);
        assert_eq!(l.pop_frame(server).map(|f| f.region_id), Some(second));
        assert_eq!(budget::counts(&l.arena, sub).own, 0);
        // The page for the live sub-nodes' slots is all the client holds.
        assert_eq!(l.counts(client).unwrap().subtree, 1);
        assert_eq!(holders(&l, h), Vec::<(u64, u64)>::new());
    }

    // The defect caught: a teardown that takes a grant charged through a
    // charge-only node handle back before the revoke of its derivations, so
    // the run waits deferred on the copies its holder lent out, or is pooled
    // and granted again before the revoke, which then cuts its next grantee's
    // grant; a revoke of a grant taken on the holder's own account; a list of
    // owed revokes that misses a frame the next batch reaches; or, while one
    // call's revoke runs with no lock held, another call that revokes the
    // grant again or takes it back.
    #[test]
    fn a_teardown_takes_a_charge_only_grant_back_only_after_its_revoke()
    {
        const DEAD: u64 = 2;
        let mut l = ledger_with_pool(64);
        let client = l.insert_process(1, NodeSpec::TOP_RESERVE).unwrap();
        let server = l.insert_process(DEAD, NodeSpec::TOP).unwrap();
        let parent = l.record(client).unwrap().budget;
        let h = l
            .create_sub_node(client, parent, 16, KEY_A, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        // A charge-only grant whose holder lent a copy out, one on the
        // holder's own account it lent out too, and a charge-only grant with
        // no derivation, pushed so the last is the frame list's head.
        let (held, held_pages, held_phys) = take(&mut l, 2, crate::Fit::Contiguous);
        l.push_grant(
            server,
            held,
            held_pages,
            held_phys,
            UNMAPPED,
            GrantCharge::ChargeOnly(sub),
        )
        .unwrap();
        let (own, own_pages, own_phys) = take(&mut l, 4, crate::Fit::Contiguous);
        l.push_grant(server, own, own_pages, own_phys, UNMAPPED, GrantCharge::Own)
            .unwrap();
        let (bare, bare_pages, bare_phys) = take(&mut l, 8, crate::Fit::Contiguous);
        l.push_grant(
            server,
            bare,
            bare_pages,
            bare_phys,
            UNMAPPED,
            GrantCharge::ChargeOnly(sub),
        )
        .unwrap();
        let free = l.pool.free_pages();
        // The caps a derivation of which another process holds.
        let derived = core::cell::RefCell::new(vec![held, own]);
        let quiescent = |run: &FreeRun| !derived.borrow().contains(&run.cap_slot);

        // A live record owes no revoke the teardown lists.
        let mut out = [0u64; 3];
        assert_eq!(l.begin_revokes(DEAD, &mut out), 0);
        assert_eq!(l.begin_teardown(server), 0);
        // Before the revoke the batch takes nothing back.
        assert_eq!(
            l.teardown(DEAD, TeardownBudget::UNBOUNDED, |_| 0, quiescent, |_| {}),
            Teardown::More
        );
        assert_eq!((l.pool.free_pages(), l.deferred.pages()), (free, 0));
        // The list covers the frames a batch of as many steps reaches, names
        // no grant on the holder's own account, and no grant a call is
        // revoking already.
        assert_eq!(l.begin_revokes(DEAD, &mut out[..1]), 1);
        assert_eq!(out[0], bare);
        assert_eq!(l.begin_revokes(DEAD, &mut out[..2]), 0);
        // While that revoke runs, another call's batch takes nothing back and
        // answers that its caller waits; a mark of a revoke not begun changes
        // nothing.
        assert_eq!(
            l.teardown(DEAD, TeardownBudget::UNBOUNDED, |_| 0, quiescent, |_| {}),
            Teardown::Revoking
        );
        l.revoked(DEAD, out.len(), &[held], &[]);
        l.revoked(DEAD, out.len(), &[], &[held]);
        assert_eq!((l.pool.free_pages(), l.deferred.pages()), (free, 0));
        // The revoke made and marked, the next call goes on.
        derived.borrow_mut().retain(|&c| c != bare);
        l.revoked(DEAD, out.len(), &[bare], &[]);
        let mut revoked = vec![bare];

        // The teardown as memmgr runs it, a batch of one step at a time: the
        // owed revokes of the frames the batch reaches, then the batch.
        let one = TeardownBudget {
            steps: 1,
            cost: u64::MAX,
        };
        loop
        {
            let mut owed = [0u64; 1];
            let n = l.begin_revokes(DEAD, &mut owed);
            for &cap in &owed[..n]
            {
                derived.borrow_mut().retain(|&c| c != cap);
                revoked.push(cap);
            }
            l.revoked(DEAD, owed.len(), &owed[..n], &[]);
            if l.teardown(DEAD, one, |_| 0, quiescent, |_| {}) == Teardown::Gone
            {
                break;
            }
        }
        // Each charge-only grant was revoked once and pooled; the grant on
        // the holder's own account was not revoked, and waits deferred on the
        // copy it lent.
        assert_eq!(revoked, [bare, held]);
        assert_eq!(l.deferred.pages(), u64::from(own_pages));
        assert_eq!(
            l.pool.free_pages(),
            free + u64::from(bare_pages + held_pages)
        );
        assert_eq!(budget::counts(&l.arena, sub).own, 0);
        assert_eq!(holders(&l, h), Vec::<(u64, u64)>::new());
    }

    // The defect caught: a grant whose revoke the kernel cut short taken back
    // with copies of it left, or never owed again, so its teardown never ends;
    // a second call on the record, while a call's revokes run, that makes one
    // of them too, or takes a grant back; or a call that nobody else is ahead
    // of and that gets the teardown no further.
    #[test]
    fn a_revoke_cut_short_is_owed_again_and_every_call_gets_on()
    {
        const DEAD: u64 = 2;
        // What one call of the kernel's revoke ends at most.
        const CALL: u64 = 256;
        // The copies each grant was lent on in, the list's head last.
        const COPIES: [u64; 4] = [300, 0, 1000, 256];
        let mut l = ledger_with_pool(64);
        let client = l.insert_process(1, NodeSpec::TOP_RESERVE).unwrap();
        let server = l.insert_process(DEAD, NodeSpec::TOP).unwrap();
        let parent = l.record(client).unwrap().budget;
        let h = l
            .create_sub_node(client, parent, 16, KEY_A, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        let before = l.pool.free_pages();
        let copies = core::cell::RefCell::new(Vec::new());
        for n in COPIES
        {
            let (cap, pages, phys) = take(&mut l, 1, crate::Fit::Contiguous);
            l.push_grant(
                server,
                cap,
                pages,
                phys,
                UNMAPPED,
                GrantCharge::ChargeOnly(sub),
            )
            .unwrap();
            copies.borrow_mut().push((cap, n));
        }
        let quiescent = |run: &FreeRun| {
            copies
                .borrow()
                .iter()
                .all(|&(cap, n)| cap != run.cap_slot || n == 0)
        };
        // What is left to do: the copies, and the grants not taken back.
        let left = |l: &Ledger<VecStore, VecWords>| {
            copies.borrow().iter().map(|&(_, n)| n).sum::<u64>() + budget::counts(&l.arena, sub).own
        };
        assert_eq!(l.begin_teardown(server), 0);

        let mut calls = 0;
        loop
        {
            calls += 1;
            let was = left(&l);
            let mut owed = [0u64; 4];
            let n = l.begin_revokes(DEAD, &mut owed);
            let owed = &owed[..n];
            if n > 0
            {
                // Another call, while this one's revokes run: it begins none,
                // takes nothing back, and waits.
                assert_eq!(l.begin_revokes(DEAD, &mut [0; 4]), 0);
                l.revoked(DEAD, 4, &[], &[]);
                assert_eq!(
                    l.teardown(DEAD, TeardownBudget::UNBOUNDED, |_| 0, quiescent, |_| {}),
                    Teardown::Revoking
                );
                assert_eq!(left(&l), was);
            }
            let mut ended = 0;
            for &cap in owed
            {
                let mut copies = copies.borrow_mut();
                let (_, tree) = copies.iter_mut().find(|(c, _)| *c == cap).unwrap();
                *tree = tree.saturating_sub(CALL);
                if *tree > 0
                {
                    break;
                }
                ended += 1;
            }
            l.revoked(DEAD, 4, &owed[..ended], &owed[ended..]);
            let state = l.teardown(DEAD, TeardownBudget::UNBOUNDED, |_| 0, quiescent, |_| {});
            assert_eq!(l.deferred.pages(), 0, "a grant taken back with copies left");
            if state == Teardown::Gone
            {
                break;
            }
            assert_eq!(state, Teardown::More);
            assert!(left(&l) < was, "call {calls} got the teardown no further");
        }
        // One call for each revoke cut short, 3 of 1000 copies and 1 of 300,
        // and the last.
        assert_eq!(calls, 5);
        assert_eq!(l.pool.free_pages(), before);
        assert_eq!(budget::counts(&l.arena, sub).own, 0);
    }

    #[test]
    fn push_grant_refuses_a_node_without_handle_state_unchanged()
    {
        let mut l = ledger();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let node = l.record(rec).unwrap().budget;
        let r = l.record(rec).unwrap();
        let free = l.arena.free_count();
        // The record's node has no handle state until one is attached.
        assert_eq!(
            l.push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Full(node)),
            None
        );
        assert_eq!(l.record(rec), Some(r));
        assert_eq!(l.arena.free_count(), free);
        assert_eq!(l.counts(rec).unwrap().own, 0);
    }

    #[test]
    fn node_release_keeps_the_charge_on_the_node_and_names_each_holder_once()
    {
        let mut l = ledger();
        let client = l.insert_process(1, NodeSpec::TOP).unwrap();
        let a = l.insert_process(2, NodeSpec::TOP).unwrap();
        let b = l.insert_process(3, NodeSpec::TOP).unwrap();
        let unregistered = l.insert_process(4, NodeSpec::TOP).unwrap();
        let parent = l.record(client).unwrap().budget;
        let h = l
            .create_sub_node(client, parent, NO_MAX, KEY_A, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        assert_eq!(l.set_donation_end(a, 50, 4), Ok(0));
        assert_eq!(l.set_donation_end(b, 60, 8), Ok(0));
        let a1 = l
            .push_grant(a, 1, 1, 0x1000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        let a2 = l
            .push_grant(a, 2, 1, 0x2000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        let b1 = l
            .push_grant(b, 3, 2, 0x3000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        let u1 = l
            .push_grant(unregistered, 4, 1, 0x5000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();

        // The owner sheds nothing by releasing the node: the charge stays on
        // it, inside the owner's subtree, until each holder lets go.
        let free = l.arena.free_count();
        assert_eq!(l.drop_handle(h), Some(0));
        assert_eq!(l.find_handle(KEY_A), None);
        assert_eq!(l.handle(h), None);
        // The retire step tells each holder with a registration, a step for
        // each of the three holder links, and a last one frees the state.
        // Only the state's owned link is free by now.
        assert!(l.retire_due());
        assert_eq!(l.arena.free_count(), free + 1);
        let mut seen = Vec::new();
        assert_eq!(l.retire_released(2, |cap, bits| seen.push((cap, bits))), 2);
        assert_eq!(
            l.retire_released(u64::MAX, |cap, bits| seen.push((cap, bits))),
            2
        );
        seen.sort_unstable();
        assert_eq!(seen, [(50, 4), (60, 8)]);
        assert!(!l.retire_due());
        assert_eq!(l.arena.free_count(), free + 5);
        assert_eq!(budget::counts(&l.arena, sub).own, 5);
        // And the client's own, the page charged for the sub-node's slots.
        assert_eq!(l.counts(client).unwrap().subtree, 5 + 1);
        for (rec, id) in [(a, a1), (a, a2), (b, b1), (unregistered, u1)]
        {
            assert!(l.release_frame_by_region(rec, id, pool_all));
        }
        assert!(budget::node(&l.arena, sub).is_none());
        assert_eq!(l.counts(client).unwrap().subtree, 0);
    }

    #[test]
    fn a_charge_outlives_its_nodes_owner_and_returns_at_the_holders_death()
    {
        let mut l = ledger();
        let client = l.insert_process(1, NodeSpec::TOP).unwrap();
        let server = l.insert_process(2, NodeSpec::TOP).unwrap();
        let parent = l.record(client).unwrap().budget;
        let own = l.attach_record_handle(client, KEY_A).unwrap();
        let h = l
            .create_sub_node(client, parent, NO_MAX, KEY_B, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        assert_eq!(l.set_donation_end(server, 50, 4), Ok(0));
        l.push_grant(server, 1, 2, 0x1000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        l.push_grant(server, 2, 3, 0x4000, UNMAPPED, GrantCharge::Full(parent))
            .unwrap();
        assert_eq!(holders(&l, own), [(2, 1)]);
        // Each holder of each node the owner's states name, once per state,
        // by the retire step after the teardown.
        assert_eq!(l.begin_teardown(client), 0);
        assert_eq!(
            l.teardown(1, TeardownBudget::UNBOUNDED, |_| 0, pool_all, |_| {}),
            Teardown::Gone
        );
        let mut seen = Vec::new();
        let _ = l.retire_released(u64::MAX, |cap, bits| seen.push((cap, bits)));
        assert_eq!(seen, [(50, 4), (50, 4)]);

        assert!(!l.key_in_use(KEY_A) && !l.key_in_use(KEY_B));
        // The parent keeps the page charged for the sub-nodes' slots while
        // a sub-node lives.
        assert_eq!(budget::counts(&l.arena, sub).own, 2);
        assert_eq!(budget::counts(&l.arena, parent).own, 3 + 1);
        assert_eq!(budget::counts(&l.arena, parent).subtree, 5 + 1);

        let mut released = Vec::new();
        l.remove_process(2, pool_all, |cap| released.push(cap))
            .unwrap();
        assert_eq!(released, [50]);
        assert!(budget::node(&l.arena, sub).is_none());
        assert!(budget::node(&l.arena, parent).is_none());
    }

    #[test]
    fn set_donation_end_replaces_in_place_and_goes_with_its_registrant()
    {
        let mut l = ledger();
        let owner = l.insert_process(1, NodeSpec::TOP).unwrap();
        let rec = l.insert_process(2, NodeSpec::TOP).unwrap();
        let parent = l.record(owner).unwrap().budget;
        let h = l
            .create_sub_node(owner, parent, NO_MAX, KEY_A, Membership::Outside)
            .unwrap();
        assert_eq!(l.set_limit(h, rec, 40, 1), Ok(0));
        let free = l.arena.free_count();
        assert_eq!(l.set_donation_end(rec, 50, 4), Ok(0));
        assert_eq!(l.arena.free_count(), free - 1);
        assert_eq!(l.set_donation_end(rec, 51, 8), Ok(50));
        assert_eq!(l.arena.free_count(), free - 1);
        assert_eq!(l.set_donation_end(NODE_NULL, 52, 8), Err(NodeError::Parent));
        // A donation-end registration names no handle state; the limit
        // registration beside it on the list is dropped all the same.
        let mut released = Vec::new();
        while let Some(reg) = l
            .caps(rec)
            .map(|c| c.limits)
            .filter(|&reg| reg != NODE_NULL)
        {
            l.drop_first_limit(rec, reg, &mut |cap| released.push(cap));
        }
        released.sort_unstable();
        assert_eq!(released, [40, 51]);
        assert_eq!(l.arena.free_count(), free + 1);
        assert_eq!(l.handle(h).unwrap().limit, NODE_NULL);
    }

    #[test]
    fn a_grant_charged_to_another_node_is_never_sealed()
    {
        let mut l = ledger();
        let owner = l.insert_process(1, NodeSpec::TOP).unwrap();
        let rec = l.insert_process(2, NodeSpec::TOP).unwrap();
        let parent = l.record(owner).unwrap().budget;
        let h = l
            .create_sub_node(owner, parent, NO_MAX, KEY_A, Membership::Outside)
            .unwrap();
        let sub = l.handle(h).unwrap().node;
        let charged = l
            .push_grant(rec, 1, 1, 0x1000, UNMAPPED, GrantCharge::Full(sub))
            .unwrap();
        let plain = l
            .push_grant(rec, 2, 1, 0x2000, UNMAPPED, GrantCharge::Own)
            .unwrap();
        assert_eq!(
            l.seal_object(rec, &[plain, charged], KEY_B),
            Err(SealError::Grants)
        );
        assert!(l.granted_frame(rec, charged).is_some());
        assert!(l.granted_frame(rec, plain).is_some());
        assert!(!l.key_in_use(KEY_B));
    }

    // Defect guarded: a limit registration filed under the handle state's
    // owner outlives a registrant that is another process, so memmgr's cap
    // keeps that process's Notification, and the memory it was made from,
    // after its death.
    #[test]
    fn a_limit_registration_goes_with_its_registrant()
    {
        let mut l = ledger();
        let free = l.arena.free_count();
        let child = l.insert_process(1, spec_max(10)).unwrap();
        let creator = l.insert_process(2, NodeSpec::TOP).unwrap();
        let third = l.insert_process(3, NodeSpec::TOP).unwrap();
        let h = l.attach_record_handle(child, KEY_A).unwrap();
        let node = l.handle(h).unwrap().node;
        let registered = |l: &Ledger<VecStore, VecWords>| {
            let mut seen = Vec::new();
            l.for_each_limit(node, 1 << 40, |cap, bits| seen.push((cap, bits)));
            seen
        };
        // Neither refusal changes anything: no handle state, no record.
        assert_eq!(l.set_limit(child, creator, 40, 1), Err(NodeError::Parent));
        assert_eq!(l.set_limit(h, h, 40, 1), Err(NodeError::Parent));
        assert_eq!(l.set_limit(h, creator, 40, 1), Ok(0));
        assert_eq!(registered(&l), [(40, 1)]);
        // The registrant's death drops the registration and hands back its cap;
        // the handle state stays with its owner.
        let mut released = Vec::new();
        l.remove_process(2, pool_all, |c| released.push(c)).unwrap();
        assert_eq!(released, [40]);
        assert_eq!(registered(&l), Vec::<(u64, u64)>::new());
        assert_eq!(l.find_handle(KEY_A), Some(h));
        // A later registration replaces the earlier one, and moves it to the
        // new registrant's list: the earlier registrant's death leaves it.
        assert_eq!(l.set_limit(h, child, 41, 2), Ok(0));
        assert_eq!(l.set_limit(h, third, 42, 4), Ok(41));
        assert_eq!(registered(&l), [(42, 4)]);
        assert_eq!(l.caps(child).unwrap().limits, NODE_NULL);
        // Dropping the handle state takes its registration off the
        // registrant's list, whose death then releases nothing.
        assert_eq!(
            l.remove_process(1, pool_all, |c| released.push(c))
                .map(|_| ()),
            Some(())
        );
        assert_eq!(released, [40, 42]);
        assert_eq!(l.caps(third).unwrap().limits, NODE_NULL);
        l.remove_process(3, pool_all, |c| released.push(c)).unwrap();
        assert_eq!(released, [40, 42]);
        assert_eq!(l.arena.free_count(), free);
    }

    /// Register `total` swap slots with storage for them.
    fn register_slots(l: &mut Ledger<VecStore, VecWords>, total: u64)
    {
        assert!(l.slots.set_total(total));
        while l.slots.pages() * crate::disk::SLOT_WORDS_PER_PAGE < total
        {
            // SAFETY: VecWords grows on write.
            unsafe { l.slots.add_page() };
        }
    }

    /// A swap ledger whose first two chunks are compressed into three store
    /// pages each, with four swap slots.
    fn disk_ledger() -> (Ledger<VecStore, VecWords>, NodeIdx, NodeIdx)
    {
        let (mut l, rec, reg) = swap_ledger(2);
        swap_out(&mut l, rec, reg, 0, 1, 3);
        swap_out(&mut l, rec, reg, 1, 1, 3);
        register_slots(&mut l, 4);
        (l, rec, reg)
    }

    #[test]
    fn a_chunk_written_to_disk_frees_its_store_and_a_restore_frees_its_slot()
    {
        let (mut l, rec, reg) = disk_ledger();
        let total = pool_pages(&l);
        let free = l.pool.free_pages();
        let slot = l
            .begin_write(rec, reg, BASE + PAGE_SIZE, 41, 1000, None)
            .unwrap();
        let entry = l.chunk_at(reg, BASE);
        assert_eq!(entry.state(), ChunkState::Writing);
        let (idx, n) = l.disk_at(slot).unwrap();
        assert_eq!(entry.disk(), Some(idx));
        assert_eq!(
            (n.rec, n.reg, n.page_base, n.nonce, n.len, n.state),
            (rec, reg, BASE, 41, 1000, DiskState::Writing)
        );
        // In flight, the store stays: a fault restores from it.
        assert_eq!((l.store_pages(), l.disk_pages(), l.slots.used()), (6, 0, 1));
        assert_eq!(pool_pages(&l), total);
        // Written: the store returns to the pool; the pages stay charged.
        assert_eq!(l.finish_write(slot, |_| true), Ok(3));
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::OnDisk);
        assert_eq!(
            (l.store_pages(), l.disk_pages(), l.swapped_pages()),
            (3, 16, 32)
        );
        assert_eq!(l.pool.free_pages(), free + 3);
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
        // A second end of the same write changes nothing.
        assert_eq!(l.finish_write(slot, |_| true), Err(SwapError::NotWriting));
        // The restore takes runs for the chunk and frees the slot and node.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        let slots_free = l.arena.free_count();
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(0)
        );
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::Resident);
        assert_eq!(
            (l.disk_pages(), l.swapped_pages(), l.swapped_of(rec)),
            (0, 16, 16)
        );
        assert_eq!((l.disk_at(slot), l.slots.used()), (None, 0));
        // The run's descriptor took a slot; the disk node gave one back.
        assert_eq!(l.arena.free_count(), slots_free);
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
    }

    // Defect guarded: a SWAP_RESTORE that names only a slot, made for a use of
    // the slot that a restore ended, reaches the chunk a later SWAP_TAKE put
    // in the slot, whose tag check then fails on the old bytes and loses a
    // chunk whose bytes are good.
    #[test]
    fn a_slot_word_names_only_the_on_disk_chunk_of_the_seal_it_was_made_for()
    {
        let (mut l, rec, reg) = disk_ledger();
        let slot = l.begin_write(rec, reg, BASE, 41, 1000, None).unwrap();
        let word = crate::disk::slot_word(slot, 1000, 41);
        // In flight, the chunk is not on disk.
        assert_eq!(l.on_disk_named(word), None);
        assert_eq!(l.finish_write(slot, |_| true), Ok(3));
        let n = l.on_disk_named(word).unwrap();
        assert_eq!((n.page_base, n.nonce, n.slot), (BASE, 41, slot));
        // Another seal's generation, or another byte count, names nothing.
        assert_eq!(
            l.on_disk_named(crate::disk::slot_word(slot, 1000, 42)),
            None
        );
        assert_eq!(l.on_disk_named(crate::disk::slot_word(slot, 999, 41)), None);
        // Restored, the slot is free; taken again for the other chunk, the
        // first word names nothing, and the chunk on disk stays.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(0)
        );
        assert_eq!(l.on_disk_named(word), None);
        let other = BASE + crate::CHUNK_BYTES;
        assert_eq!(l.begin_write(rec, reg, other, 42, 1000, None), Ok(slot));
        assert_eq!(l.finish_write(slot, |_| true), Ok(3));
        assert_eq!(l.on_disk_named(word), None);
        let later = crate::disk::slot_word(slot, 1000, 42);
        assert_eq!(l.on_disk_named(later).map(|n| n.page_base), Some(other));
        assert_eq!(l.chunk_at(reg, other).state(), ChunkState::OnDisk);
    }

    // Defect guarded: the decline of a restore made ahead of any fault left on
    // the chunk, so a fault long after it is held, or its thread killed, for
    // memory that may be free by then, with no restore tried for it.
    #[test]
    fn a_decline_of_a_restore_no_fault_waits_for_answers_no_fault()
    {
        const PAGE: NonZeroU16 = NonZeroU16::new(7).unwrap();
        let (mut l, rec, reg) = disk_ledger();
        let slot = l.begin_write(rec, reg, BASE, 41, 1000, None).unwrap();
        let word = crate::disk::slot_word(slot, 1000, 41);
        assert_eq!(l.finish_write(slot, |_| true), Ok(3));
        let (disk, n) = l.disk_at(slot).unwrap();
        assert!(!l.leave_decline(word, RestoreFor::Ahead, PAGE));
        assert_eq!(l.take_decline(disk), None);
        assert_eq!(l.disk_at(slot), Some((disk, n)));
        // One made ahead takes nothing from the fault another one was made for.
        assert!(l.leave_decline(word, RestoreFor::HeldFault, PAGE));
        assert!(!l.leave_decline(word, RestoreFor::Ahead, PAGE));
        assert_eq!(l.take_decline(disk), Some(PAGE));
    }

    // Defect guarded: a restore's decline that answers more than one fault, so
    // the chunk is never read again once its memory is back, or that reaches
    // another chunk, the next to take the slot.
    #[test]
    fn a_restores_decline_answers_the_next_fault_of_its_chunk_alone()
    {
        const DRAW: NonZeroU16 = NonZeroU16::new(11).unwrap();
        const PAGE: NonZeroU16 = NonZeroU16::new(7).unwrap();
        let (mut l, rec, reg) = disk_ledger();
        let slot = l.begin_write(rec, reg, BASE, 41, 1000, None).unwrap();
        let word = crate::disk::slot_word(slot, 1000, 41);
        // In flight, the chunk is not on disk.
        assert!(!l.leave_decline(word, RestoreFor::HeldFault, DRAW));
        assert_eq!(l.finish_write(slot, |_| true), Ok(3));
        let (disk, n) = l.disk_at(slot).unwrap();
        assert_eq!(l.take_decline(disk), None);
        // The later decline stands, for one fault, and the chunk's seal and
        // slot are untouched.
        assert!(l.leave_decline(word, RestoreFor::HeldFault, DRAW));
        assert!(l.leave_decline(word, RestoreFor::HeldFault, PAGE));
        assert_eq!(l.take_decline(disk), Some(PAGE));
        assert_eq!(l.take_decline(disk), None);
        assert_eq!(l.on_disk_named(word), Some(n));
        // One left when the chunk is restored goes with its node.
        assert!(l.leave_decline(word, RestoreFor::HeldFault, DRAW));
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(0)
        );
        assert!(!l.leave_decline(word, RestoreFor::HeldFault, DRAW));
        let other = BASE + crate::CHUNK_BYTES;
        assert_eq!(l.begin_write(rec, reg, other, 42, 1000, None), Ok(slot));
        assert_eq!(l.finish_write(slot, |_| true), Ok(3));
        let (disk, _) = l.disk_at(slot).unwrap();
        assert_eq!(l.take_decline(disk), None);
    }

    #[test]
    fn a_restore_during_a_write_cancels_it_and_its_slot_waits_for_the_write()
    {
        let (mut l, rec, reg) = disk_ledger();
        let total = pool_pages(&l);
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        // The restore reads the store the disk node holds and frees it.
        let mut seen = 0;
        l.for_each_store_run(l.chunk_at(reg, BASE), |r| seen += r.page_count);
        assert_eq!(seen, 3);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(3)
        );
        assert_eq!(
            l.disk_at(slot).map(|(_, n)| n.state),
            Some(DiskState::Cancelled)
        );
        assert_eq!((l.slots.used(), l.store_pages()), (1, 3));
        // The write's end frees the slot and leaves the chunk alone.
        let resident = l.chunk_at(reg, BASE);
        assert_eq!(l.finish_write(slot, |_| true), Ok(0));
        assert_eq!((l.slots.used(), l.chunk_at(reg, BASE)), (0, resident));
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn an_abandoned_or_ended_write_leaves_the_chunk_compressed_on_its_store()
    {
        let (mut l, rec, reg) = disk_ledger();
        let total = pool_pages(&l);
        let compressed = l.chunk_at(reg, BASE);
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        assert_eq!(l.abandon_write(slot), Ok(()));
        assert_eq!(l.chunk_at(reg, BASE), compressed);
        assert_eq!((l.slots.used(), l.store_pages()), (0, 6));
        assert_eq!(l.abandon_write(slot), Err(SwapError::NotWriting));
        // A new registration ends the write in flight, and keeps the chunk
        // already on disk.
        let a = l.begin_write(rec, reg, BASE, 2, 100, None).unwrap();
        l.finish_write(a, |_| true).unwrap();
        let b = l.begin_write(rec, reg, BASE + CHUNK, 3, 100, None).unwrap();
        l.end_write();
        assert_eq!(l.writing(), None);
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::OnDisk);
        assert_eq!(
            l.chunk_at(reg, BASE + CHUNK).state(),
            ChunkState::Compressed
        );
        assert_eq!((l.slots.used(), l.disk_at(b)), (1, None));
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn a_registration_ends_the_one_write_in_flight_and_reads_no_other_slot()
    {
        let (mut l, rec, reg) = disk_ledger();
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        l.finish_write(slot, |_| true).unwrap();
        assert_eq!(l.writing(), None);
        // A cancelled write is the one in flight until its slot is freed.
        let slot = l.begin_write(rec, reg, BASE + CHUNK, 2, 100, None).unwrap();
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        l.restore_chunk(
            rec,
            reg,
            BASE + CHUNK,
            &[frame(cap, pages, phys, BASE + CHUNK)],
        )
        .unwrap();
        assert_eq!(l.writing(), Some(slot));
        l.end_write();
        assert_eq!((l.writing(), l.slots.used()), (None, 1));
        // Ended with none in flight, nothing changes.
        l.end_write();
        assert_eq!(l.slots.used(), 1);
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::OnDisk);
    }

    #[test]
    fn a_write_is_refused_unchanged_beside_another_or_with_no_chunk_or_slot_for_it()
    {
        let (mut l, rec, reg) = disk_ledger();
        let resident = l.chunk_at(reg, BASE + 2 * CHUNK);
        assert!(matches!(
            l.begin_write(rec, reg, BASE + 2 * CHUNK, 1, 1, None),
            Err(SwapError::Chunk(_))
        ));
        assert_eq!(l.chunk_at(reg, BASE + 2 * CHUNK), resident);
        assert!(l.slots.set_total(1));
        let free = l.arena.free_count();
        let slot = l.begin_write(rec, reg, BASE, 1, 1, None).unwrap();
        assert_eq!(
            l.begin_write(rec, reg, BASE + CHUNK, 2, 1, None),
            Err(SwapError::WriteInFlight)
        );
        l.finish_write(slot, |_| true).unwrap();
        assert_eq!(
            l.begin_write(rec, reg, BASE + CHUNK, 2, 1, None),
            Err(SwapError::NoSwapSlot)
        );
        assert_eq!(
            l.chunk_at(reg, BASE + CHUNK).state(),
            ChunkState::Compressed
        );
        assert_eq!(l.arena.free_count(), free - 1);
    }

    #[test]
    fn a_lost_chunk_stays_charged_until_its_region_goes()
    {
        let (mut l, rec, reg) = disk_ledger();
        let total = pool_pages(&l);
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        assert_eq!(l.lose_chunk(slot), Err(SwapError::NotWriting));
        l.finish_write(slot, |_| true).unwrap();
        assert_eq!(l.lose_chunk(slot), Ok(()));
        let lost = l.chunk_at(reg, BASE);
        assert_eq!(lost.state(), ChunkState::Lost);
        assert_eq!(
            (l.slots.used(), l.disk_pages(), l.swapped_pages()),
            (0, 0, 32)
        );
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(
            (usage(&l, rec).0, l.swapped_pages(), l.swapped_of(rec)),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_teardown_frees_an_on_disk_slot_and_cancels_a_write_in_flight()
    {
        let (mut l, rec, reg) = disk_ledger();
        let total = pool_pages(&l);
        let on_disk = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        l.finish_write(on_disk, |_| true).unwrap();
        let writing = l.begin_write(rec, reg, BASE + CHUNK, 2, 100, None).unwrap();
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!(
            (l.store_pages(), l.disk_pages(), l.swapped_pages()),
            (0, 0, 0)
        );
        assert_eq!(l.disk_at(on_disk), None);
        assert_eq!(
            l.disk_at(writing).map(|(_, n)| n.state),
            Some(DiskState::Cancelled)
        );
        assert_eq!(l.finish_write(writing, |_| true), Ok(0));
        assert_eq!(l.slots.used(), 0);
        // Every page the record held, and every store page, is back in the pool.
        assert_eq!(l.pool.free_pages(), total);
    }

    /// Evict chunk `c` of the region `reg` of `rec` at `BASE` under the job
    /// slot `job` raw: its stream gained nothing, and a slot is free.
    fn raw_out(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, reg: NodeIdx, c: u64, job: u8)
    {
        let va = BASE + c * CHUNK;
        l.begin_evict(rec, reg, va, job, None).unwrap();
        l.finish_raw(rec, reg, va, job).unwrap();
    }

    /// The pages of the runs the chunk holding `va` in region `reg` keeps.
    fn kept_runs(l: &Ledger<VecStore, VecWords>, reg: NodeIdx, va: u64) -> u64
    {
        let mut pages = 0;
        l.for_each_run(l.chunk_at(reg, va), |f| pages += u64::from(f.page_count));
        pages
    }

    /// A full raw chunk's slot bytes: its sixteen pages.
    const RAW_LEN: u32 = 16 * 4096;

    /// A raw seal's tag.
    const TAG: [u8; crate::disk::TAG_BYTES] = [7; crate::disk::TAG_BYTES];

    #[test]
    fn a_raw_chunk_keeps_its_runs_until_its_write_ends_and_then_frees_them()
    {
        let (mut l, rec, reg) = swap_ledger(2);
        register_slots(&mut l, 4);
        let total = pool_pages(&l);
        let free = l.pool.free_pages();
        raw_out(&mut l, rec, reg, 0, 1);
        let raw = l.chunk_at(reg, BASE);
        assert_eq!((raw.state(), raw.is_raw()), (ChunkState::Raw, true));
        // Evicted, but its frames stay with it: nothing returns to the pool.
        assert_eq!(kept_runs(&l, reg, BASE), 16);
        assert_eq!(
            (l.raw_chunks(), l.swapped_pages(), l.swapped_of(rec)),
            (1, 0, 0)
        );
        assert_eq!((l.pool.free_pages(), l.store_pages()), (free, 0));
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
        // A raw chunk's write needs its tag; a compressed one's takes none.
        assert!(matches!(
            l.begin_write(rec, reg, BASE, 7, RAW_LEN, None),
            Err(SwapError::Chunk(_))
        ));
        assert_eq!(l.chunk_at(reg, BASE), raw);
        let slot = l
            .begin_write(rec, reg, BASE, 7, RAW_LEN, Some(TAG))
            .unwrap();
        let writing = l.chunk_at(reg, BASE);
        assert_eq!(
            (writing.state(), writing.tag()),
            (ChunkState::Writing, Some(TAG))
        );
        assert_eq!(l.disk_at(slot).map(|(_, n)| n.len), Some(RAW_LEN));
        assert_eq!((l.raw_chunks(), kept_runs(&l, reg, BASE)), (0, 16));
        assert_eq!(pool_pages(&l), total);
        // Written: the runs return to the pool, the pages stay charged and
        // count as swapped.
        assert_eq!(l.finish_write(slot, pool_all), Ok(16));
        assert_eq!(l.swapped_of(rec), 16);
        let on_disk = l.chunk_at(reg, BASE);
        assert_eq!(
            (on_disk.state(), on_disk.tag()),
            (ChunkState::OnDisk, Some(TAG))
        );
        assert_eq!(
            (l.pool.free_pages(), l.disk_pages(), l.swapped_pages()),
            (free + 16, 16, 16)
        );
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
        // Restored from its slot onto fresh runs, as a compressed chunk is.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        assert_eq!(
            l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)]),
            Ok(0)
        );
        let back = l.chunk_at(reg, BASE);
        assert_eq!(
            (back.state(), back.is_raw(), back.tag()),
            (ChunkState::Resident, false, None)
        );
        assert_eq!(
            (l.disk_pages(), l.swapped_pages(), l.slots.used()),
            (0, 0, 0)
        );
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn a_fault_maps_a_raw_chunk_back_before_or_during_its_write()
    {
        let (mut l, rec, reg) = swap_ledger(1);
        register_slots(&mut l, 4);
        let total = pool_pages(&l);
        let resident = l.chunk_at(reg, BASE);
        raw_out(&mut l, rec, reg, 0, 1);
        // A raw chunk is never restored onto other runs: it maps its own back.
        assert!(matches!(
            l.restore_chunk(rec, reg, BASE, &[frame(99, 16, 0x9000_0000, BASE)]),
            Err(SwapError::Chunk(_))
        ));
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::Raw);
        let back = l.remap_raw(rec, reg, BASE).unwrap();
        assert_eq!(
            (back.state(), back.runs()),
            (ChunkState::Resident, resident.runs())
        );
        assert_eq!((l.raw_chunks(), l.swapped_pages()), (0, 0));
        assert_eq!(usage(&l, rec).0, 16);
        assert_eq!(pool_pages(&l), total);
        // During the write the write is cancelled, its slot kept until the
        // swap service ends it, which then leaves the chunk alone.
        raw_out(&mut l, rec, reg, 0, 1);
        let slot = l
            .begin_write(rec, reg, BASE, 8, RAW_LEN, Some(TAG))
            .unwrap();
        assert_eq!(
            l.remap_raw(rec, reg, BASE).map(|e| e.state()),
            Ok(ChunkState::Resident)
        );
        assert_eq!(
            l.disk_at(slot).map(|(_, n)| n.state),
            Some(DiskState::Cancelled)
        );
        assert_eq!((l.slots.used(), l.swapped_pages()), (1, 0));
        let mapped = l.chunk_at(reg, BASE);
        assert_eq!(l.finish_write(slot, pool_all), Ok(0));
        assert_eq!((l.slots.used(), l.chunk_at(reg, BASE)), (0, mapped));
        assert_eq!(kept_runs(&l, reg, BASE), 16);
        // A chunk neither raw nor writing raw is refused unchanged.
        assert!(matches!(
            l.remap_raw(rec, reg, BASE),
            Err(SwapError::Chunk(ChunkError::State))
        ));
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn an_abandoned_or_ended_raw_write_leaves_the_chunk_raw_and_counted()
    {
        let (mut l, rec, reg) = swap_ledger(2);
        register_slots(&mut l, 4);
        let total = pool_pages(&l);
        raw_out(&mut l, rec, reg, 0, 1);
        raw_out(&mut l, rec, reg, 1, 1);
        let raw = l.chunk_at(reg, BASE);
        let slot = l
            .begin_write(rec, reg, BASE, 1, RAW_LEN, Some(TAG))
            .unwrap();
        assert_eq!(l.abandon_write(slot), Ok(()));
        assert_eq!((l.chunk_at(reg, BASE), l.raw_chunks()), (raw, 2));
        l.begin_write(rec, reg, BASE, 2, RAW_LEN, Some(TAG))
            .unwrap();
        assert_eq!(l.raw_chunks(), 1);
        l.end_write();
        assert_eq!(l.writing(), None);
        assert_eq!((l.chunk_at(reg, BASE), l.raw_chunks()), (raw, 2));
        assert_eq!(l.slots.used(), 0);
        assert_eq!(pool_pages(&l), total);
    }

    #[test]
    fn a_teardown_frees_a_raw_chunks_runs_raw_or_writing()
    {
        let (mut l, rec, reg) = swap_ledger(3);
        register_slots(&mut l, 4);
        let total = pool_pages(&l);
        raw_out(&mut l, rec, reg, 0, 1);
        raw_out(&mut l, rec, reg, 1, 1);
        raw_out(&mut l, rec, reg, 2, 1);
        let on_disk = l
            .begin_write(rec, reg, BASE + 2 * CHUNK, 1, RAW_LEN, Some(TAG))
            .unwrap();
        l.finish_write(on_disk, pool_all).unwrap();
        let writing = l
            .begin_write(rec, reg, BASE + CHUNK, 2, RAW_LEN, Some(TAG))
            .unwrap();
        assert_eq!(usage(&l, rec).0, 48);
        // A discard of the raw chunk takes its runs back and its charge.
        assert_eq!(
            (l.raw_chunks(), l.swapped_pages(), l.swapped_of(rec)),
            (1, 16, 16)
        );
        assert_eq!(
            l.discard_range(rec, BASE, CHUNK, pool_all, no_split),
            Ok(16)
        );
        assert_eq!(
            (l.raw_chunks(), l.swapped_pages(), l.swapped_of(rec)),
            (0, 16, 16)
        );
        assert_eq!(usage(&l, rec).0, 32);
        assert_eq!(pool_pages(&l), total);
        back_whole(&mut l, rec, reg, 0);
        raw_out(&mut l, rec, reg, 0, 1);
        assert_eq!(usage(&l, rec).0, 48);
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!(
            (l.raw_chunks(), l.swapped_pages(), l.disk_pages()),
            (0, 0, 0)
        );
        assert_eq!(
            l.disk_at(writing).map(|(_, n)| n.state),
            Some(DiskState::Cancelled)
        );
        assert_eq!(l.finish_write(writing, pool_all), Ok(0));
        assert_eq!(l.slots.used(), 0);
        assert_eq!(l.pool.free_pages(), total);
    }

    #[test]
    fn the_allowance_follows_the_free_slots_and_eviction_leaves_it_with_the_pool()
    {
        let (mut l, rec, reg) = swap_ledger(4);
        // With no swap service registered no slot is free.
        assert_eq!(l.allowance(), 0);
        register_slots(&mut l, 4);
        assert_eq!(l.allowance(), 64);
        // A compression frees the chunk's pages less its store pages, and the
        // allowance falls by as many: the free pool and the allowance together
        // do not move.
        let both = l.pool.free_pages() + l.allowance();
        swap_out(&mut l, rec, reg, 0, 1, 3);
        assert_eq!(l.allowance(), 64 - 13);
        assert_eq!(l.pool.free_pages() + l.allowance(), both);
        // Its write takes a slot and frees its store pages: a whole chunk
        // spends nothing the allowance promised.
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        assert_eq!(l.allowance(), 48 - 13);
        l.finish_write(slot, pool_all).unwrap();
        assert_eq!(l.allowance(), 48);
        assert_eq!(l.pool.free_pages() + l.allowance(), both);
        // A raw chunk frees nothing until its write ends, which frees its
        // pages as its slot is taken.
        raw_out(&mut l, rec, reg, 1, 1);
        assert_eq!(l.allowance(), 48);
        let raw = l
            .begin_write(rec, reg, BASE + CHUNK, 2, RAW_LEN, Some(TAG))
            .unwrap();
        l.finish_write(raw, pool_all).unwrap();
        assert_eq!(l.allowance(), 32);
        assert_eq!(l.pool.free_pages() + l.allowance(), both);
        // A restore from disk takes the chunk's frames and frees its slot.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)])
            .unwrap();
        assert_eq!(l.allowance(), 48);
        assert_eq!(l.pool.free_pages() + l.allowance(), both);
    }

    // Defect guarded: commitments admitted on the slots of a partition that is
    // lost, which no eviction can ever turn into frames; or the committed draws
    // of those admitted before let into the growth floor.
    #[test]
    fn a_lost_partition_leaves_no_allowance_for_its_free_slots()
    {
        let (mut l, rec, reg) = swap_ledger(4);
        register_slots(&mut l, 4);
        swap_out(&mut l, rec, reg, 0, 1, 3);
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        l.finish_write(slot, pool_all).unwrap();
        assert_eq!(l.allowance(), 48);
        l.slots.lose();
        assert_eq!(l.allowance(), 0);
        assert!(l.overcommits());
        // The chunk on disk keeps its slot, and its restore gives none back.
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::OnDisk);
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)])
            .unwrap();
        assert_eq!((l.slots.used(), l.allowance()), (0, 0));
        assert!(l.slots.set_total(4));
        assert_eq!(l.allowance(), 64);
    }

    #[test]
    fn a_committed_chunk_moves_between_tiers_without_spending_the_allowance()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Committed)
            .unwrap();
        register_slots(&mut l, 4);
        back_whole(&mut l, rec, reg, 0);
        back_whole(&mut l, rec, reg, 1);
        // What a commitment may still promise: the free pool and the allowance
        // less `promised`.
        let left =
            |l: &Ledger<VecStore, VecWords>| l.pool.free_pages() + l.allowance() - l.promised();
        let before = left(&l);
        // Compressed into 3 store pages: 13 frames freed, 16 pages promised
        // again, and the allowance up by the store pages.
        swap_out(&mut l, rec, reg, 0, 1, 3);
        assert_eq!(l.allowance(), 64 + 3);
        assert_eq!(left(&l), before);
        // Written: its store freed and a slot taken.
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        l.finish_write(slot, pool_all).unwrap();
        assert_eq!(l.allowance(), 48 + 16);
        assert_eq!(left(&l), before);
        // A raw chunk moves nothing until its write, which frees its frames
        // as `promised` takes its pages again.
        raw_out(&mut l, rec, reg, 1, 1);
        assert_eq!(left(&l), before);
        let raw = l
            .begin_write(rec, reg, BASE + CHUNK, 2, RAW_LEN, Some(TAG))
            .unwrap();
        l.finish_write(raw, pool_all).unwrap();
        assert_eq!(l.allowance(), 32 + 32);
        assert_eq!(left(&l), before);
        // Restored from disk: frames drawn, a slot freed, nothing spent.
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)])
            .unwrap();
        assert_eq!(l.allowance(), 48 + 16);
        assert_eq!(left(&l), before);
        // The region's teardown leaves no committed page counted swapped.
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(l.allowance(), 64);
    }

    #[test]
    fn eviction_for_frames_runs_while_the_pool_is_short_of_promised_near_the_floor()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        // The pool covers `promised`: none, however few its free frames.
        assert!(!l.frames_short(1000, 10));
        register_slots(&mut l, 625);
        let reg = l
            .add_region(rec, region(BASE, 128 * CHUNK), Commit::Committed)
            .unwrap();
        assert!(l.promised() > l.pool.free_pages());
        // Short of `promised`, it runs while the free frames stand at or below
        // the reserve and the band.
        assert!(l.frames_short(990, 10));
        assert!(!l.frames_short(989, 10));
        assert!(!l.frames_short(100, 10));
        // Background eviction takes, while it evicts for frames at `CRITICAL`,
        // a committed chunk and no uncommitted one, whose eviction would raise
        // the restore headroom by what it frees; at `LOW` it takes that one
        // too. With the free frames above the floor and the band, it takes
        // neither at `CRITICAL`.
        let plain = l
            .add_region(rec, region(BASE + 128 * CHUNK, CHUNK), Commit::Uncommitted)
            .unwrap();
        let total = pool_pages(&l);
        let (crit, low) = (PressureLevel::Critical, PressureLevel::Low);
        assert!(l.frames_short(l.growth_floor(total), total));
        assert!(l.evicts_in_background(rec, reg, total, crit, total));
        assert!(!l.evicts_in_background(rec, plain, total, crit, total));
        assert!(l.evicts_in_background(rec, plain, total, low, total));
        assert!(!l.frames_short(l.growth_floor(total), 0));
        assert!(!l.evicts_in_background(rec, reg, total, crit, 0));
        l.remove_region(rec, plain, pool_all).unwrap();
        l.remove_region(rec, reg, pool_all).unwrap();
        assert!(!l.frames_short(990, 10));
    }

    #[test]
    fn a_committed_raw_chunk_draws_from_promised_only_once_written()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let reg = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Committed)
            .unwrap();
        register_slots(&mut l, 4);
        let need = commit::grow_need(0, 4 * CHUNK);
        back_whole(&mut l, rec, reg, 0);
        let total = pool_pages(&l);
        let backed = promised(&l);
        // Raw, the chunk keeps its frames: promised does not hold its pages.
        raw_out(&mut l, rec, reg, 0, 1);
        assert_eq!(promised(&l), backed);
        let slot = l
            .begin_write(rec, reg, BASE, 1, RAW_LEN, Some(TAG))
            .unwrap();
        assert_eq!(promised(&l), backed);
        // Written, its frames are gone, and its restore draws as its first
        // touch did.
        l.finish_write(slot, pool_all).unwrap();
        assert_eq!(promised(&l), backed + 16);
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(pool_pages(&l), total);
        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
        l.restore_chunk(rec, reg, BASE, &[frame(cap, pages, phys, BASE)])
            .unwrap();
        assert_eq!(promised(&l), backed);
        // A torn-down raw chunk's pages return to promised with the region.
        raw_out(&mut l, rec, reg, 0, 1);
        l.remove_region(rec, reg, pool_all).unwrap();
        assert_eq!(promised(&l), 0);
        assert_eq!((l.raw_chunks(), l.swapped_pages()), (0, 0));
        assert_eq!(usage(&l, rec).0, 0);
        assert_eq!(l.pool.free_pages(), total);
    }

    #[test]
    fn a_discard_frees_the_swap_slot_of_each_chunk_it_clears()
    {
        let (mut l, rec, reg) = disk_ledger();
        let slot = l.begin_write(rec, reg, BASE, 1, 100, None).unwrap();
        l.finish_write(slot, |_| true).unwrap();
        l.discard_range(rec, BASE, CHUNK, pool_all, no_split)
            .unwrap();
        assert_eq!(l.chunk_at(reg, BASE).state(), ChunkState::Unbacked);
        assert_eq!(
            (l.slots.used(), l.disk_pages(), l.swapped_of(rec)),
            (0, 0, 16)
        );
        assert_eq!(usage(&l, rec).0, 16);
    }

    #[test]
    fn the_write_hand_visits_each_compressed_or_raw_chunk_in_turn_and_wraps()
    {
        let (mut l, rec, reg) = disk_ledger();
        let mut hand = ClockHand::START;
        let first = l.next_to_write(&mut hand, 64).unwrap();
        let second = l.next_to_write(&mut hand, 64).unwrap();
        assert_eq!((first.rec, first.reg, first.page_base), (rec, reg, BASE));
        assert_eq!(second.page_base, BASE + CHUNK);
        assert_eq!(
            l.next_to_write(&mut hand, 64).map(|v| v.page_base),
            Some(BASE)
        );
        // A chunk taken is passed over; with none left the walk finds none.
        let slot = l.begin_write(rec, reg, BASE, 1, 1, None).unwrap();
        l.finish_write(slot, |_| true).unwrap();
        l.begin_write(rec, reg, BASE + CHUNK, 2, 1, None).unwrap();
        assert_eq!(l.next_to_write(&mut hand, 64), None);
        // A raw chunk waiting for a slot is found as a compressed one is.
        back_whole(&mut l, rec, reg, 2);
        raw_out(&mut l, rec, reg, 2, 1);
        assert_eq!(
            l.next_to_write(&mut hand, 64).map(|v| v.page_base),
            Some(BASE + 2 * CHUNK)
        );
        // A budget too small to reach a chunk finds none, and the next walk
        // goes on from where it stopped.
        let (l2, _, _) = disk_ledger();
        let mut hand = ClockHand::START;
        assert_eq!(l2.next_to_write(&mut hand, 1), None);
        assert_eq!(
            l2.next_to_write(&mut hand, 64).map(|v| v.page_base),
            Some(BASE)
        );
    }

    // The defect caught: the swap service's walk taking a chunk of a dying
    // record, whose teardown is freeing it, for a disk write and a swap slot.
    #[test]
    fn the_write_hand_passes_a_dying_record_over()
    {
        let (mut l, rec, _) = disk_ledger();
        let mut hand = ClockHand::START;
        assert!(l.next_to_write(&mut hand, 64).is_some());
        let _ = l.begin_teardown(rec);
        let mut hand = ClockHand::START;
        assert_eq!(l.next_to_write(&mut hand, 64), None);
    }

    // ── Memory objects ───────────────────────────────────────────────────────

    /// A record with `n` grants of `pages` pages each, and their region ids.
    fn granted(
        l: &mut Ledger<VecStore, VecWords>,
        badge: u64,
        n: u64,
        pages: u32,
    ) -> (NodeIdx, Vec<u64>)
    {
        let rec = l.insert_process(badge, NodeSpec::TOP).unwrap();
        let ids = (0..n)
            .map(|_| {
                let (cap, got, phys) = take(l, pages, crate::Fit::Contiguous);
                assert_eq!(got, pages);
                l.push_grant(rec, cap, pages, phys, UNMAPPED, GrantCharge::Own)
                    .unwrap()
            })
            .collect();
        (rec, ids)
    }

    fn attachment(object: NodeIdx, first_page: u64, share: Share) -> Attachment
    {
        Attachment {
            object,
            first_page,
            share,
        }
    }

    impl<S: SlotStore, W: WordStore> Ledger<S, W>
    {
        /// The memory objects waiting to retire, the next to retire first
        /// ([`Ledger::retire_drained`]).
        fn waiting_objects(&self) -> Vec<NodeIdx>
        {
            let mut objs = Vec::new();
            let mut cur = self.draining;
            while let Some(o) = self.object(cur)
            {
                objs.push(cur);
                cur = o.owned;
            }
            objs
        }
    }

    /// Seal the grants `ids` of `rec` under key 77.
    fn seal(
        l: &mut Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        ids: &[u64],
    ) -> Result<NodeIdx, SealError>
    {
        l.seal_object(rec, ids, 77)
    }

    /// Retire every object waiting to, as memmgr's retire step does; returns
    /// how many retired.
    fn retire_waiting(
        l: &mut Ledger<VecStore, VecWords>,
        mut quiescent: impl FnMut(&FreeRun) -> bool,
    ) -> usize
    {
        let n = l.waiting_objects().len();
        let _ = l.retire_drained(TeardownBudget::UNBOUNDED, |_| 0, &mut quiescent);
        assert!(!l.retire_due());
        n
    }

    fn new_zero_frame(l: &mut Ledger<VecStore, VecWords>) -> NodeIdx
    {
        let (cap, _, phys) = take(l, 1, crate::Fit::Contiguous);
        l.add_zero_frame(cap, phys).unwrap()
    }

    // The defect caught: a zero frame or a page memmgr retyped for itself
    // missing from the metadata `QUERY_POOL_STATUS` reports, or a removed
    // zero frame left in it, which the pool's accounts would then not sum.
    #[test]
    fn metadata_counts_each_zero_frame_while_kept_and_every_own_page()
    {
        let mut l = ledger_with_pool(16);
        let base = l.metadata_pages();
        let zero = new_zero_frame(&mut l);
        l.add_own_pages(3);
        assert_eq!(l.metadata_pages(), base + 4);
        assert!(l.remove_zero_frame(zero).is_some());
        assert_eq!(l.metadata_pages(), base + 3);
    }

    // The defect caught: a seal that loses the order of the grants, leaves a
    // sealed frame on the sealer's frame list (where a release or a teardown
    // would pool it under the object), drops its charge, records an address
    // of its own in a frame's descriptor, or changes anything when it
    // refuses.
    #[test]
    fn a_seal_takes_the_named_grants_in_order_and_keeps_their_charge()
    {
        let mut l = roomy_ledger(1000);
        let (rec, ids) = granted(&mut l, 1, 3, 2);
        let charged = usage(&l, rec);
        let before = l.arena.free_count();
        for bad in [&[][..], &[ids[0], ids[0]][..], &[ids[0], 999][..]]
        {
            assert_eq!(seal(&mut l, rec, bad), Err(SealError::Grants));
        }
        assert_eq!(l.arena.free_count(), before);
        let first = l.granted_frame(rec, ids[2]).unwrap().1;
        let obj = seal(&mut l, rec, &[ids[2], ids[0]]).unwrap();
        assert_eq!(l.find_object(77), Some(obj));
        assert_eq!(l.object_pages(obj), 4);
        // Each frame keeps its grant's descriptor, `va` the caller-owned-mapping
        // marker: the seal maps nothing and records no address of its own.
        assert_eq!(l.object_frame(obj, 1), Some((first, 1)));
        assert_eq!(l.object_frame(obj, 3).unwrap().0.va, UNMAPPED);
        assert_eq!(l.object_frame(obj, 4), None);
        // The sealed grants left the frame list; the third stays there.
        assert!(l.granted_frame(rec, ids[0]).is_none() && l.granted_frame(rec, ids[2]).is_none());
        assert!(l.granted_frame(rec, ids[1]).is_some());
        assert!(!l.release_frame_by_region(rec, ids[0], pool_all));
        assert_eq!(usage(&l, rec), charged);
        assert_eq!(l.find(77), None);
        assert_eq!(l.find_handle(77), None);
    }

    // The defect caught: a mark set on an object its account did not seal, on
    // one whose handle state is gone, or set at the seal; or a mark lost once
    // the object is released while a region attaches it.
    #[test]
    fn only_the_sealers_account_marks_a_live_object_and_the_mark_stays()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 3, 2);
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let obj = seal(&mut l, sealer, &ids[..2]).unwrap();
        assert!(!l.object(obj).unwrap().checkpoint);
        assert!(!l.mark_checkpoint(obj, 2));
        assert!(!l.mark_checkpoint(obj, 99));
        assert!(!l.object(obj).unwrap().checkpoint);
        assert!(l.mark_checkpoint(obj, 1));
        assert!(l.object(obj).unwrap().checkpoint);
        let reg = l
            .attach_object(
                other,
                region(BASE, 4 * PAGE_SIZE),
                attachment(obj, 0, Share::Shared),
            )
            .unwrap();
        assert!(l.release_object(obj));
        assert!(l.object(obj).unwrap().checkpoint);
        assert!(l.remove_region(other, reg, pool_all).is_some());
        // A released object takes no mark.
        let fresh = l.seal_object(sealer, &ids[2..], 78).unwrap();
        assert!(l.release_object(fresh));
        assert!(!l.mark_checkpoint(fresh, 1));
    }

    // The defect caught: a seal whose reply failed that leaves the sealer
    // without its grants, or the object's key still naming it.
    #[test]
    fn an_unsealed_object_gives_the_sealer_its_grants_back()
    {
        let mut l = roomy_ledger(1000);
        let (rec, ids) = granted(&mut l, 1, 2, 2);
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let charged = usage(&l, rec);
        let free = l.arena.free_count();
        let obj = seal(&mut l, rec, &ids).unwrap();
        assert!(!l.unseal_object(other, obj));
        assert!(l.unseal_object(rec, obj));
        assert!(!l.unseal_object(rec, obj));
        assert_eq!(l.find_object(77), None);
        assert_eq!(l.arena.free_count(), free);
        assert_eq!(usage(&l, rec), charged);
        for id in ids
        {
            assert_eq!(l.granted_frame(rec, id).unwrap().1.va, UNMAPPED);
            assert!(l.release_frame_by_region(rec, id, pool_all));
        }
        assert_eq!(usage(&l, rec), (0, 0));
    }

    // The defect caught: an object whose frames return to the pool while a
    // region still maps them, or that never retires once released and
    // detached, or whose released handle still attaches.
    #[test]
    fn an_object_retires_its_frames_once_released_and_no_longer_attached()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 2, 4);
        let obj = seal(&mut l, sealer, &ids).unwrap();
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let reg = l
            .attach_object(
                other,
                region(BASE, 8 * PAGE_SIZE),
                attachment(obj, 0, Share::Shared),
            )
            .unwrap();
        let free = l.pool.free_pages();
        assert!(l.release_object(obj));
        assert!(!l.release_object(obj));
        assert_eq!(l.find_object(77), None);
        assert_eq!(l.waiting_objects(), Vec::new());
        assert_eq!(l.pool.free_pages(), free);
        assert_eq!(usage(&l, sealer).0, 8);
        assert_eq!(
            l.attach_object(
                other,
                region(BASE + CHUNK, PAGE_SIZE),
                attachment(obj, 0, Share::Shared)
            ),
            Err(RegionError::NoObject)
        );
        l.remove_region(other, reg, pool_all).unwrap();
        // The last detach queues the object; its frames stay charged and out
        // of the pool until the retire step.
        assert_eq!(l.waiting_objects(), vec![obj]);
        assert_eq!(l.pool.free_pages(), free);
        assert_eq!(usage(&l, sealer).0, 8);
        assert_eq!(retire_waiting(&mut l, pool_all), 1);
        assert_eq!(l.pool.free_pages(), free + 8);
        assert_eq!(usage(&l, sealer), (0, 0));
        assert_eq!(usage(&l, other), (0, 0));
        assert_eq!(l.object(obj), None);
    }

    // The defect caught: an object released with no attachment that pools
    // its frames before the retire step, or that is never offered for
    // retiring, or whose retire leaves its slot or links behind; or a refused
    // seal that queues anything.
    #[test]
    fn an_unnamed_object_waits_for_the_retire_step()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 2, 2);
        assert_eq!(
            seal(&mut l, sealer, &[ids[0], ids[0]]),
            Err(SealError::Grants)
        );
        assert!(!l.retire_due());
        let a = seal(&mut l, sealer, &ids[..1]).unwrap();
        assert_eq!(l.waiting_objects(), Vec::new());
        let free = l.pool.free_pages();
        let slots = l.arena.free_count();
        assert!(l.release_object(a));
        assert_eq!(l.waiting_objects(), vec![a]);
        assert_eq!(l.pool.free_pages(), free);
        assert_eq!(usage(&l, sealer).0, 4);
        assert_eq!(retire_waiting(&mut l, pool_all), 1);
        assert_eq!(l.waiting_objects(), Vec::new());
        assert_eq!(l.object(a), None);
        assert_eq!(l.pool.free_pages(), free + 2);
        // The object's slot, its owned link and its grant's sealed link are
        // free.
        assert_eq!(l.arena.free_count(), slots + 3);
        assert_eq!(usage(&l, sealer).0, 2);
    }

    // The defect caught: objects waiting together that lose one another, or
    // a retire that spends its steps on another object than the first
    // waiting, so a bounded retire leaves an object half retired out of turn.
    #[test]
    fn objects_waiting_to_retire_go_one_by_one_in_turn()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 3, 1);
        let objs: Vec<NodeIdx> = ids
            .iter()
            .map(|&id| l.seal_object(sealer, &[id], 77 + id).unwrap())
            .collect();
        let free = l.pool.free_pages();
        l.remove_process(1, pool_all, |_| {}).unwrap();
        let waiting = l.waiting_objects();
        assert_eq!(waiting.len(), 3);
        assert!(objs.iter().all(|o| waiting.contains(o)));
        // Two steps retire the first object's one frame and then the object.
        let budget = TeardownBudget {
            steps: 2,
            cost: u64::MAX,
        };
        assert_eq!(l.retire_drained(budget, |_| 0, pool_all), 2);
        assert_eq!(l.object(waiting[0]), None);
        assert_eq!(l.waiting_objects(), waiting[1..]);
        assert_eq!(l.pool.free_pages(), free + 1);
        assert_eq!(retire_waiting(&mut l, pool_all), 2);
        assert!(objs.iter().all(|&o| l.object(o).is_none()));
        assert_eq!(l.pool.free_pages(), free + 3);
    }

    // The defect caught: a copy from an object frame that the frame's retire
    // can overtake, so the kernel copies a frame the pool has handed to
    // another owner: an object queued to retire on its release while an
    // attachment still holds it, or an attachment dropped off its process's
    // stripe. A private write fault holds its process's stripe and copies
    // from memmgr's cap on the object frame with G released; the sealer
    // releases the object and runs the retire step meanwhile, and procmgr's
    // `PROCESS_DIED` for the faulting process waits on the stripe.
    #[test]
    fn an_object_frame_a_copy_reads_stays_the_objects_until_the_copy_ends()
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        use crate::lock::{SpinRwLock, Stripes};

        let sealer = 1;
        // A faulting process on a stripe other than the sealer's.
        let faulter = (2..64)
            .find(|&k| Stripes::of(k) != Stripes::of(sealer))
            .unwrap();
        let mut l = roomy_ledger(1000);
        let (rec, ids) = granted(&mut l, sealer, 1, 4);
        let obj = seal(&mut l, rec, &ids).unwrap();
        let other = l.insert_process(faulter, NodeSpec::TOP).unwrap();
        let _ = l
            .attach_object(
                other,
                region(BASE, 4 * PAGE_SIZE),
                attachment(obj, 0, Share::Private),
            )
            .unwrap();
        let free = l.pool.free_pages();
        let ledger = Arc::new(SpinRwLock::new(l));
        let stripes = Arc::new(Stripes::new());
        let copying = Arc::new(AtomicBool::new(false));
        let released = Arc::new(AtomicBool::new(false));
        let died = Arc::new(AtomicU32::new(0));

        let fault = {
            let (ledger, stripes, copying, released, died) = (
                Arc::clone(&ledger),
                Arc::clone(&stripes),
                Arc::clone(&copying),
                Arc::clone(&released),
                Arc::clone(&died),
            );
            thread::spawn(move || {
                let _stripe = stripes.lock(faulter);
                let mut g = ledger.write();
                let source = g.object_frame(obj, 1).map(|(f, off)| (f.cap_slot, off));
                let died_during = g.unlocked(|| {
                    copying.store(true, Ordering::SeqCst);
                    // The copy: it lasts until the sealer's release and retire
                    // step have run, or a deadline only a defect reaches.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !released.load(Ordering::SeqCst) && Instant::now() < deadline
                    {
                        thread::yield_now();
                    }
                    died.load(Ordering::SeqCst)
                });
                (source, died_during)
            })
        };
        while !copying.load(Ordering::SeqCst)
        {
            core::hint::spin_loop();
        }
        let death = {
            let (ledger, stripes, died) =
                (Arc::clone(&ledger), Arc::clone(&stripes), Arc::clone(&died));
            thread::spawn(move || {
                let _stripe = stripes.lock(faulter);
                let mut g = ledger.write();
                assert!(g.remove_process(faulter, pool_all, |_| {}).is_some());
                let retired = retire_waiting(&mut g, pool_all);
                died.fetch_add(1, Ordering::SeqCst);
                retired
            })
        };
        let seen = {
            let _stripe = stripes.lock(sealer);
            let mut g = ledger.write();
            assert!(g.release_object(obj));
            let retired = retire_waiting(&mut g, pool_all);
            let seen = (
                retired,
                g.object(obj).is_some(),
                g.object_frame(obj, 1).map(|(f, off)| (f.cap_slot, off)),
                g.pool.free_pages(),
            );
            released.store(true, Ordering::SeqCst);
            seen
        };
        let (source, died_during) = fault.join().unwrap();
        // The death waited on the faulting process's stripe for the copy, and
        // the release retired nothing while the attachment held the object:
        // the frame copied from is the object's, out of the pool.
        assert_eq!(died_during, 0);
        assert!(source.is_some());
        assert_eq!(seen, (0, true, source, free));
        // The death drops the last attachment, and the object retires.
        assert_eq!(death.join().unwrap(), 1);
        let g = ledger.write();
        assert_eq!(g.object(obj), None);
        assert_eq!(g.pool.free_pages(), free + 4);
    }

    // The defect caught: a make-private copy in a shared attachment that
    // takes a page no promise covers, so a committed draw elsewhere finds
    // the pool short, or one admitted into the reserve; a private one that
    // promises its page twice; or a release that leaves the copy's promise
    // or charge behind.
    #[test]
    fn a_copy_in_a_shared_attachment_is_promised_first_and_released_exactly()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 1, 4);
        let obj = seal(&mut l, sealer, &ids).unwrap();
        let rec = l.insert_process(2, NodeSpec::TOP).unwrap();
        let len = 4 * PAGE_SIZE;
        let shared = l
            .attach_object(rec, region(BASE, len), attachment(obj, 0, Share::Shared))
            .unwrap();
        let private = l
            .attach_object(
                rec,
                region(BASE + CHUNK, len),
                attachment(obj, 0, Share::Private),
            )
            .unwrap();
        let charged = usage(&l, rec).0;
        let base = promised(&l);
        // A promise no region holds yet stands until the copy draws it, so
        // these read `promised` itself.
        assert_eq!(l.promise_copy(rec, private, 0), Ok(()));
        assert_eq!(l.promised(), base);
        assert_eq!(l.promise_copy(rec, shared, 0), Ok(()));
        assert_eq!(l.promised(), base + 1);
        l.unpromise_copy(shared);
        l.unpromise_copy(private);
        assert_eq!(promised(&l), base);
        // No page above the floor: refused, nothing promised.
        let floor = l.promise_free();
        assert_eq!(
            l.promise_copy(rec, shared, floor),
            Err(ChargeError::Reserve)
        );
        assert_eq!(l.promise_copy(rec, NODE_NULL, 0), Err(ChargeError::Limit));
        assert_eq!(promised(&l), base);
        // The copy draws the page it promised.
        assert_eq!(l.promise_copy(rec, shared, 0), Ok(()));
        let (cap, _, phys) = take(&mut l, 1, crate::Fit::Contiguous);
        l.back_chunk(rec, shared, frame(cap, 1, phys, BASE + PAGE_SIZE))
            .unwrap();
        assert_eq!(promised(&l), base);
        assert_eq!(usage(&l, rec).0, charged);
        let free = l.pool.free_pages();
        l.remove_region(rec, shared, pool_all).unwrap();
        l.remove_region(rec, private, pool_all).unwrap();
        assert_eq!(usage(&l, rec), (0, 0));
        assert_eq!(promised(&l), 0);
        assert_eq!(l.pool.free_pages(), free + 1);
    }

    // The defect caught: a sealer's death that leaves its objects' handles
    // live, pools the frames of an object another process attaches, or
    // pools a frame the quiescence check refuses.
    #[test]
    fn a_sealers_death_drops_its_objects_whose_frames_wait_for_the_last_attachment()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 1, 4);
        let obj = seal(&mut l, sealer, &ids).unwrap();
        let node = l.record(sealer).unwrap().budget;
        let other = l.insert_process(2, NodeSpec::TOP).unwrap();
        let reg = l
            .attach_object(
                other,
                region(BASE, 4 * PAGE_SIZE),
                attachment(obj, 0, Share::Private),
            )
            .unwrap();
        let free = l.pool.free_pages();
        l.remove_process(1, pool_all, |_| {}).unwrap();
        assert_eq!(l.find_object(77), None);
        assert_eq!(l.pool.free_pages(), free);
        assert_eq!(held_by(&l, node), 4);
        // A frame still mapped somewhere waits on the deferred list, charged.
        l.remove_region(other, reg, |_| false).unwrap();
        assert_eq!(retire_waiting(&mut l, |_| false), 1);
        assert_eq!(l.object(obj), None);
        assert_eq!(l.deferred.pages(), 4);
        assert_eq!(held_by(&l, node), 4);
        assert_eq!(usage(&l, other), (0, 0));
        assert_eq!(promised(&l), 0);
    }

    // Defect caught: a donated run pooled while an address space still maps it,
    // which the kernel then refuses to retype for the process it is granted to
    // (init's pages, donated before the kernel tore init's space down).
    #[test]
    fn a_donated_run_waits_while_an_address_space_maps_it_and_is_pooled_after()
    {
        let mut l = roomy_ledger(1000);
        let free = l.pool.free_pages();
        let run = FreeRun {
            cap_slot: 77,
            page_count: 8,
            phys_base: 0x4000_0000,
        };
        let idle = Region::idle(8);
        let mapped = Region {
            mapped_page: Some(5),
            ..idle
        };
        assert_eq!(l.defer_reachable(run, &mapped), None);
        assert_eq!((l.deferred.pages(), l.pool.free_pages()), (8, free));
        let recheck = |l: &mut Ledger<VecStore, VecWords>, probe: Region| {
            l.recheck_deferred(RecheckBudget::UNBOUNDED, run_windows, |r| {
                quiescent(&probe, r)
            })
        };
        assert_eq!(recheck(&mut l, mapped), 0);
        assert_eq!(l.pool.free_pages(), free);
        assert_eq!(recheck(&mut l, idle), 8);
        assert_eq!((l.deferred.pages(), l.pool.free_pages()), (0, free + 8));
        // A run nothing reaches is the caller's to pool.
        assert_eq!(l.defer_reachable(run, &idle), Some(run));
        assert_eq!(l.deferred.pages(), 0);
    }

    // The defect caught: a shared attachment that promises data pages it
    // never takes, or a private one that does not promise the copies its
    // writes take, or a teardown that leaves either's charge or promise.
    #[test]
    fn an_attachment_is_charged_its_length_and_only_a_private_one_promises_its_pages()
    {
        let mut l = roomy_ledger(1000);
        let (sealer, ids) = granted(&mut l, 1, 1, 16);
        let obj = seal(&mut l, sealer, &ids).unwrap();
        let rec = l.insert_process(2, NodeSpec::TOP).unwrap();
        let len = 16 * PAGE_SIZE;
        let need = commit::grow_need(0, len);
        let shared = l
            .attach_object(rec, region(BASE, len), attachment(obj, 0, Share::Shared))
            .unwrap();
        assert_eq!(usage(&l, rec).0, need.charged());
        assert_eq!(promised(&l), need.pt);
        let private = l
            .attach_object(
                rec,
                region(BASE + CHUNK, len),
                attachment(obj, 0, Share::Private),
            )
            .unwrap();
        let zero_frame = new_zero_frame(&mut l);
        let zero = l
            .attach_object(
                rec,
                region(BASE + 2 * CHUNK, len),
                attachment(zero_frame, 0, Share::Private),
            )
            .unwrap();
        assert_eq!(usage(&l, rec).0, 3 * need.charged());
        assert_eq!(promised(&l), need.pt + 2 * need.promised());
        assert_eq!(
            l.attachment(private),
            Some(attachment(obj, 0, Share::Private))
        );
        assert_eq!(l.attachment(zero).unwrap().object, zero_frame);
        // A written page's copy is drawn from the promise, charged nothing more.
        let (cap, _, phys) = take(&mut l, 1, crate::Fit::Contiguous);
        l.back_chunk(rec, private, frame(cap, 1, phys, BASE + CHUNK + PAGE_SIZE))
            .unwrap();
        assert_eq!(usage(&l, rec).0, 3 * need.charged());
        assert_eq!(promised(&l), need.pt + 2 * need.promised() - 1);
        for reg in [shared, private, zero]
        {
            l.remove_region(rec, reg, pool_all).unwrap();
        }
        assert_eq!(usage(&l, rec), (0, 0));
        assert_eq!(promised(&l), 0);
        assert_eq!(l.object(obj).unwrap().attached, 0);
    }

    // The defect caught: a private attachment admitted past the max or the
    // pages a commitment may promise, which a later write could not back,
    // or a shared one refused for RAM it never takes.
    #[test]
    fn a_private_attachment_needs_the_max_and_the_promise_and_a_shared_one_the_max()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, spec_max(600)).unwrap();
        let big = 2000 * PAGE_SIZE;
        assert_eq!(
            l.admit_attach(rec, big, Share::Private, 0),
            Err(ChargeError::Limit)
        );
        assert_eq!(
            l.admit_attach(rec, big, Share::Shared, 0),
            Err(ChargeError::Limit)
        );
        let roomy = l.insert_process(2, NodeSpec::TOP).unwrap();
        assert_eq!(
            l.admit_attach(roomy, big, Share::Private, 0),
            Err(ChargeError::Reserve)
        );
        assert_eq!(l.admit_attach(roomy, big, Share::Shared, 0), Ok(()));
        assert_eq!(
            l.admit_attach(rec, 500 * PAGE_SIZE, Share::Private, 0),
            Ok(())
        );
    }

    /// One process's regions of every kind for the span tests, built alike
    /// from a seed: an uncommitted and a committed region of up to 200
    /// chunks, two thirds of their chunks backed and some of those
    /// compressed, and a committed one shrunk half way after that; a private
    /// attachment of the zero object of up to 200 chunks; and a shared and a
    /// private attachment of a sealed object, each with a page copied into a
    /// run of its own.
    struct SpanWorld
    {
        l: Ledger<VecStore, VecWords>,
        rec: NodeIdx,
        /// Each region's slot, base and length.
        regions: Vec<(NodeIdx, u64, u64)>,
        zero: NodeIdx,
        total: u64,
    }

    fn span_world(seed: u64) -> SpanWorld
    {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut l = roomy_ledger(40_000);
        for _ in 0..96
        {
            // SAFETY: VecStore grows on write.
            unsafe { l.arena.add_page() };
        }
        let (sealer, ids) = granted(&mut l, 2, 3, 4);
        let obj = seal(&mut l, sealer, &ids).unwrap();
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let zero = new_zero_frame(&mut l);
        let mut regions = Vec::new();
        for kind in 0..6u64
        {
            let base = BASE + kind * 256 * CHUNK;
            let chunks = 1 + rng.below(200);
            let len = chunks * CHUNK;
            let reg = match kind
            {
                0 => l.add_region(rec, region(base, len), Commit::Uncommitted),
                1 | 2 => l.add_region(rec, region(base, len), Commit::Committed),
                3 => l.attach_object(rec, region(base, len), attachment(zero, 0, Share::Private)),
                4 => l.attach_object(
                    rec,
                    region(base, 12 * PAGE_SIZE),
                    attachment(obj, 0, Share::Shared),
                ),
                _ => l.attach_object(
                    rec,
                    region(base, 12 * PAGE_SIZE),
                    attachment(obj, 0, Share::Private),
                ),
            }
            .unwrap();
            if kind <= 2
            {
                for c in 0..chunks
                {
                    let va = base + c * CHUNK;
                    if rng.below(3) == 0
                    {
                        continue;
                    }
                    let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
                    l.back_chunk(rec, reg, frame(cap, pages, phys, va)).unwrap();
                    if rng.below(3) == 0 && l.begin_evict(rec, reg, va, 0, None).is_ok()
                    {
                        let store = [store_run(&mut l, 1 + u32::try_from(rng.below(3)).unwrap())];
                        l.finish_evict(rec, reg, va, 0, &store, pool_all).unwrap();
                    }
                }
                if kind == 2 && chunks > 1
                {
                    l.shrink_region(rec, reg, chunks / 2 * CHUNK, pool_all)
                        .unwrap();
                }
            }
            else
            {
                l.promise_copy(rec, reg, 0).unwrap();
                let (cap, _, phys) = take(&mut l, 1, crate::Fit::Contiguous);
                l.back_chunk(rec, reg, frame(cap, 1, phys, base + PAGE_SIZE))
                    .unwrap();
            }
            regions.push((reg, base, l.region(reg).unwrap().len));
        }
        let total = pool_pages(&l);
        SpanWorld {
            l,
            rec,
            regions,
            zero,
            total,
        }
    }

    /// Check that two span worlds end alike: the pool, the deferred list,
    /// the pages held, `promised`, the process's charge, the zero frame's
    /// span, and every slot but how the pool's runs split and merge.
    fn same_end(w: &SpanWorld, whole: &SpanWorld, seed: u64)
    {
        assert_eq!(pool_pages(&w.l), w.total);
        assert_eq!(w.l.pool.free_pages(), whole.l.pool.free_pages());
        assert_eq!(w.l.deferred.pages(), whole.l.deferred.pages());
        assert_eq!(w.l.held_pages(), whole.l.held_pages());
        assert_eq!(w.l.promised(), whole.l.promised());
        assert_eq!(usage(&w.l, w.rec), usage(&whole.l, whole.rec));
        assert_eq!(
            w.l.zero_frame(w.zero).map(|z| z.span),
            whole.l.zero_frame(whole.zero).map(|z| z.span)
        );
        let (mut a, mut b) = (census(&w.l), census(&whole.l));
        let pool_and_free = |m: &mut std::collections::BTreeMap<String, u64>| {
            m.remove("Free").unwrap_or(0) + m.remove("Pooled").unwrap_or(0)
        };
        assert_eq!(pool_and_free(&mut a), pool_and_free(&mut b));
        assert_eq!(a, b, "seed {seed}");
    }

    /// Check a region left between two calls of a cut in spans: of length
    /// `len`, every page in one account, and no leaf past its length.
    fn check_span_left(w: &SpanWorld, reg: NodeIdx, len: u64)
    {
        assert_eq!(pool_pages(&w.l), w.total);
        let node = w.l.region_node(reg).unwrap();
        assert_eq!(node.region().len, len);
        let height = chunk::table_height(chunk_count(&node.region()));
        assert_eq!(
            chunk::next_entry(&w.l.arena, node.table, height, len.div_ceil(CHUNK)),
            None
        );
    }

    // The defect caught: an `UNREGISTER_REGION` in spans that cuts more
    // than a span a call or never ends; a call boundary at which a page is
    // in no account or two, or the region is left with a leaf past its
    // length, takes a resize or a discard, or is not found by the next call
    // of the same range; or an end with other pages, charges, promises,
    // zero-frame span or slots than one whole removal of each region ends
    // with, for a region of any kind.
    #[test]
    fn a_region_unregistered_in_spans_ends_as_one_whole_removal_does()
    {
        for seed in 1..=24u64
        {
            let mut whole = span_world(seed);
            for &(reg, _, _) in &whole.regions.clone()
            {
                whole
                    .l
                    .remove_region(whole.rec, reg, model_quiescent)
                    .unwrap();
            }
            let mut w = span_world(seed);
            for &(reg, base, len) in &w.regions.clone()
            {
                let mut calls = 0;
                loop
                {
                    let (at, have) = w.l.region_to_unregister(w.rec, base, len).unwrap();
                    assert_eq!(at, reg);
                    let left = crate::span_top(have, 0);
                    assert!(have - left <= crate::REGION_SPAN_BYTES);
                    if left > 0
                    {
                        w.l.mark_unregistering(reg);
                    }
                    assert_eq!(
                        w.l.cut_region(w.rec, reg, left, model_quiescent, no_split),
                        Ok(left)
                    );
                    calls += 1;
                    if left == 0
                    {
                        break;
                    }
                    check_span_left(&w, reg, left);
                    assert_eq!(w.l.region_exact(w.rec, base, len), None);
                    assert_eq!(w.l.region_to_unregister(w.rec, base, left - CHUNK), None);
                    assert_eq!(
                        w.l.extend_region(w.rec, reg, len),
                        Err(ResizeError::NoRegion)
                    );
                    assert_eq!(
                        w.l.shrink_region(w.rec, reg, CHUNK, pool_all),
                        Err(ResizeError::NoRegion)
                    );
                    assert_eq!(
                        w.l.discard_range(w.rec, base, CHUNK, pool_all, no_split),
                        Err(ResizeError::NoRegion)
                    );
                }
                assert_eq!(calls, len.div_ceil(crate::REGION_SPAN_BYTES));
                assert_eq!(w.l.region_to_unregister(w.rec, base, len), None);
                assert_eq!(pool_pages(&w.l), w.total);
            }
            same_end(&w, &whole, seed);
        }
    }

    // The defect caught: a `SHRINK_REGION` in spans that cuts more than a
    // span a call, stops short of its length or passes it, leaves a page in
    // no account or two, or ends with other pages, charges, promises or
    // slots than one whole shrink to the same length.
    #[test]
    fn a_shrink_in_spans_ends_as_one_whole_shrink_does()
    {
        for seed in 1..=24u64
        {
            let mut whole = span_world(seed);
            let mut w = span_world(seed);
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
            for &(reg, _, len) in &w.regions.clone()[1..=2]
            {
                let target = CHUNK * (1 + rng.below(len / CHUNK));
                whole
                    .l
                    .shrink_region(whole.rec, reg, target, model_quiescent)
                    .unwrap();
                let mut now = len;
                while now > target
                {
                    let top = crate::span_top(now, target);
                    assert!(now - top <= crate::REGION_SPAN_BYTES);
                    w.l.shrink_region(w.rec, reg, top, model_quiescent).unwrap();
                    check_span_left(&w, reg, top);
                    now = top;
                }
                assert_eq!(now, target);
            }
            same_end(&w, &whole, seed);
        }
    }

    // The defect caught: a `DISCARD_RANGE` in spans whose later calls the
    // range check refuses, that discards more than a span a call, past the
    // range or short of it, leaves a page in no account or two, or ends with
    // other pages, charges, promises or slots than one whole discard of the
    // same range.
    #[test]
    fn a_discard_in_spans_ends_as_one_whole_discard_does()
    {
        for seed in 1..=24u64
        {
            let mut whole = span_world(seed);
            let mut w = span_world(seed);
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
            for &(_, base, len) in &w.regions.clone()[..=2]
            {
                let chunks = len.div_ceil(CHUNK);
                let first = rng.below(chunks);
                let end = if rng.below(2) == 0
                {
                    len
                }
                else
                {
                    CHUNK * (first + 1 + rng.below(chunks - first))
                };
                let (va, range) = (base + first * CHUNK, end - first * CHUNK);
                whole
                    .l
                    .discard_range(whole.rec, va, range, model_quiescent, no_split)
                    .unwrap();
                let mut at = va;
                while at < va + range
                {
                    let rest = va + range - at;
                    w.l.discard_region(w.rec, at, rest).unwrap();
                    let step = rest.min(crate::REGION_SPAN_BYTES);
                    w.l.discard_range(w.rec, at, step, model_quiescent, no_split)
                        .unwrap();
                    assert_eq!(pool_pages(&w.l), w.total);
                    at += step;
                }
                assert_eq!(at, va + range);
            }
            same_end(&w, &whole, seed);
        }
    }

    // The defect caught: an attachment evicted (its object pages are not
    // its own runs) or resized or discarded, which would desynchronise its
    // pages from the object's.
    #[test]
    fn an_attachment_is_never_evicted_resized_or_discarded()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let zero = new_zero_frame(&mut l);
        let reg = l
            .attach_object(
                rec,
                region(BASE, 2 * CHUNK),
                attachment(zero, 0, Share::Private),
            )
            .unwrap();
        assert!(!l.evictable(rec, reg));
        assert_eq!(
            l.extend_region(rec, reg, 4 * CHUNK),
            Err(ResizeError::Attached)
        );
        assert_eq!(
            l.shrink_region(rec, reg, CHUNK, pool_all),
            Err(ResizeError::Attached)
        );
        assert_eq!(
            l.discard_range(rec, BASE, CHUNK, pool_all, no_split),
            Err(ResizeError::Attached)
        );
    }

    // The defect caught: an attachment that maps pages past its object's
    // end, names a slot that holds no object, or offsets into the zero
    // object, any of which would map a frame the object does not hold.
    #[test]
    fn an_attachment_lies_inside_a_live_object()
    {
        let mut l = roomy_ledger(1000);
        let (rec, ids) = granted(&mut l, 1, 1, 4);
        let obj = seal(&mut l, rec, &ids).unwrap();
        let zero = new_zero_frame(&mut l);
        let before = l.arena.free_count();
        for (len, first, object, err) in [
            (4, 1, obj, RegionError::OutsideObject),
            (1, u64::MAX, obj, RegionError::OutsideObject),
            (1, 1, zero, RegionError::OutsideObject),
            (1, 0, rec, RegionError::NoObject),
        ]
        {
            assert_eq!(
                l.attach_object(
                    rec,
                    region(BASE, len * PAGE_SIZE),
                    attachment(object, first, Share::Shared)
                ),
                Err(err)
            );
        }
        assert_eq!(l.arena.free_count(), before);
        assert_eq!(promised(&l), 0);
        l.attach_object(
            rec,
            region(BASE, 3 * PAGE_SIZE),
            attachment(obj, 1, Share::Shared),
        )
        .unwrap();
    }

    // The defect caught: a bound that lets an object frame's leaves, with a
    // receive thread's pin on every CPU, or a zero frame's, reach the
    // kernel's per-frame count ceiling, 2^31 - 1
    // (core/kernel/docs/memory-internals.md § Frame Map Table), so that one
    // attacher could make another's read fail. The pins are bounded by
    // `boot_protocol::MAX_CPUS` (8192), which this crate does not depend on.
    #[test]
    fn the_bounds_keep_a_frame_below_the_kernel_ceiling()
    {
        const {
            // An object frame: its attachments and the pins.
            assert!(OBJECT_MAX_ATTACHMENTS + 8192 < (1 << 31) - 1);
            // A zero frame: its span's pages and the pins.
            assert!(ZERO_FRAME_SPAN + 8192 < (1 << 31) - 1);
        }
    }

    // The defect caught: an attachment admitted past the bound memmgr keeps
    // a frame's mappings under, the kernel's per-frame count, which would
    // let one attacher make another's read of the same frame fail; a zero
    // frame chosen whose span cannot take the pages; no new zero frame when
    // every span is full; or a detach that leaves its pages on the span.
    #[test]
    fn no_attachment_maps_a_frame_past_the_bound()
    {
        let mut l = roomy_ledger(1000);
        let (rec, ids) = granted(&mut l, 1, 1, 4);
        let obj = seal(&mut l, rec, &ids).unwrap();
        l.set_object(obj, |o| o.attached = OBJECT_MAX_ATTACHMENTS - 1);
        let last = l
            .attach_object(
                rec,
                region(BASE, PAGE_SIZE),
                attachment(obj, 0, Share::Shared),
            )
            .unwrap();
        let before = l.arena.free_count();
        assert_eq!(
            l.attach_object(
                rec,
                region(BASE + CHUNK, PAGE_SIZE),
                attachment(obj, 0, Share::Shared)
            ),
            Err(RegionError::MapBound)
        );
        assert_eq!(l.arena.free_count(), before);
        l.remove_region(rec, last, pool_all).unwrap();
        assert_eq!(l.object(obj).unwrap().attached, OBJECT_MAX_ATTACHMENTS - 1);

        assert_eq!(l.zero_frame_for(1), None);
        let first = new_zero_frame(&mut l);
        let span = |l: &Ledger<VecStore, VecWords>, z| l.zero_frame(z).unwrap().span;
        l.arena.set_node(
            first,
            Node::ZeroFrame(ZeroFrame {
                span: ZERO_FRAME_SPAN - 2,
                ..l.zero_frame(first).unwrap()
            }),
        );
        assert_eq!(l.zero_frame_for(2), Some(first));
        assert_eq!(l.zero_frame_for(3), None);
        let before = l.arena.free_count();
        assert_eq!(
            l.attach_object(
                rec,
                region(BASE, 3 * PAGE_SIZE),
                attachment(first, 0, Share::Shared)
            ),
            Err(RegionError::MapBound)
        );
        assert_eq!(l.arena.free_count(), before);
        assert_eq!(span(&l, first), ZERO_FRAME_SPAN - 2);
        let reg = l
            .attach_object(
                rec,
                region(BASE, 2 * PAGE_SIZE),
                attachment(first, 0, Share::Shared),
            )
            .unwrap();
        assert_eq!(span(&l, first), ZERO_FRAME_SPAN);
        assert_eq!(l.zero_frame_for(1), None);
        let second = new_zero_frame(&mut l);
        assert_eq!(l.zero_frame_for(1), Some(second));
        assert_eq!(l.zero_frame_for(ZERO_FRAME_SPAN + 1), None);
        let other = l
            .attach_object(
                rec,
                region(BASE + CHUNK, PAGE_SIZE),
                attachment(second, 0, Share::Private),
            )
            .unwrap();
        assert_eq!(span(&l, second), 1);
        l.remove_region(rec, reg, pool_all).unwrap();
        l.remove_region(rec, other, pool_all).unwrap();
        assert_eq!(span(&l, first), ZERO_FRAME_SPAN - 2);
        assert_eq!(span(&l, second), 0);
        // The fuller frame with room, not the emptier newer one.
        assert_eq!(l.zero_frame_for(1), Some(first));
        assert_eq!(l.zero_frame_for(2), Some(first));
        assert_eq!(l.zero_frame_for(3), Some(second));
    }

    // The defect caught: a refused zero-object request that leaves its new
    // zero frame behind, or a removal that drops a frame still backing an
    // attachment or breaks the list the frames are found on.
    #[test]
    fn only_an_unused_zero_frame_is_removed()
    {
        let mut l = roomy_ledger(1000);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let oldest = new_zero_frame(&mut l);
        let middle = new_zero_frame(&mut l);
        let newest = new_zero_frame(&mut l);
        let reg = l
            .attach_object(
                rec,
                region(BASE, PAGE_SIZE),
                attachment(middle, 0, Share::Private),
            )
            .unwrap();
        assert_eq!(l.remove_zero_frame(middle), None);
        let before = l.arena.free_count();
        let z = l.remove_zero_frame(newest).unwrap();
        assert_eq!(z.span, 0);
        assert_eq!(l.arena.free_count(), before + 1);
        assert_eq!(l.remove_zero_frame(newest), None);
        assert!(l.remove_zero_frame(oldest).is_some());
        assert_eq!(l.zero_frame_for(1), Some(middle));
        l.remove_region(rec, reg, pool_all).unwrap();
        assert!(l.remove_zero_frame(middle).is_some());
        assert_eq!(l.zero_frame_for(1), None);
    }

    #[test]
    fn a_section_keeps_one_limit_mark_and_one_recheck()
    {
        let mut s = SectionState::NEW;
        assert_eq!(s.take_limit_mark(), None);
        // Marks of one node keep the most refused at it; a mark of another
        // node replaces them.
        s.note_limit(3, 5);
        s.note_limit(3, 0);
        assert_eq!(s.take_limit_mark(), Some((3, 5)));
        assert_eq!(s.take_limit_mark(), None);
        s.note_limit(3, 5);
        s.note_limit(4, 1);
        assert_eq!(s.take_limit_mark(), Some((4, 1)));
        // One recheck a hold; the next hold has its own.
        s.begin();
        assert!(s.take_recheck());
        assert!(!s.take_recheck());
        s.begin();
        assert!(s.take_recheck());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one walk of a restore begun, undone, begun again and completed from each source, its accounts read at each step"
    )]
    fn an_undone_restore_moves_every_account_back_and_a_completed_one_frees_its_source()
    {
        let size = 4096;
        let mut l = roomy_ledger(size);
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        let open = l
            .add_region(rec, region(BASE, 4 * CHUNK), Commit::Uncommitted)
            .unwrap();
        let com = l
            .add_region(rec, region(BASE + 8 * CHUNK, 2 * CHUNK), Commit::Committed)
            .unwrap();
        for c in 0..3
        {
            back_whole(&mut l, rec, open, c);
        }
        back_whole(&mut l, rec, com, 8);
        let total = pool_pages(&l);
        register_slots(&mut l, 8);
        let va = |c: u64| BASE + c * CHUNK;
        // Lent and compressed (0), compressed and writing (1), on disk (2),
        // and compressed in a committed region (8).
        assert!(evict_for_draw(&mut l, rec, open, 0, 1, 3, size));
        swap_out(&mut l, rec, open, 2, 2, 3);
        let disk = l.begin_write(rec, open, va(2), 1, 100, None).unwrap();
        l.finish_write(disk, pool_all).unwrap();
        swap_out(&mut l, rec, open, 1, 3, 3);
        let writing = l.begin_write(rec, open, va(1), 2, 100, None).unwrap();
        swap_out(&mut l, rec, com, 8, 4, 3);
        let accounts = |l: &Ledger<VecStore, VecWords>| {
            (
                l.store_pages(),
                l.swapped_pages(),
                l.lent_pages(),
                l.swapped_of(rec),
                l.promised(),
                l.disk_pages(),
            )
        };
        for (c, reg) in [(0, open), (1, open), (2, open), (8, com)]
        {
            let before = accounts(&l);
            let entry = l.chunk_at(reg, va(c));
            let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
            let runs = [frame(cap, pages, phys, va(c))];
            let restoring = l.begin_restore(rec, reg, va(c), &runs).unwrap();
            assert_eq!(restoring.state(), ChunkState::Restoring);
            // The pages leave the swapped accounts at the begin, the runs
            // holding them; the source keeps its own until the end.
            let mid = accounts(&l);
            let lent = if entry.is_lent() { 16 } else { 0 };
            let drawn = if reg == com { 16 } else { 0 };
            assert_eq!(
                mid,
                (
                    before.0,
                    before.1 - 16,
                    before.2 - lent,
                    before.3 - 16,
                    before.4 - drawn,
                    before.5
                ),
                "{c}"
            );
            assert_eq!(pool_pages(&l), total);
            assert_eq!(promised(&l), promised_by(&l));
            // A second restore, an eviction and a write-out are refused.
            assert_eq!(
                l.begin_restore(rec, reg, va(c), &runs),
                Err(SwapError::Chunk(ChunkError::State))
            );
            l.begin_evict(rec, reg, va(c), 9, None).unwrap_err();
            l.begin_write(rec, reg, va(c), 9, 100, None).unwrap_err();
            // Undone: the chunk as it was, a write in flight staying
            // cancelled, and every account back.
            let undone = l.undo_restore(rec, reg, va(c)).unwrap();
            if c == 1
            {
                assert_eq!(undone.state(), ChunkState::Compressed);
            }
            else
            {
                assert_eq!(undone, entry);
            }
            assert_eq!(accounts(&l), before, "{c}");
            l.pool
                .push(
                    &mut l.arena,
                    FreeRun {
                        cap_slot: cap,
                        page_count: u64::from(pages),
                        phys_base: phys,
                    },
                )
                .unwrap();
            assert_eq!(pool_pages(&l), total);
            assert_eq!(promised(&l), promised_by(&l));
            // Completed: resident on its runs, its source freed.
            let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
            l.begin_restore(rec, reg, va(c), &[frame(cap, pages, phys, va(c))])
                .unwrap();
            let store = if c == 2 { 0 } else { 3 };
            let on_disk = if c == 2 { 16 } else { 0 };
            assert_eq!(l.complete_restore(rec, reg, va(c)), Ok(store));
            assert_eq!(
                accounts(&l),
                (
                    before.0 - store,
                    mid.1,
                    mid.2,
                    mid.3,
                    mid.4,
                    before.5 - on_disk
                ),
                "{c}"
            );
            assert_eq!(l.chunk_at(reg, va(c)).state(), ChunkState::Resident);
            assert_eq!(pool_pages(&l), total);
            assert_eq!(promised(&l), promised_by(&l));
        }
        // The write chunk 1's restore cancelled frees its slot when it ends;
        // chunk 2's restore freed its own.
        assert_eq!(l.finish_write(writing, pool_all), Ok(0));
        assert!(l.disk_at(writing).is_none() && l.disk_at(disk).is_none());
    }

    /// An exhaustive schedule model of a restore's sections against the other
    /// requests that meet its chunk (`services/memmgr/docs/memory-pool.md`
    /// § Eviction, Restore; § Concurrency), run on the real ledger. Each
    /// thread is a list of steps, a step being one section of the ledger lock
    /// G, taken with the stripe the request holds, or the move of a
    /// `SWAP_RESTORE` from the swap service's stripe to its chunk's process's
    /// stripe; what a thread does with G released (a fill, a map, the copy and
    /// open of a slot's bytes) touches no ledger state and so is no step. The
    /// model runs every order of the threads' steps a stripe admits, each
    /// replayed from a fresh ledger, and after every step checks that every
    /// page is in exactly one account ([`pool_pages`]), and that each
    /// thread between its restore's begin and its end still owns what its
    /// fill and map reach: the runs on its chunk's run list, and the source on
    /// its entry.
    mod restore_model
    {
        use super::*;

        /// The two processes of the model, which share one pool.
        const P: usize = 0;
        const Q: usize = 1;
        /// The swap service's stripe, beside one stripe for each process.
        const SWAP: usize = 2;
        const BADGES: [u64; 2] = [1, 2];
        const BASES: [u64; 2] = [BASE, BASE + 8 * CHUNK];
        /// The length of a compressed chunk's sealed bytes in its slot.
        const LEN: u32 = 100;

        /// What one thread of the model does.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Op
        {
            /// A fault on the compressed chunk `c` of process `p`, or a
            /// `MAKE_RESIDENT` over it, on `p`'s stripe: the restore begins,
            /// then completes, or, when `fails`, its fill or map fails and it
            /// is undone.
            Restore
            {
                p: usize, c: u64, fails: bool
            },
            /// A `SWAP_RESTORE` of the on-disk chunk `c` of process `p`,
            /// arriving on the swap service's stripe: it resolves the slot
            /// word, and, when `switch`, moves to `p`'s stripe and checks the
            /// word again before it begins, as memmgr does; without `switch`
            /// it stays on the swap service's stripe and checks nothing again,
            /// the model's negative control.
            SwapRestore
            {
                p: usize, c: u64, switch: bool
            },
            /// A background eviction of chunk `c` of process `p`, on no
            /// stripe: begun in one section, stored in another.
            Evict
            {
                p: usize, c: u64
            },
            /// A `SWAP_TAKE` of the compressed chunk `c` of process `p` and
            /// the `SWAP_DONE` that ends its write, each on the swap
            /// service's stripe for its section only.
            Write
            {
                p: usize, c: u64
            },
            /// `UNREGISTER_REGION` of process `p`'s region, on `p`'s stripe.
            Unregister
            {
                p: usize
            },
            /// `PROCESS_DIED` of process `p`, on `p`'s stripe.
            Died
            {
                p: usize
            },
        }

        /// How a thread's request ended.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Outcome
        {
            Pending,
            Restored,
            Undone,
            /// A `SWAP_RESTORE` whose word no longer names its chunk.
            Stale,
            /// A request its chunk's state refused.
            Refused,
            Done,
        }

        struct Thread
        {
            op: Op,
            pc: u8,
            stripe: Option<usize>,
            runs: Vec<FrameDesc>,
            resolved: Option<DiskNode>,
            slot: u32,
            outcome: Outcome,
        }

        struct World
        {
            l: Ledger<VecStore, VecWords>,
            total: u64,
            procs: [NodeIdx; 2],
            regs: [NodeIdx; 2],
            /// The slot word of each process's chunk 1, on disk.
            words: [u64; 2],
            stripes: [Option<usize>; 3],
            threads: Vec<Thread>,
            nonce: u64,
            violation: Option<String>,
        }

        fn va(p: usize, c: u64) -> u64
        {
            BASES[p] + c * CHUNK
        }

        impl World
        {
            /// Each process's region of four chunks, backed whole: chunk 0
            /// compressed, chunk 1 on disk, chunk 2 resident, chunk 3
            /// compressed; `slots` swap slots, the first two taken.
            fn new(ops: &[Op], slots: u64) -> Self
            {
                let mut l = roomy_ledger(1000);
                register_slots(&mut l, slots);
                let mut procs = [NODE_NULL; 2];
                let mut regs = [NODE_NULL; 2];
                let mut words = [0; 2];
                for p in [P, Q]
                {
                    let rec = l.insert_process(BADGES[p], NodeSpec::TOP).unwrap();
                    let reg = l
                        .add_region(rec, region(BASES[p], 4 * CHUNK), Commit::Uncommitted)
                        .unwrap();
                    for c in 0..4
                    {
                        let (cap, pages, phys) = take(&mut l, 16, crate::Fit::Contiguous);
                        l.back_chunk(rec, reg, frame(cap, pages, phys, va(p, c)))
                            .unwrap();
                    }
                    for c in [0, 1, 3]
                    {
                        l.begin_evict(rec, reg, va(p, c), 1, None).unwrap();
                        let store = [store_run(&mut l, 3)];
                        l.finish_evict(rec, reg, va(p, c), 1, &store, pool_all)
                            .unwrap();
                    }
                    let nonce = 10 + p as u64;
                    let slot = l.begin_write(rec, reg, va(p, 1), nonce, LEN, None).unwrap();
                    l.finish_write(slot, pool_all).unwrap();
                    words[p] = crate::disk::slot_word(slot, LEN, nonce);
                    procs[p] = rec;
                    regs[p] = reg;
                }
                let total = pool_pages(&l);
                let threads = ops
                    .iter()
                    .map(|&op| Thread {
                        op,
                        pc: 0,
                        stripe: None,
                        runs: Vec::new(),
                        resolved: None,
                        slot: 0,
                        outcome: Outcome::Pending,
                    })
                    .collect();
                Self {
                    l,
                    total,
                    procs,
                    regs,
                    words,
                    stripes: [None; 3],
                    threads,
                    nonce: 100,
                    violation: None,
                }
            }

            /// The stripe thread `t`'s next step takes, when it takes one.
            fn wants(&self, t: usize) -> Option<usize>
            {
                let th = &self.threads[t];
                match (th.op, th.pc)
                {
                    (Op::Restore { p, .. } | Op::Unregister { p } | Op::Died { p }, 0)
                    | (
                        Op::SwapRestore {
                            p, switch: true, ..
                        },
                        1,
                    ) => Some(p),
                    (Op::SwapRestore { .. }, 0) | (Op::Write { .. }, _) => Some(SWAP),
                    (
                        Op::Restore { .. }
                        | Op::SwapRestore { .. }
                        | Op::Evict { .. }
                        | Op::Unregister { .. }
                        | Op::Died { .. },
                        _,
                    ) => None,
                }
            }

            fn enabled(&self, t: usize) -> bool
            {
                self.threads[t].outcome == Outcome::Pending
                    && self
                        .wants(t)
                        .is_none_or(|s| self.stripes[s].is_none_or(|h| h == t))
            }

            fn take_stripe(&mut self, t: usize, s: usize)
            {
                if let Some(old) = self.threads[t].stripe.take()
                {
                    self.stripes[old] = None;
                }
                self.stripes[s] = Some(t);
                self.threads[t].stripe = Some(s);
            }

            /// End thread `t`'s request with `outcome`, its stripe released.
            fn end(&mut self, t: usize, outcome: Outcome)
            {
                if let Some(s) = self.threads[t].stripe.take()
                {
                    self.stripes[s] = None;
                }
                self.threads[t].outcome = outcome;
            }

            /// Fresh runs covering the whole chunk at `at`, from the pool.
            fn select(&mut self, at: u64) -> Vec<FrameDesc>
            {
                let (cap, pages, phys) = take(&mut self.l, 16, crate::Fit::Contiguous);
                vec![frame(cap, pages, phys, at)]
            }

            /// Return the runs a refused or undone restore held to the pool.
            fn give_back(&mut self, runs: &[FrameDesc])
            {
                for f in runs
                {
                    self.l
                        .pool
                        .push(
                            &mut self.l.arena,
                            FreeRun {
                                cap_slot: f.cap_slot,
                                page_count: u64::from(f.page_count),
                                phys_base: f.phys_base,
                            },
                        )
                        .unwrap();
                }
            }

            fn violate(&mut self, what: String)
            {
                if self.violation.is_none()
                {
                    self.violation = Some(what);
                }
            }

            #[expect(
                clippy::too_many_lines,
                reason = "one match over the model's operations and their steps, each a few ledger calls"
            )]
            fn step(&mut self, t: usize)
            {
                if let Some(s) = self.wants(t)
                {
                    self.take_stripe(t, s);
                }
                let (op, pc) = (self.threads[t].op, self.threads[t].pc);
                self.threads[t].pc += 1;
                match (op, pc)
                {
                    (Op::Restore { p, c, .. }, 0) =>
                    {
                        // A fault on a chunk on disk goes to the swap service
                        // instead.
                        let entry = self.l.chunk_at(self.regs[p], va(p, c));
                        if crate::disk::fault_path(&entry, crate::disk::Registered::Yes)
                            != crate::disk::FaultPath::RestoreFromStore
                        {
                            self.end(t, Outcome::Refused);
                            return;
                        }
                        let runs = self.select(va(p, c));
                        if self
                            .l
                            .begin_restore(self.procs[p], self.regs[p], va(p, c), &runs)
                            .is_ok()
                        {
                            self.threads[t].runs = runs;
                        }
                        else
                        {
                            self.give_back(&runs);
                            self.end(t, Outcome::Refused);
                        }
                    }
                    (Op::Restore { p, c, fails }, _) =>
                    {
                        let (rec, reg) = (self.procs[p], self.regs[p]);
                        if fails
                        {
                            let undone = self.l.undo_restore(rec, reg, va(p, c));
                            let runs = std::mem::take(&mut self.threads[t].runs);
                            self.give_back(&runs);
                            if undone.is_err()
                            {
                                self.violate(format!("{op:?}: the undo was refused"));
                            }
                            self.end(t, Outcome::Undone);
                        }
                        else
                        {
                            if self.l.complete_restore(rec, reg, va(p, c)).is_err()
                            {
                                self.violate(format!("{op:?}: the completion was refused"));
                            }
                            self.end(t, Outcome::Restored);
                        }
                    }
                    (Op::SwapRestore { p, switch, .. }, 0) =>
                    {
                        match self.l.on_disk_named(self.words[p])
                        {
                            Some(n) => self.threads[t].resolved = Some(n),
                            None => self.end(t, Outcome::Stale),
                        }
                        if !switch
                        {
                            self.threads[t].pc = 2;
                        }
                    }
                    // The move to the process's stripe, made in `wants`.
                    (Op::SwapRestore { .. }, 1) =>
                    {}
                    (Op::SwapRestore { p, switch, .. }, 2) =>
                    {
                        let n = self.threads[t].resolved.unwrap();
                        if switch && self.l.on_disk_named(self.words[p]) != Some(n)
                        {
                            self.end(t, Outcome::Stale);
                            return;
                        }
                        let runs = self.select(n.page_base);
                        if self
                            .l
                            .begin_restore(n.rec, n.reg, n.page_base, &runs)
                            .is_ok()
                        {
                            self.threads[t].runs = runs;
                            self.threads[t].slot = n.slot;
                        }
                        else
                        {
                            self.give_back(&runs);
                            if switch
                            {
                                self.violate(format!(
                                    "{op:?}: a checked word's restore was refused"
                                ));
                            }
                            self.end(t, Outcome::Stale);
                        }
                    }
                    (Op::SwapRestore { .. }, _) =>
                    {
                        let n = self.threads[t].resolved.unwrap();
                        if self.l.complete_restore(n.rec, n.reg, n.page_base).is_err()
                        {
                            self.violate(format!("{op:?}: the completion was refused"));
                        }
                        self.end(t, Outcome::Restored);
                    }
                    (Op::Evict { p, c }, 0) =>
                    {
                        let (rec, reg) = (self.procs[p], self.regs[p]);
                        let before = self.l.chunk_at(reg, va(p, c)).state();
                        let begun = self.l.begin_evict(rec, reg, va(p, c), 2, None).is_ok();
                        if begun && before == ChunkState::Restoring
                        {
                            self.violate(format!("{op:?}: an eviction began on a restoring chunk"));
                        }
                        if !begun
                        {
                            self.end(t, Outcome::Refused);
                        }
                    }
                    (Op::Evict { p, c }, _) =>
                    {
                        let (rec, reg) = (self.procs[p], self.regs[p]);
                        let store = [store_run(&mut self.l, 3)];
                        if self
                            .l
                            .finish_evict(rec, reg, va(p, c), 2, &store, pool_all)
                            .is_err()
                        {
                            self.l.pool.push(&mut self.l.arena, store[0]).unwrap();
                        }
                        self.end(t, Outcome::Done);
                    }
                    (Op::Write { p, c }, 0) =>
                    {
                        let (rec, reg) = (self.procs[p], self.regs[p]);
                        let before = self.l.chunk_at(reg, va(p, c)).state();
                        self.nonce += 1;
                        match self
                            .l
                            .begin_write(rec, reg, va(p, c), self.nonce, LEN, None)
                        {
                            Ok(slot) =>
                            {
                                if before == ChunkState::Restoring
                                {
                                    self.violate(format!(
                                        "{op:?}: a write began on a restoring chunk"
                                    ));
                                }
                                self.threads[t].slot = slot;
                            }
                            Err(_) => self.end(t, Outcome::Refused),
                        }
                        self.end_section(t);
                    }
                    (Op::Write { .. }, _) =>
                    {
                        let slot = self.threads[t].slot;
                        if self.l.finish_write(slot, pool_all).is_err()
                        {
                            self.violate(format!("{op:?}: the write's end was refused"));
                        }
                        self.end(t, Outcome::Done);
                    }
                    (Op::Unregister { p }, _) =>
                    {
                        self.l.remove_region(self.procs[p], self.regs[p], pool_all);
                        self.end(t, Outcome::Done);
                    }
                    (Op::Died { p }, _) =>
                    {
                        self.l.remove_process(BADGES[p], pool_all, |_| {});
                        self.end(t, Outcome::Done);
                    }
                }
                self.end_section(t);
            }

            /// Release a stripe held for one section only: the swap
            /// service's, held by a write's step.
            fn end_section(&mut self, t: usize)
            {
                if matches!(self.threads[t].op, Op::Write { .. })
                    && let Some(s) = self.threads[t].stripe.take()
                {
                    self.stripes[s] = None;
                }
            }

            /// Every page in one account, and each thread between its
            /// restore's begin and its end owning its runs and its source.
            fn audit(&mut self)
            {
                assert_eq!(pool_pages(&self.l), self.total);
                for t in 0..self.threads.len()
                {
                    let th = &self.threads[t];
                    if th.outcome != Outcome::Pending
                    {
                        continue;
                    }
                    let (reg, at, from_disk) = match (th.op, th.pc)
                    {
                        (Op::Restore { p, c, .. }, 1) => (self.regs[p], va(p, c), false),
                        (Op::SwapRestore { .. }, 3) =>
                        {
                            let n = th.resolved.unwrap();
                            (n.reg, n.page_base, true)
                        }
                        (
                            Op::Restore { .. }
                            | Op::SwapRestore { .. }
                            | Op::Evict { .. }
                            | Op::Write { .. }
                            | Op::Unregister { .. }
                            | Op::Died { .. },
                            _,
                        ) => continue,
                    };
                    let entry = self.l.chunk_at(reg, at);
                    let mut runs = Vec::new();
                    if entry.state() == ChunkState::Restoring
                    {
                        self.l.for_each_run(entry, |f| runs.push(*f));
                    }
                    let source = if from_disk
                    {
                        self.l.disk_at(th.slot).map(|(i, _)| i) == entry.disk()
                            && entry.disk().is_some()
                    }
                    else
                    {
                        let mut store = 0;
                        self.l.for_each_store_run(entry, |r| store += r.page_count);
                        store == 3
                    };
                    if runs != th.runs || !source
                    {
                        let what =
                            format!("{:?}: its chunk lost its runs or source mid-restore", th.op);
                        self.violate(what);
                    }
                }
            }
        }

        /// Run every order of the threads `ops` names over a world of
        /// `slots` swap slots ([`World::new`]), calling `check` with each
        /// finished world. Returns the orders run.
        fn explore(ops: &[Op], slots: u64, mut check: impl FnMut(&World)) -> u64
        {
            // The order: for each step, the index of the thread chosen among
            // the enabled ones, and how many were enabled.
            let mut choices: Vec<(usize, usize)> = Vec::new();
            let mut orders = 0;
            loop
            {
                let mut w = World::new(ops, slots);
                let mut depth = 0;
                while w.violation.is_none()
                {
                    let ready: Vec<usize> =
                        (0..w.threads.len()).filter(|&t| w.enabled(t)).collect();
                    if ready.is_empty()
                    {
                        if w.threads.iter().any(|th| th.outcome == Outcome::Pending)
                        {
                            w.violate(String::from("deadlock"));
                        }
                        break;
                    }
                    if depth == choices.len()
                    {
                        choices.push((0, ready.len()));
                    }
                    let (pick, n) = choices[depth];
                    assert_eq!(n, ready.len(), "a replay diverged");
                    w.step(ready[pick]);
                    w.audit();
                    depth += 1;
                }
                check(&w);
                orders += 1;
                choices.truncate(depth);
                while choices.last().is_some_and(|&(pick, n)| pick + 1 == n)
                {
                    choices.pop();
                }
                let Some(last) = choices.last_mut()
                else
                {
                    return orders;
                };
                last.0 += 1;
            }
        }

        /// Two threads restore compressed chunks of two processes in one
        /// pool, each completing or undone, while an eviction meets one of
        /// the chunks and a write-out the other.
        #[test]
        fn two_threads_restoring_beside_an_eviction_and_a_write_keep_every_page_in_one_account()
        {
            for fails in [(false, false), (false, true), (true, false), (true, true)]
            {
                let ops = [
                    Op::Restore {
                        p: P,
                        c: 0,
                        fails: fails.0,
                    },
                    Op::Restore {
                        p: Q,
                        c: 0,
                        fails: fails.1,
                    },
                    Op::Evict { p: P, c: 0 },
                    Op::Write { p: Q, c: 0 },
                ];
                let (mut evicted, mut written) = (0, 0);
                // A third slot, free, for the write.
                let orders = explore(&ops, 3, |w| {
                    assert_eq!(w.violation, None);
                    assert_eq!(pool_pages(&w.l), w.total);
                    let expect = |f| {
                        if f
                        {
                            Outcome::Undone
                        }
                        else
                        {
                            Outcome::Restored
                        }
                    };
                    assert_eq!(w.threads[0].outcome, expect(fails.0));
                    // Q's chunk, written to disk before its fault, is
                    // redirected to the swap service.
                    let redirected = w.threads[1].outcome == Outcome::Refused
                        && w.threads[3].outcome == Outcome::Done;
                    assert!(redirected || w.threads[1].outcome == expect(fails.1));
                    evicted += u64::from(w.threads[2].outcome == Outcome::Done);
                    written += u64::from(w.threads[3].outcome == Outcome::Done);
                });
                // Each meeting happens in some order and not in another; an
                // eviction only after a restore that completed.
                assert_eq!(evicted > 0, !fails.0, "{fails:?}");
                assert!(evicted < orders, "{fails:?}");
                assert!(written > 0 && written < orders, "{fails:?}");
            }
        }

        /// A `SWAP_RESTORE` meets its chunk's process's own requests between
        /// its resolve and its begin, and between its begin and its end: a
        /// restore of another chunk, `UNREGISTER_REGION` and `PROCESS_DIED`,
        /// with a write-out that takes a freed slot again for another chunk.
        /// Moved to the process's stripe and checking its word again, it
        /// restores the chunk or finds the word stale, and stale only when the
        /// process's region or the process went first.
        #[test]
        fn a_swap_restore_on_its_process_stripe_restores_or_finds_its_word_stale()
        {
            for other in [
                Op::Restore {
                    p: P,
                    c: 0,
                    fails: false,
                },
                Op::Restore {
                    p: P,
                    c: 0,
                    fails: true,
                },
                Op::Unregister { p: P },
                Op::Died { p: P },
            ]
            {
                let ops = [
                    Op::SwapRestore {
                        p: P,
                        c: 1,
                        switch: true,
                    },
                    other,
                    Op::Write { p: Q, c: 3 },
                ];
                let (mut restored, mut stale) = (0, 0);
                // No free slot: the write takes one a restore or a teardown
                // freed, under a nonce of its own.
                explore(&ops, 2, |w| {
                    assert_eq!(w.violation, None, "{other:?}");
                    assert_eq!(pool_pages(&w.l), w.total);
                    match w.threads[0].outcome
                    {
                        Outcome::Restored => restored += 1,
                        Outcome::Stale => stale += 1,
                        o @ (Outcome::Pending
                        | Outcome::Undone
                        | Outcome::Refused
                        | Outcome::Done) => panic!("{other:?}: {o:?}"),
                    }
                });
                assert!(restored > 0, "{other:?}");
                let removes = matches!(other, Op::Unregister { .. } | Op::Died { .. });
                assert_eq!(stale > 0, removes, "{other:?}");
            }
        }

        /// The negative control: a `SWAP_RESTORE` that stays on the swap
        /// service's stripe meets the teardown of its chunk mid-restore, its
        /// runs taken from under its fill.
        #[test]
        fn a_swap_restore_left_on_the_swap_stripe_loses_its_runs_to_a_teardown()
        {
            for other in [Op::Unregister { p: P }, Op::Died { p: P }]
            {
                let ops = [
                    Op::SwapRestore {
                        p: P,
                        c: 1,
                        switch: false,
                    },
                    other,
                ];
                let mut lost = 0;
                explore(&ops, 2, |w| lost += u64::from(w.violation.is_some()));
                assert!(lost > 0, "{other:?}");
            }
        }
    }
}
