// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/cspace.rs

//! Capability space implementation.
//!
//! A [`CSpace`] is a hybrid radix of [`CapabilitySlot`]s: an inline root of
//! leaf [`CSpacePage`] pointers (`direct`) plus root pointers to one, two, or
//! three levels of pool-allocated [`DirPage`]s (`indirect`, `double`,
//! `triple`), capped at [`MAX_SLOTS_STRUCTURAL`]. The layout, lookup cost, and
//! capacity bounds are specified in core/kernel/docs/capability-internals.md
//! § Storage: Hybrid Radix Directory and docs/capability-model.md
//! § Address-space and `CSpace` growth budgets.
//!
//! ## Free slots
//!
//! An insert takes a permit and then a slot, and a free gives both back, on
//! atomics alone ([`FreeSlots`]): no other CPU's lock wait can hold one up,
//! and both may run under `DERIVATION_LOCK`. The `CSpace` spinlock guards
//! growth, and orders the lookups that could not enter a busy slot. See
//! core/kernel/docs/capability-internals.md § Free Slot Tracking.
//!
//! ## IPC receive reserve
//!
//! General inserts ([`CSpace::general_permit`]) leave the last
//! [`IPC_RECV_RESERVE`] free slots untouched; only IPC capability transfer
//! ([`CSpace::transfer_permits`]) takes them. See
//! core/kernel/docs/capability-internals.md § IPC Receive Reserve.
//!
//! ## Growth
//!
//! Leaves are allocated on demand by [`CSpace::grow`] behind the `next_leaf`
//! cursor; growth order and the directory pages are specified in
//! core/kernel/docs/capability-internals.md § Storage: Hybrid Radix
//! Directory.

#![expect(
    clippy::cast_possible_truncation,
    reason = "usize→u32 slot index bounded by MAX_SLOTS_STRUCTURAL"
)]

// `alloc` is needed by the host-test stubs (CSpace::grow heap fallback,
// CSpace::Drop heap reclaim, dummy-object factory). Production CSpace is
// retype-pool-backed end-to-end and needs no `alloc` crate.
#[cfg(test)]
extern crate alloc;

#[cfg(test)]
use alloc::boxed::Box;
use core::num::NonZeroU32;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use super::free_slots::FreeSlots;
use super::freed_ref::{FreedRef, Receives};
use super::object::{CSpaceKernelObject, KernelObjectHeader};
use super::slot::{CSpaceId, CapTag, CapabilitySlot, Rights};
use super::slot_header::{Entry, HeaderWord, Origin, SlotHeader};
use crate::arch::nospec;

// ── Constants ─────────────────────────────────────────────────────────────────

/// Slots per `CSpace` leaf page (56 × 72 B = 4032 B, fitting one 4 KiB pool
/// page); see core/kernel/docs/capability-internals.md § Storage: Hybrid
/// Radix Directory for the sizing constraints.
pub const L2_SIZE: usize = 56;

/// Free slots kept back from general allocations for IPC capability
/// transfer: one message's worth, so a `CSpace` whose general slots are
/// exhausted still receives a cap-bearing message (core/kernel/docs/capability-internals.md
/// § IPC Receive Reserve).
pub const IPC_RECV_RESERVE: usize = syscall::CSPACE_IPC_RECV_RESERVE as usize;

// The ABI publishes the slots a slot-page backs for userspace funding
// arithmetic (`CSPACE_SLOTS_PER_PAGE`); the leaf layout must match it.
const _: () = assert!(L2_SIZE as u64 == syscall::CSPACE_SLOTS_PER_PAGE);

/// Inline root pointers to leaf pages (the direct region). The four inline
/// regions together are the `CSpace`'s fixed root of 256 pointers; each
/// region past the direct one reaches its leaves through one more level of
/// pool-allocated directory pages
/// (core/kernel/docs/capability-internals.md § Storage: Hybrid Radix
/// Directory).
const L1_DIRECT: usize = 128;

/// Inline root pointers to level-1 directory pages (the indirect region),
/// each naming `DIR_FANOUT` leaves.
const L1_INDIRECT: usize = 64;

/// Inline root pointers to level-2 directory pages (the double-indirect
/// region), each naming `DIR_FANOUT` level-1 directory pages.
const L1_DOUBLE: usize = 63;

/// Inline root pointers to level-3 directory pages (the triple-indirect
/// region), each naming `DIR_FANOUT` level-2 directory pages. One entry
/// carries the ceiling to the handle's index field.
const L1_TRIPLE: usize = 1;

/// Pointers per pool-allocated directory page (one 4 KiB page of 8-byte
/// pointers).
const DIR_FANOUT: usize = crate::mm::PAGE_SIZE / core::mem::size_of::<*mut CSpacePage>();

/// First leaf of the indirect region.
const INDIRECT_BASE: usize = L1_DIRECT;

/// First leaf of the double-indirect region.
const DOUBLE_BASE: usize = INDIRECT_BASE + L1_INDIRECT * DIR_FANOUT;

/// First leaf of the triple-indirect region.
const TRIPLE_BASE: usize = DOUBLE_BASE + L1_DOUBLE * DIR_FANOUT * DIR_FANOUT;

/// Leaves the root's four regions can address.
const GEOMETRY_LEAVES: usize = TRIPLE_BASE + L1_TRIPLE * DIR_FANOUT * DIR_FANOUT * DIR_FANOUT;

/// Leaf pages a `CSpace` can ever hold: the whole leaves the cap handle's
/// 32-bit index field addresses, or fewer if the root's regions address
/// fewer.
const MAX_LEAVES: usize = {
    let field_leaves = (1usize << syscall::CAP_INDEX_BITS) / L2_SIZE;
    if GEOMETRY_LEAVES < field_leaves
    {
        GEOMETRY_LEAVES
    }
    else
    {
        field_leaves
    }
};

/// The directory's structural slot ceiling; see
/// core/kernel/docs/capability-internals.md § Storage: Hybrid Radix
/// Directory for the bound's role.
pub const MAX_SLOTS_STRUCTURAL: usize = MAX_LEAVES * L2_SIZE;

// Every slot index must fit in the cap handle's 32-bit index field; the rest
// of the handle carries the per-slot generation. The directory reaches the
// field, so the field, not the directory, bounds a `CSpace`; a ceiling past
// the field would truncate indices — trip at compile time instead.
const _: () = assert!(MAX_SLOTS_STRUCTURAL <= (1usize << syscall::CAP_INDEX_BITS));

// The root of 256 pointers is the `CSpace`'s inline size; a region split that
// grows it would grow every `CSpace` wrapper.
const _: () = assert!(L1_DIRECT + L1_INDIRECT + L1_DOUBLE + L1_TRIPLE == 256);

// The leaf cursor and the unused-slot cursor are u32s; the ceiling, one past
// the last slot index, must fit them.
const _: () = assert!(MAX_SLOTS_STRUCTURAL <= u32::MAX as usize);

// One new leaf covers any transfer's slots with the receive reserve left
// over, so whoever grows takes its permits from the leaf it added.
const _: () = assert!(L2_SIZE > 2 * IPC_RECV_RESERVE);

// ── Error type ────────────────────────────────────────────────────────────────

/// Errors returned by `CSpace` operations.
#[derive(Debug, PartialEq, Eq)]
pub enum CapError
{
    /// The directory is full: every leaf up to `MAX_LEAVES` is populated and no
    /// free slot remains (the structural ceiling; see docs/capability-model.md
    /// § Address-space and `CSpace` growth budgets).
    OutOfSlots,
    /// The slot-page pool was exhausted while growing (see
    /// docs/capability-model.md § Address-space and `CSpace` growth budgets).
    /// (Host-test heap path: heap allocation failed.)
    PoolExhausted,
    /// The provided slot index is out of range or unmapped.
    InvalidIndex,
    /// Mapping request violates the W^X constraint (both writable and executable).
    WxViolation,
}

/// The one canonical `CapError` → `SyscallError` mapping. Every syscall-path
/// consumer routes through this so the two `CSpace` growth bounds
/// (docs/capability-model.md § Address-space and `CSpace` growth budgets)
/// reach userspace uniformly (#366).
impl From<CapError> for syscall::SyscallError
{
    fn from(e: CapError) -> Self
    {
        match e
        {
            CapError::OutOfSlots => Self::QuotaExceeded,
            CapError::PoolExhausted => Self::OutOfMemory,
            CapError::InvalidIndex => Self::InvalidArgument,
            CapError::WxViolation => Self::WxViolation,
        }
    }
}

// ── CSpacePage ────────────────────────────────────────────────────────────────

/// One page of capability slots.
///
/// Popped from the owning `CSpaceKernelObject`'s growth pool (host tests
/// box one). All-zeros is a valid initial state (every slot is null).
#[repr(C)]
struct CSpacePage
{
    slots: [CapabilitySlot; L2_SIZE],
}

// CSpacePage MUST fit in a single 4 KiB page — `alloc_slot_page` returns
// `PAGE_SIZE`-aligned bytes and the kernel casts that to `*mut CSpacePage`
// expecting one struct per allocation. A regression that grows
// `CapabilitySlot` beyond the headroom would overflow the pool page silently;
// the assertion makes that a build error.
const _: () = assert!(
    core::mem::size_of::<CSpacePage>() <= crate::mm::PAGE_SIZE,
    "CSpacePage exceeds PAGE_SIZE — reduce L2_SIZE or shrink CapabilitySlot"
);

// ── Directory pages ───────────────────────────────────────────────────────────

/// One pool-allocated directory page: `DIR_FANOUT` pointers to the next level
/// down, leaf pages for a [`DirLeaves`] page, directory pages for the levels
/// above it. Every entry names that level's sentinel in the initial state,
/// set by [`CSpace::grow`] before the page is published; no entry is null.
/// Entries are write-once while the `CSpace` is live: published with Release
/// by [`CSpace::grow`], read with Acquire by the lock-free lookup path.
#[repr(C)]
struct DirPage<T>
{
    entries: [AtomicPtr<T>; DIR_FANOUT],
}

/// A level-1 directory page: `DIR_FANOUT` leaf pointers.
type DirLeaves = DirPage<CSpacePage>;
/// A level-2 directory page: `DIR_FANOUT` level-1 directory pointers.
type DirLevel2 = DirPage<DirLeaves>;
/// A level-3 directory page: `DIR_FANOUT` level-2 directory pointers.
type DirLevel3 = DirPage<DirLevel2>;

// A directory page occupies exactly one page — `grow` pops one pool page per
// directory page and casts it wholesale. Every level has the same layout.
const _: () = assert!(core::mem::size_of::<DirLeaves>() == crate::mm::PAGE_SIZE);

// The triple region's root entries cover the leaves up to the ceiling, so
// the masked lookup's root index stays inside `triple`.
const _: () = assert!(MAX_LEAVES <= GEOMETRY_LEAVES && MAX_LEAVES > TRIPLE_BASE);

// ── Sentinel pages ────────────────────────────────────────────────────────────

/// The leaf every unallocated leaf pointer names: all slots `Null`, never
/// written. A `CSpacePage` holds atomics, which would place it in writable
/// data, so the sentinel is a plain zero byte array of its size and
/// alignment, which holds no interior mutability: it is placed in read-only
/// data and a stray write through it faults. Only [`sentinel_leaf`] views it
/// as a `CSpacePage`, and nothing reads a slot through that pointer outside a
/// mispredicted path: [`CSpace::slot`] refuses it after the loads.
///
/// With it, a leaf pointer the lookup path loads is never null, so the path
/// carries no null test whose misprediction could dereference a null leaf;
/// the masked fallback of [`CSpace::leaf_ptr`] resolves here too
/// (core/kernel/docs/capability-internals.md § Speculative-Execution
/// Hardening).
static SENTINEL_LEAF: SentinelLeaf = SentinelLeaf([0; core::mem::size_of::<CSpacePage>()]);

/// The bytes of [`SENTINEL_LEAF`]: all zero, the state of a freshly zeroed
/// pool page, which is every slot `Null` with no object and no links.
#[repr(C, align(8))]
struct SentinelLeaf([u8; core::mem::size_of::<CSpacePage>()]);

// The sentinel's alignment serves every `CSpacePage` field.
const _: () = assert!(core::mem::align_of::<CSpacePage>() <= core::mem::align_of::<SentinelLeaf>());

/// The level-1 directory every unallocated level-1 pointer names: each entry
/// names [`SENTINEL_LEAF`]. Never written; its entries are atomics only
/// because a live directory page's are.
static SENTINEL_DIR: DirLeaves = DirPage {
    entries: [const { AtomicPtr::new(sentinel_leaf()) }; DIR_FANOUT],
};

/// The level-2 directory every unallocated level-2 pointer names: each entry
/// names [`SENTINEL_DIR`]. Never written.
static SENTINEL_DIR2: DirLevel2 = DirPage {
    entries: [const { AtomicPtr::new(sentinel_dir()) }; DIR_FANOUT],
};

/// The level-3 directory every unallocated level-3 pointer names: each entry
/// names [`SENTINEL_DIR2`]. Never written.
static SENTINEL_DIR3: DirLevel3 = DirPage {
    entries: [const { AtomicPtr::new(sentinel_dir2()) }; DIR_FANOUT],
};

/// [`SENTINEL_LEAF`] as the pointer type a leaf entry holds. Nothing writes
/// through it: [`CSpace::slot`] refuses it, and a grow publishes a fresh
/// page in its place.
const fn sentinel_leaf() -> *mut CSpacePage
{
    (&raw const SENTINEL_LEAF).cast::<CSpacePage>().cast_mut()
}

/// An empty slot, the first of [`SENTINEL_LEAF`], which [`CSpace::live_slot`]
/// selects for a handle that names no capability. Nothing writes through it.
const fn empty_slot() -> *mut CapabilitySlot
{
    sentinel_leaf().cast::<CapabilitySlot>()
}

/// [`SENTINEL_DIR`] as the pointer type a level-1 entry holds. Its entries
/// are never stored to: a grow under it publishes a fresh directory page
/// first.
const fn sentinel_dir() -> *mut DirLeaves
{
    (&raw const SENTINEL_DIR).cast_mut()
}

/// [`SENTINEL_DIR2`] as the pointer type a level-2 entry holds; never stored
/// to, as [`sentinel_dir`].
const fn sentinel_dir2() -> *mut DirLevel2
{
    (&raw const SENTINEL_DIR2).cast_mut()
}

/// [`SENTINEL_DIR3`] as the pointer type a level-3 entry holds; never stored
/// to, as [`sentinel_dir`].
const fn sentinel_dir3() -> *mut DirLevel3
{
    (&raw const SENTINEL_DIR3).cast_mut()
}

/// Write `sentinel` into each of the `N` entries of the array at `array`,
/// one entry at a time.
///
/// # Safety
/// `array` is valid for writes of the array and aligned for it.
unsafe fn fill_sentinel<T, const N: usize>(array: *mut [AtomicPtr<T>; N], sentinel: *mut T)
{
    let first = array.cast::<AtomicPtr<T>>();
    for i in 0..N
    {
        // SAFETY: i < N, so the entry lies inside the array, which the
        // caller's contract makes valid for writes and aligned.
        unsafe { first.wrapping_add(i).write(AtomicPtr::new(sentinel)) };
    }
}

/// A page type a root or directory entry names, with the sentinel an entry
/// names while the page is unallocated.
trait Unallocated
{
    /// The sentinel of this level.
    fn sentinel() -> *mut Self;
}

impl Unallocated for CSpacePage
{
    fn sentinel() -> *mut Self
    {
        sentinel_leaf()
    }
}

impl Unallocated for DirLeaves
{
    fn sentinel() -> *mut Self
    {
        sentinel_dir()
    }
}

impl Unallocated for DirLevel2
{
    fn sentinel() -> *mut Self
    {
        sentinel_dir2()
    }
}

impl Unallocated for DirLevel3
{
    fn sentinel() -> *mut Self
    {
        sentinel_dir3()
    }
}

/// Load entry `i` of the root region or directory page `entries` with
/// `order`; an index past the entries, which no caller passes (each reduces
/// its index below the entries' count), reads as unallocated: the level's
/// sentinel.
fn load_at<T: Unallocated>(entries: &[AtomicPtr<T>], i: usize, order: Ordering) -> *mut T
{
    entries
        .get(i)
        .map_or_else(T::sentinel, |entry| entry.load(order))
}

/// Load entry `i` of directory page `dir` with Acquire, pairing with the
/// Release publication in [`CSpace::grow`]; see [`load_at`].
///
/// # Safety
/// `dir` names a live directory page of a `CSpace` or a static sentinel.
unsafe fn load_entry<T: Unallocated>(dir: *mut DirPage<T>, i: usize) -> *mut T
{
    // SAFETY: the caller's contract.
    load_at(unsafe { &(*dir).entries }, i, Ordering::Acquire)
}

/// The regions of a `CSpace` root, in leaf order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Region
{
    /// Leaves named by the root itself.
    Direct,
    /// Leaves under one level of directory pages.
    Indirect,
    /// Leaves under two levels of directory pages.
    Double,
    /// Leaves under three levels of directory pages.
    Triple,
}

/// The region holding `leaf`, and the leaf's index relative to the region's
/// first leaf. A leaf past the ceiling falls in the triple region; callers
/// bound it by `MAX_LEAVES`.
const fn region_of(leaf: usize) -> (Region, usize)
{
    if let Some(rel) = leaf.checked_sub(TRIPLE_BASE)
    {
        (Region::Triple, rel)
    }
    else if let Some(rel) = leaf.checked_sub(DOUBLE_BASE)
    {
        (Region::Double, rel)
    }
    else if let Some(rel) = leaf.checked_sub(INDIRECT_BASE)
    {
        (Region::Indirect, rel)
    }
    else
    {
        (Region::Direct, leaf)
    }
}

// ── CSpace ────────────────────────────────────────────────────────────────────

/// A capability space: a growable indexed collection of capability slots.
///
/// Slots are identified by a `u32` index. Slot 0 is permanently null. Indices
/// are stable for the lifetime of the capability they hold.
///
/// To add a capability: call [`insert_cap`][CSpace::insert_cap], or take a
/// permit first where the insert runs under `DERIVATION_LOCK` and must not
/// grow ([`general_permit`][CSpace::general_permit]).
/// To look up a slot: call [`slot`][CSpace::slot].
///
/// ## Concurrency and memory ordering
///
/// The free slots are taken and given back on atomics; an occupied slot becomes
/// free only under `DERIVATION_LOCK`; the `CSpace` spinlock guards growth.
/// Directory and leaf pointers are write-once and Release-published by
/// [`grow`][Self::grow], so [`slot`][Self::slot] serves lock-free readers.
/// Every field is an atomic or the lock, and every method takes `&self`: no
/// `&mut CSpace` exists while the `CSpace` is shared. A syscall that uses the
/// object a handle names enters the slot's read section and pins the object
/// there, without this lock, falling back to the lock when the slot is busy
/// ([`enter_slot`][Self::enter_slot]). The full contract is in
/// core/kernel/docs/capability-internals.md § Storage: Hybrid Radix Directory,
/// § Lockless Lookup and § Free Slot Tracking.
pub struct CSpace
{
    id: CSpaceId,
    /// Direct region: inline pointers to the first `L1_DIRECT` leaf
    /// pages. [`SENTINEL_LEAF`] = unallocated; never null. Pages come from
    /// the retype pool (or the host heap in the test stub — the `kobj` field
    /// discriminates: null =
    /// heap, Drop Box-frees each page; non-null = retype pool,
    /// `dealloc_object(CSpaceObj)` reclaims donations wholesale).
    direct: [AtomicPtr<CSpacePage>; L1_DIRECT],
    /// Indirect region: inline pointers to pool-allocated level-1 directory
    /// pages, each fanning out to `DIR_FANOUT` further leaves.
    /// [`SENTINEL_DIR`] = unallocated; never null.
    indirect: [AtomicPtr<DirLeaves>; L1_INDIRECT],
    /// Double-indirect region: inline pointers to level-2 directory pages.
    /// [`SENTINEL_DIR2`] = unallocated; never null.
    double: [AtomicPtr<DirLevel2>; L1_DOUBLE],
    /// Triple-indirect region: inline pointers to level-3 directory pages.
    /// [`SENTINEL_DIR3`] = unallocated; never null.
    triple: [AtomicPtr<DirLevel3>; L1_TRIPLE],
    /// Grow cursor: leaves `0..next_leaf` are allocated (contiguously);
    /// `next_leaf` is the next leaf `grow` will materialise. A `u32` holds it:
    /// a compile-time assert bounds `MAX_LEAVES` by `u32::MAX`.
    next_leaf: AtomicU32,
    /// Slot-page pool exhaustions seen by `grow`, for the throttled
    /// diagnostic (logged at powers of two). A wrapping diagnostic counter;
    /// it bounds no capacity.
    pool_exhaustions: AtomicU32,
    /// The free slots, taken and given back without a lock.
    free: FreeSlots,
    /// Serialises growth: the grow cursor and the directory entries are
    /// written only under it. A lookup that could not enter a busy slot takes
    /// it too, so that such lookups enter one at a time. Never taken under
    /// `DERIVATION_LOCK` (core/kernel/docs/scheduling-internals.md § Lock
    /// Hierarchy).
    pub(crate) lock: crate::sync::Spinlock,
    /// Pool source for new slot and directory pages (pop from
    /// `CSpaceKernelObject::alloc_slot_page`); null only in the host-test
    /// stub, which boxes pages instead. Set once via [`Self::set_kobj`]
    /// right after construction.
    kobj: AtomicPtr<CSpaceKernelObject>,
    /// Set by the teardown's derivation drain in its first
    /// `DERIVATION_LOCK` hold and never cleared; written and read only under
    /// that lock. From then on the IPC capability transfer
    /// treats this `CSpace` as gone, so no capability enters or leaves it
    /// while the drain runs (core/kernel/docs/capability-internals.md
    /// § Teardown Drain).
    draining: AtomicBool,
    /// Host-test stand-in for a finite slot-page pool: the heap pages the
    /// test stub may still allocate, `usize::MAX` for unbounded.
    #[cfg(test)]
    test_page_budget: core::sync::atomic::AtomicUsize,
}

impl CSpace
{
    /// Construct an empty `CSpace` at `dst`. No pages are allocated until the
    /// first slot is requested. The pool source defaults to null (the
    /// host-test heap path); call [`Self::set_kobj`] to switch to a retype
    /// pool.
    ///
    /// The fields are written in place, one by one, so the `CSpace` (2104 B,
    /// 2 KiB of it the 256 level-one directory pointers) is never built on
    /// the caller's stack, and the callers' frames stay within the riscv64
    /// kernel frame bound (docs/coding-standards.md § Kernel Stack Frames).
    ///
    /// # Safety
    /// `dst` is valid for writes of a `CSpace` and aligned for it. Its
    /// previous contents are overwritten without being dropped.
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every operation is a projection to, or a write of, one field of `*dst`, under \
                  the one contract above"
    )]
    pub unsafe fn write_new(dst: *mut Self, id: CSpaceId)
    {
        // Every field of `Self` is written below: this pattern names each, so
        // a field added without a write here fails to build.
        let _: fn(&Self) = |cs| {
            #[expect(
                clippy::unneeded_field_pattern,
                reason = "naming every field is the point: `..` would accept a field that \
                          `write_new` leaves unwritten"
            )]
            let Self {
                id: _,
                direct: _,
                indirect: _,
                double: _,
                triple: _,
                next_leaf: _,
                pool_exhaustions: _,
                free: _,
                lock: _,
                kobj: _,
                draining: _,
                #[cfg(test)]
                    test_page_budget: _,
            } = cs;
        };
        // SAFETY: each pointer is a field of `*dst`, which the caller's
        // contract makes valid for writes and aligned.
        unsafe {
            (&raw mut (*dst).id).write(id);
            fill_sentinel(&raw mut (*dst).direct, sentinel_leaf());
            fill_sentinel(&raw mut (*dst).indirect, sentinel_dir());
            fill_sentinel(&raw mut (*dst).double, sentinel_dir2());
            fill_sentinel(&raw mut (*dst).triple, sentinel_dir3());
            (&raw mut (*dst).next_leaf).write(AtomicU32::new(0));
            (&raw mut (*dst).pool_exhaustions).write(AtomicU32::new(0));
            (&raw mut (*dst).free).write(FreeSlots::new());
            (&raw mut (*dst).lock).write(crate::sync::Spinlock::new());
            (&raw mut (*dst).kobj).write(AtomicPtr::new(core::ptr::null_mut()));
            (&raw mut (*dst).draining).write(AtomicBool::new(false));
            #[cfg(test)]
            (&raw mut (*dst).test_page_budget)
                .write(core::sync::atomic::AtomicUsize::new(usize::MAX));
        }
    }

    /// An empty `CSpace`, built by [`Self::write_new`], for the host tests.
    #[cfg(test)]
    #[expect(
        clippy::large_stack_frames,
        reason = "the returned `CSpace` (2104 B) and the `MaybeUninit` it is built in, on the \
                  host test thread's stack; the kernel builds a `CSpace` only in place"
    )]
    pub fn new(id: CSpaceId) -> Self
    {
        let mut cs = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `cs` is valid for writes of a `CSpace` and aligned for it.
        unsafe { Self::write_new(cs.as_mut_ptr(), id) };
        // SAFETY: `write_new` wrote every field.
        unsafe { cs.assume_init() }
    }

    /// Wire this `CSpace` to a `CSpaceKernelObject`'s slot-page pool.
    ///
    /// MUST be called before any `grow()` if the `CSpace` is retype-backed.
    /// Calling on a `CSpace` that has already grown via the host-test heap path
    /// produces a mixed-allocation directory and is a kernel bug.
    pub fn set_kobj(&self, kobj: *mut CSpaceKernelObject)
    {
        self.kobj.store(kobj, Ordering::Release);
    }

    /// Read the wrapping [`CSpaceKernelObject`] pointer wired by
    /// [`set_kobj`]. Returns `None` for the host-test stub `CSpace`s that
    /// never wire a wrapper. Phase 9 uses this to insert init's `CSpace` cap
    /// without re-allocating a fresh wrapper.
    pub fn kobj_ptr(&self) -> Option<*mut CSpaceKernelObject>
    {
        let p = self.kobj.load(Ordering::Acquire);
        if p.is_null() { None } else { Some(p) }
    }

    /// Bound the host-test stub's heap pages to `pages`, standing in for a
    /// finite slot-page pool.
    #[cfg(test)]
    pub(crate) fn set_test_page_budget(&self, pages: usize)
    {
        self.test_page_budget.store(pages, Ordering::Relaxed);
    }

    /// The grow cursor: leaves `0..next_leaf()` are allocated. Acquire, with
    /// [`grow`](Self::grow)'s Release store after it published the leaf: every
    /// slot below the cursor resolves.
    fn next_leaf(&self) -> usize
    {
        self.next_leaf.load(Ordering::Acquire) as usize
    }

    /// The free slots no insert has claimed.
    fn free_count(&self) -> usize
    {
        self.free.permits()
    }

    /// Return this `CSpace`'s unique identifier.
    pub fn id(&self) -> CSpaceId
    {
        self.id
    }

    /// Mark this `CSpace` as draining: its teardown has begun the
    /// derivation drain. Never cleared.
    ///
    /// The caller holds `DERIVATION_LOCK`, which orders the store against
    /// every reader ([`Self::is_draining`]).
    pub(crate) fn set_draining(&self)
    {
        self.draining.store(true, Ordering::Relaxed);
    }

    /// Whether this `CSpace`'s teardown drain has begun. Read under
    /// `DERIVATION_LOCK`, which the drain holds when it sets the flag.
    pub(crate) fn is_draining(&self) -> bool
    {
        self.draining.load(Ordering::Relaxed)
    }

    /// Take the permit of one general insert, growing the `CSpace` if needed.
    ///
    /// Leaves [`IPC_RECV_RESERVE`] free slots behind: when no more than those
    /// are free and the `CSpace` cannot grow, it fails with the grow's error,
    /// [`CapError::OutOfSlots`] when the directory is structurally full or
    /// [`CapError::PoolExhausted`] when the slot-page pool has no page left.
    ///
    /// May take the `CSpace` lock, so never under `DERIVATION_LOCK`: an insert
    /// made there takes its permit first.
    pub fn general_permit(&self) -> Result<SlotPermit<'_>, CapError>
    {
        self.permits(1, IPC_RECV_RESERVE)?;
        Ok(SlotPermit { cspace: self })
    }

    /// Take the permits of an IPC transfer's `n` inserts, the receive reserve
    /// included, growing the `CSpace` if fewer than `n` slots are free. Errors
    /// as [`Self::general_permit`]; may take the `CSpace` lock, as it does.
    ///
    /// `n` is at most a message's capabilities.
    pub fn transfer_permits(&self, n: usize) -> Result<SlotPermits<'_>, CapError>
    {
        self.permits(n, 0)?;
        Ok(SlotPermits {
            cspace: self,
            left: n,
        })
    }

    /// Take the permits of an IPC transfer's `n` inserts if so many slots are
    /// free, without a lock or a grow.
    pub fn try_transfer_permits(&self, n: usize) -> Option<SlotPermits<'_>>
    {
        self.free.take_permits(n, 0).then(|| SlotPermits {
            cspace: self,
            left: n,
        })
    }

    /// Take `n` permits, leaving `keep`, growing the `CSpace` if too few are
    /// free. The caller wraps them in the value that gives them back.
    fn permits(&self, n: usize, keep: usize) -> Result<(), CapError>
    {
        if self.free.take_permits(n, keep)
        {
            return Ok(());
        }
        self.grow_for(n, keep)
    }

    /// [`Self::permits`] when too few slots are free. A sibling may have grown
    /// the `CSpace` before this takes the lock, so it tries once more under it;
    /// then the leaf it adds covers its permits before any sibling can take
    /// them, so one grow is enough.
    #[cold]
    fn grow_for(&self, n: usize, keep: usize) -> Result<(), CapError>
    {
        self.with_lock(|| {
            if self.free.take_permits(n, keep)
            {
                return Ok(());
            }
            self.grow(n)
        })
    }

    /// Run `f` holding the `CSpace` lock.
    fn with_lock<T>(&self, f: impl FnOnce() -> T) -> T
    {
        // SAFETY: `saved` is passed verbatim to the `unlock_raw` below.
        let saved = unsafe { self.lock.lock_raw() };
        let out = f();
        // SAFETY: `saved` is the value the `lock_raw` above returned.
        unsafe { self.lock.unlock_raw(saved) };
        out
    }

    /// Take a free slot for a permit the caller holds. The slot is Null and
    /// the caller's alone until it fills it.
    fn take_slot(&self) -> (NonZeroU32, &CapabilitySlot)
    {
        let index = self.free.take(
            // One past the last slot of the last leaf: below the ceiling,
            // which fits a u32.
            || self.next_leaf().saturating_mul(L2_SIZE) as u32,
            |index| self.slot(index.get()).and_then(CapabilitySlot::next_free),
        );
        let Some(slot) = self.slot(index.get())
        else
        {
            // Every index the free slots hand out is below the grow cursor.
            crate::fatal("cspace: a free slot names no leaf");
        };
        (index, slot)
    }

    /// Allocate one zeroed backing page for a leaf or directory page.
    ///
    /// Production `CSpace`s are always retype-backed (root via
    /// `boot_retype_cspace`, userspace via `build_cspace`) and pop
    /// from the wrapper's pool; the host-test stub allocates from the heap.
    /// `T` must be a page-sized-or-smaller type whose all-zeros bit pattern
    /// is a valid value (both `CSpacePage` and every `DirPage` are).
    fn alloc_zeroed_page<T>(&self) -> Result<NonNull<T>, CapError>
    {
        const {
            assert!(
                core::mem::size_of::<T>() <= crate::mm::PAGE_SIZE,
                "alloc_zeroed_page: T exceeds one pool page"
            );
        }
        let kobj_ptr = self.kobj.load(Ordering::Acquire);
        #[cfg(not(test))]
        {
            debug_assert!(
                !kobj_ptr.is_null(),
                "CSpace::alloc_zeroed_page: production CSpace must be retype-backed"
            );
            // SAFETY: kobj_ptr is the wrapper that owns this CSpace; its
            // pool was seeded at retype time.
            let Some(phys) = (unsafe { (*kobj_ptr).alloc_slot_page() })
            else
            {
                // Logged at powers of two (the #365 pattern): a userspace
                // loop retrying an insert, a reply, or a transfer into a
                // pool-starved CSpace reaches this under the CSpace lock,
                // and a console write per attempt must not serialise behind
                // it.
                let occurrence = self
                    .pool_exhaustions
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1);
                if occurrence.is_power_of_two()
                {
                    crate::kprintln!(
                        warn: "cspace: slot-page pool exhausted, id={} allocated={} occurrence={}",
                        self.id,
                        self.allocated_slots(),
                        occurrence
                    );
                }
                return Err(CapError::PoolExhausted);
            };
            let virt = crate::mm::paging::phys_to_virt(phys);
            // SAFETY: pool returns page-aligned, freshly-zeroed pages mapped
            // in the kernel direct map; T fits one page and is zero-valid.
            Ok(unsafe { NonNull::new_unchecked(virt as *mut T) })
        }
        #[cfg(test)]
        {
            if kobj_ptr.is_null()
            {
                // `usize::MAX` is the unbounded default.
                let left = self.test_page_budget.load(Ordering::Relaxed);
                if left == 0
                {
                    return Err(CapError::PoolExhausted);
                }
                if left != usize::MAX
                {
                    self.test_page_budget.store(left - 1, Ordering::Relaxed);
                }
                // Test stub: no retype machinery, allocate via the host
                // heap.
                // SAFETY: the caller's T is zero-valid per the contract.
                let boxed = Box::new(unsafe { core::mem::zeroed::<T>() });
                Ok(Box::into_non_null(boxed))
            }
            else
            {
                Err(CapError::PoolExhausted)
            }
        }
    }

    /// Allocate a directory page whose every entry names `child` (the empty
    /// state; no entry is ever null), not yet published.
    fn new_dir<T>(&self, child: *mut T) -> Result<*mut DirPage<T>, CapError>
    {
        let dir: NonNull<DirPage<T>> = self.alloc_zeroed_page()?;
        // SAFETY: dir points at an exclusively-owned page not yet published
        // to any reader.
        for entry in unsafe { &dir.as_ref().entries }
        {
            entry.store(child, Ordering::Relaxed);
        }
        Ok(dir.as_ptr())
    }

    /// The directory page root entry `i` of the region `root` picks names,
    /// materialised and published first when the entry names `sentinel`.
    /// The Release publication pairs with the lookup path's Acquire, so a
    /// lock-free reader never observes an entry before its initialisation.
    /// An index past the region, which `ensure_leaf_dir` never passes (it
    /// reduces each below its region's root entries), is
    /// [`CapError::InvalidIndex`].
    fn root_dir<T>(
        &self,
        root: fn(&Self) -> &[AtomicPtr<DirPage<T>>],
        i: usize,
        sentinel: *mut DirPage<T>,
        child: *mut T,
    ) -> Result<*mut DirPage<T>, CapError>
    {
        let current = root(self)
            .get(i)
            .ok_or(CapError::InvalidIndex)?
            .load(Ordering::Relaxed);
        if current != sentinel
        {
            return Ok(current);
        }
        let dir = self.new_dir(child)?;
        if let Some(entry) = root(self).get(i)
        {
            entry.store(dir, Ordering::Release);
        }
        Ok(dir)
    }

    /// The directory page entry `i` of `parent` names, materialised and
    /// published first when the entry names `sentinel`, as [`Self::root_dir`].
    ///
    /// An index past the page, which no caller passes (each reduces it below
    /// `DIR_FANOUT`), is [`CapError::InvalidIndex`].
    ///
    /// # Safety
    /// `parent` is a live, published directory page of this `CSpace` (never a
    /// sentinel), and the caller holds this `CSpace`'s lock.
    unsafe fn child_dir<T>(
        &self,
        parent: *mut DirPage<DirPage<T>>,
        i: usize,
        sentinel: *mut DirPage<T>,
        child: *mut T,
    ) -> Result<*mut DirPage<T>, CapError>
    {
        // SAFETY: the caller's contract; the page is pool memory, not part of
        // `self`, so the borrow of `self` below does not alias it.
        let entry = unsafe { &(*parent).entries }
            .get(i)
            .ok_or(CapError::InvalidIndex)?;
        let current = entry.load(Ordering::Relaxed);
        if current != sentinel
        {
            return Ok(current);
        }
        let dir = self.new_dir(child)?;
        entry.store(dir, Ordering::Release);
        Ok(dir)
    }

    /// The level-1 directory page above `leaf`, a leaf past the direct
    /// region, with every missing directory page above it materialised top
    /// level first. A page materialised here stays published if a lower one,
    /// or the leaf, then fails to allocate: already paid for, it serves the
    /// next grow.
    fn ensure_leaf_dir(&self, leaf: usize) -> Result<*mut DirLeaves, CapError>
    {
        const F2: usize = DIR_FANOUT * DIR_FANOUT;
        const F3: usize = F2 * DIR_FANOUT;
        let (region, rel) = region_of(leaf);
        match region
        {
            Region::Direct => Err(CapError::InvalidIndex),
            Region::Indirect => self.root_dir(
                |cs| &cs.indirect,
                rel / DIR_FANOUT,
                sentinel_dir(),
                sentinel_leaf(),
            ),
            Region::Double =>
            {
                let dir2 =
                    self.root_dir(|cs| &cs.double, rel / F2, sentinel_dir2(), sentinel_dir())?;
                // SAFETY: dir2 is the live level-2 page just ensured, under
                // this CSpace's lock (grow's caller holds it).
                unsafe {
                    self.child_dir(
                        dir2,
                        (rel / DIR_FANOUT) % DIR_FANOUT,
                        sentinel_dir(),
                        sentinel_leaf(),
                    )
                }
            }
            Region::Triple =>
            {
                let dir3 =
                    self.root_dir(|cs| &cs.triple, rel / F3, sentinel_dir3(), sentinel_dir2())?;
                // SAFETY: dir3 is the live page just ensured, under this CSpace's lock (grow's
                // caller holds it).
                let dir2 = unsafe {
                    self.child_dir(
                        dir3,
                        (rel / F2) % DIR_FANOUT,
                        sentinel_dir2(),
                        sentinel_dir(),
                    )
                }?;
                // SAFETY: dir2 is the live page just ensured, under this CSpace's lock (grow's
                // caller holds it).
                unsafe {
                    self.child_dir(
                        dir2,
                        (rel / DIR_FANOUT) % DIR_FANOUT,
                        sentinel_dir(),
                        sentinel_leaf(),
                    )
                }
            }
        }
    }

    /// Grow the `CSpace` by one leaf page, keeping `taken` of its slots'
    /// permits for the caller and giving the rest.
    ///
    /// Materialises leaf `next_leaf` (and, past the direct region, every
    /// missing directory page above it), publishes it, and advances the
    /// cursor, which puts its slots in reach of the unused cursor; slot 0 of
    /// the first leaf is not counted. A slot is counted free only after the
    /// leaf that holds it is published. Failure behaviour follows
    /// core/kernel/docs/capability-internals.md § Storage: Hybrid Radix
    /// Directory.
    ///
    /// The caller holds the `CSpace` lock.
    fn grow(&self, taken: usize) -> Result<(), CapError>
    {
        debug_assert!(
            taken <= IPC_RECV_RESERVE,
            "grow: more permits than a message's"
        );
        let leaf_idx = self.next_leaf();
        if leaf_idx >= MAX_LEAVES
        {
            return Err(CapError::OutOfSlots);
        }

        // Past the direct region: ensure every directory page above the leaf
        // exists, top level first.
        let leaf_dir = if leaf_idx < INDIRECT_BASE
        {
            None
        }
        else
        {
            Some(self.ensure_leaf_dir(leaf_idx)?)
        };

        let page_nn: NonNull<CSpacePage> = self.alloc_zeroed_page()?;

        // Publish the page, zeroed: every slot Null, of generation 0. The entry
        // exists: a leaf with no level-1 page is below
        // `INDIRECT_BASE`, the direct region's length, and a leaf's entry in
        // its level-1 page is its region-relative index modulo the fan-out
        // (`region_of`).
        let entry = match leaf_dir
        {
            None => self.direct.get(leaf_idx),
            Some(dir) =>
            {
                let (_, rel) = region_of(leaf_idx);
                // SAFETY: a real level-1 directory page, ensured above under
                // the same lock (never a sentinel); directory pages are
                // write-once and never freed while the CSpace lives.
                unsafe { (*dir).entries.get(rel % DIR_FANOUT) }
            }
        };
        if let Some(entry) = entry
        {
            entry.store(page_nn.as_ptr(), Ordering::Release);
        }

        // The cursor stays at most `MAX_LEAVES`, which fits a u32. A leaf has
        // more slots than any caller keeps, so the count given is exact.
        self.next_leaf.fetch_add(1, Ordering::Release);
        // Slot 0 of the CSpace is no slot.
        let slots = if leaf_idx == 0 { L2_SIZE - 1 } else { L2_SIZE };
        self.free.give_permits(slots.saturating_sub(taken));
        Ok(())
    }

    /// Resolve a leaf index to its page pointer: the leaf's page when it is
    /// allocated, [`SENTINEL_LEAF`] when it is unallocated or out of range.
    ///
    /// The region branches choose among the four regions' walks, and each
    /// walk bounds its own region-relative index as data
    /// (`nospec::index_mask`) before any load and selects the sentinel when
    /// that bound fails, so no misprediction of a region branch addresses an
    /// entry past its array, and the masked fallback reaches no leaf but the
    /// sentinel. The loaded pointers are never null (unallocated entries name
    /// the sentinels), so no null test sits on the path. The deepest walk,
    /// the triple-indirect region's, makes three dependent directory loads
    /// before the leaf.
    ///
    /// Acquire loads at each level pair with [`grow`][Self::grow]'s Release
    /// publications, so a non-sentinel result points at a fully-initialised
    /// page (see the struct's memory-ordering contract).
    fn leaf_ptr(&self, leaf_idx: usize) -> *mut CSpacePage
    {
        const F2: usize = DIR_FANOUT * DIR_FANOUT;
        const F3: usize = F2 * DIR_FANOUT;
        // SAFETY (every `load_entry` below): a root or directory entry is
        // never null: it names a directory page of the next level down
        // (write-once, Release-published after its entries were set, never
        // freed while the CSpace is live) or that level's static sentinel,
        // and each entry index is reduced below `DIR_FANOUT` or masked below
        // its region's span.
        if leaf_idx < INDIRECT_BASE
        {
            let in_range = nospec::index_mask(leaf_idx, L1_DIRECT);
            let page = load_at(&self.direct, leaf_idx & in_range, Ordering::Acquire);
            nospec::select_ptr(in_range, page, sentinel_leaf())
        }
        else if leaf_idx < DOUBLE_BASE
        {
            let rel = leaf_idx.wrapping_sub(INDIRECT_BASE);
            let in_range = nospec::index_mask(rel, L1_INDIRECT * DIR_FANOUT);
            let rel = rel & in_range;
            let dir = load_at(&self.indirect, rel / DIR_FANOUT, Ordering::Acquire);
            // SAFETY: see above.
            let page = unsafe { load_entry(dir, rel % DIR_FANOUT) };
            nospec::select_ptr(in_range, page, sentinel_leaf())
        }
        else if leaf_idx < TRIPLE_BASE
        {
            let rel = leaf_idx.wrapping_sub(DOUBLE_BASE);
            let in_range = nospec::index_mask(rel, L1_DOUBLE * F2);
            let rel = rel & in_range;
            let dir2 = load_at(&self.double, rel / F2, Ordering::Acquire);
            // SAFETY: see above.
            let dir = unsafe { load_entry(dir2, (rel / DIR_FANOUT) % DIR_FANOUT) };
            // SAFETY: see above.
            let page = unsafe { load_entry(dir, rel % DIR_FANOUT) };
            nospec::select_ptr(in_range, page, sentinel_leaf())
        }
        else
        {
            // Bounded by the ceiling, not the region's span: no leaf at or
            // past MAX_LEAVES is ever grown, and the const assert beside
            // `DirPage` keeps the root index inside `triple`.
            let rel = leaf_idx.wrapping_sub(TRIPLE_BASE);
            let in_range = nospec::index_mask(rel, MAX_LEAVES - TRIPLE_BASE);
            let rel = rel & in_range;
            let dir3 = load_at(&self.triple, rel / F3, Ordering::Acquire);
            // SAFETY: see above.
            let dir2 = unsafe { load_entry(dir3, (rel / F2) % DIR_FANOUT) };
            // SAFETY: see above.
            let dir = unsafe { load_entry(dir2, (rel / DIR_FANOUT) % DIR_FANOUT) };
            // SAFETY: see above.
            let page = unsafe { load_entry(dir, rel % DIR_FANOUT) };
            nospec::select_ptr(in_range, page, sentinel_leaf())
        }
    }

    /// Look up a slot by index. Returns `None` if the index is out of range
    /// or the backing page has not been allocated.
    ///
    /// The `None` decision follows the loads: on whichever path reaches the
    /// slot read, the page is a live leaf of this `CSpace` or the all-`Null`
    /// sentinel.
    pub fn slot(&self, index: u32) -> Option<&CapabilitySlot>
    {
        let idx = index as usize;
        let page = self.leaf_ptr(idx / L2_SIZE);
        if page == sentinel_leaf()
        {
            return None;
        }
        // SAFETY: page is a live leaf (not the sentinel, checked above); leaf
        // pages are never freed or moved while the CSpace is live;
        // CapabilitySlot is repr(C), of atomic fields only, and the page bytes
        // belong to this CSpace. A slot is shared only through `&`, so every
        // write to it is one of its atomic accessors.
        let page = unsafe { &*page };
        page.slots.get(idx % L2_SIZE)
    }

    /// The slots of leaf `leaf`, in index order; none when the leaf is not
    /// allocated. For a walk of every slot, which looks its leaf up once.
    pub(crate) fn leaf_slots(&self, leaf: usize) -> &[CapabilitySlot]
    {
        let page = self.leaf_ptr(leaf);
        if page == sentinel_leaf()
        {
            return &[];
        }
        // SAFETY: page is a live leaf, as in `slot`, whose reasons hold here.
        unsafe { &(*page).slots }
    }

    /// The slot `handle` names, with its index, while the slot holds the
    /// handle's capability: occupied, and of the handle's generation. For the
    /// paths that work on the slot itself under `DERIVATION_LOCK`, under which
    /// no slot is freed, so the answer holds for the caller's hold.
    ///
    /// The index and the slot are selected through a mask of both checks
    /// (core/kernel/docs/capability-internals.md § Speculative-Execution
    /// Hardening): on a mispredicted path past the refusal they are index 0
    /// and an empty slot, so no object is reached through either.
    pub fn live_slot(&self, handle: u64) -> Option<(NonZeroU32, &CapabilitySlot)>
    {
        let index = syscall::cap_handle_index(handle);
        let slot = self.slot(index)?;
        let live = nospec::mask_if(slot.word().live(syscall::cap_handle_gen(handle)));
        let named = nospec::select_ptr(live, core::ptr::from_ref(slot).cast_mut(), empty_slot());
        // SAFETY: `named` is `slot`, or the first slot of the static
        // `SENTINEL_LEAF`; both live as long as this borrow, and a slot is
        // of atomic fields only.
        let named = unsafe { &*named };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the mask is all-ones or zero, and so is its low half"
        )]
        let index = index & live as u32;
        NonZeroU32::new(index).map(|index| (index, named))
    }

    /// Number of allocated leaf pages; leaves `0..leaf_count()` are exactly
    /// the allocated ones (the grow cursor keeps them contiguous).
    ///
    /// Used by the pre-unregister derivation drain in
    /// `dealloc_object(CSpaceObj)` to bound its walk of the dying `CSpace`.
    pub(crate) fn leaf_count(&self) -> usize
    {
        self.next_leaf()
    }

    /// Free the occupied slot `index`: clear it, at the next generation, and
    /// give it back to the free slots.
    ///
    /// The caller MUST hold `DERIVATION_LOCK`: it keeps every other free out,
    /// and the derivation code's occupancy gate (`resolve_slot`) relies on no
    /// slot becoming free while it holds that lock. This takes no lock itself,
    /// but for the console's to warn of a double free.
    ///
    /// Closes the slot to lockless lookups and waits until those inside it
    /// have left before it writes the slot ([`CapabilitySlot::free`]): at
    /// most one read section of each (core/kernel/docs/capability-internals.md
    /// § Lockless Lookup).
    ///
    /// Returns the reference the slot held on its object, which the caller now
    /// owns ([`FreedRef`]). It says whether a receive may wait that came
    /// through the capability
    /// ([`HeaderWord::owes_end`](super::slot_header::HeaderWord::owes_end)),
    /// and whether the slot was the last with the Receive right on its endpoint
    /// ([`Receives`]).
    ///
    /// Silently ignores an out-of-range, unmapped, or zero index. A Null slot
    /// is on the recycled stack, never used, or a sibling's about to be
    /// filled, and is refused with a warning.
    pub fn free_slot(&self, index: u32) -> Option<FreedRef>
    {
        let nz_index = NonZeroU32::new(index)?;
        self.free_found(nz_index, self.slot(index)?)
    }

    /// [`Self::free_slot`] of `slot`, which the caller found at `index` of
    /// this `CSpace` ([`Self::live_slot`]).
    pub fn free_found(&self, index: NonZeroU32, slot: &CapabilitySlot) -> Option<FreedRef>
    {
        self.free_as(index, slot, HeaderWord::owes_end)
    }

    /// [`Self::free_found`] of a slot whose capability the caller barred while
    /// it was unused ([`SlotHeader::bar`]), if it is a Receive one: every
    /// receive that marked it since reads the bar, or the free, and does not
    /// wait, so the free owes the endpoint no end for them.
    pub fn free_barred(&self, index: NonZeroU32, slot: &CapabilitySlot) -> Option<FreedRef>
    {
        self.free_as(index, slot, |_| false)
    }

    /// The free of [`Self::free_found`]; `owes` says of the word the close
    /// found whether a receive may wait that came through the capability.
    fn free_as(
        &self,
        index: NonZeroU32,
        slot: &CapabilitySlot,
        owes: impl FnOnce(HeaderWord) -> bool,
    ) -> Option<FreedRef>
    {
        debug_assert!(
            self.slot(index.get())
                .is_some_and(|at| core::ptr::eq(at, slot)),
            "cspace: freed slot is not the index's"
        );
        let word = slot.word();
        if word.tag() == CapTag::Null
        {
            #[cfg(not(test))]
            crate::kprintln!(warn: "cspace: slot freed twice, index={}", index);
            return None;
        }
        // Uncounted before the slot closes: a receive reads the two in the
        // other order (core/kernel/src/ipc/recv_park/mod.rs § Ordering).
        let released = slot.object().map(|object| {
            // SAFETY: an occupied slot holds a reference on its object, so the
            // object it names is live, of the type its tag names, and its fill
            // counted it.
            let last =
                unsafe { super::object::note_slot_released(word.tag(), word.rights(), object) };
            (object, last)
        });
        // The free bumps the per-slot generation: every outstanding handle to
        // the prior occupant now carries a stale generation and fails
        // lookup_cap (#349).
        let closed = slot.free();
        self.free.push(index, |next| slot.set_next_free(next));
        released.map(|(object, last)| {
            let receives = Receives {
                used: owes(closed),
                last,
            };
            FreedRef::new(object, receives, closed.origin())
        })
    }

    /// Enter the read section of `slot`, a slot of this `CSpace`, for a lookup
    /// of a `generation` handle: the word entered on, or `None` when the
    /// handle names no capability. The caller reads the slot and leaves with
    /// [`SlotHeader::exit`](super::slot_header::SlotHeader::exit); until then
    /// the slot keeps its capability and its reference on the object.
    ///
    /// Takes no lock unless the slot is busy ([`Entry::Locked`]). The caller
    /// has interrupts masked, which bounds the free that waits for its exit,
    /// and does not hold `DERIVATION_LOCK`.
    #[inline]
    pub fn enter_slot(&self, slot: &CapabilitySlot, generation: u32) -> Option<HeaderWord>
    {
        match slot.header().enter_first(generation)
        {
            Some(word) => Some(word),
            None => self.enter_slot_again(slot, generation),
        }
    }

    /// [`Self::enter_slot`] after its first try failed: the other tries, then
    /// the entry under the `CSpace` lock. Out of line and cold, so the first
    /// try stays small enough to inline, and so the caller's masks on the word
    /// returned see none of the tests made here.
    #[cold]
    #[inline(never)]
    fn enter_slot_again(&self, slot: &CapabilitySlot, generation: u32) -> Option<HeaderWord>
    {
        match slot.header().enter(generation)
        {
            Entry::Entered(word) => Some(word),
            Entry::Stale(_) => None,
            Entry::Locked => self.with_lock(|| slot.header().enter_held(generation)),
        }
    }

    /// Run `f` on the header of the slot of the capability `handle` names,
    /// inside the slot's read section, which keeps the capability in the slot;
    /// not at all when it has left the slot. The caller's conditions are
    /// [`Self::enter_slot`]'s.
    pub fn with_header(&self, handle: u64, f: impl FnOnce(&SlotHeader))
    {
        let entered = self.slot(syscall::cap_handle_index(handle)).filter(|slot| {
            self.enter_slot(slot, syscall::cap_handle_gen(handle))
                .is_some()
        });
        if let Some(slot) = entered
        {
            f(slot.header());
            slot.header().exit();
        }
    }

    /// Take a general permit and fill a slot with the given capability and
    /// badge (0 for none); returns the slot index, always non-zero. May take
    /// the `CSpace` lock ([`Self::general_permit`]).
    pub fn insert_cap(
        &self,
        tag: CapTag,
        rights: Rights,
        badge: u64,
        object: NonNull<KernelObjectHeader>,
    ) -> Result<NonZeroU32, CapError>
    {
        Ok(self
            .general_permit()?
            .fill(tag, rights, badge, object, Origin::Own)
            .index)
    }

    /// [`insert_cap`](Self::insert_cap) with the tag derived from the typed
    /// rights argument, so a mint site cannot pair a tag with another type's
    /// rights. Use for static mints; dynamic restamp paths (copy/move/derive)
    /// keep the untyped API.
    pub fn insert_cap_typed<K: super::slot::CapKind>(
        &self,
        rights: super::slot::TypedRights<K>,
        object: NonNull<KernelObjectHeader>,
    ) -> Result<NonZeroU32, CapError>
    {
        self.insert_cap(K::TAG, rights.erase(), 0, object)
    }

    /// The handle of the capability in slot `index`, for the host tests; the
    /// kernel takes it from the fill ([`FilledSlot::handle`]).
    #[cfg(test)]
    pub fn cap_handle(&self, index: NonZeroU32) -> u64
    {
        let generation = self
            .slot(index.get())
            .map_or(0, super::slot::CapabilitySlot::generation);
        syscall::cap_handle_encode(index.get(), generation)
    }

    /// Grow the `CSpace` until at least `min_free` slots are free, the
    /// [`IPC_RECV_RESERVE`] included. A receive calls it before it parks, for
    /// the transfer that will wake it. Takes no lock when so many are free.
    pub fn pre_allocate(&self, min_free: usize) -> Result<(), CapError>
    {
        if self.free_count() >= min_free
        {
            return Ok(());
        }
        self.with_lock(|| {
            while self.free_count() < min_free
            {
                self.grow(0)?;
            }
            Ok(())
        })
    }

    /// Count the slots in use: those that hold a capability, and those an
    /// insert has claimed and not yet filled.
    ///
    /// O(1): derived from `allocated_slots - free_count`.
    pub fn populated_count(&self) -> usize
    {
        // Every free slot is an allocated one. Read first, and with Acquire
        // (`FreeSlots::permits`): a grow between the two reads then counts its
        // slots as used, never the reverse.
        let free = self.free_count();
        self.allocated_slots().saturating_sub(free)
    }

    /// Total usable slots allocated across all pages (excludes slot 0).
    ///
    /// Used by `SYS_CAP_INFO`'s `CAP_INFO_CSPACE_CAPACITY` handler, which
    /// reports the currently-backed capacity: this count plus what the
    /// remaining growth-budget pages would add.
    pub fn allocated_slots(&self) -> usize
    {
        // Slot 0 of the first leaf is not usable; no leaf, no slot.
        self.next_leaf().saturating_mul(L2_SIZE).saturating_sub(1)
    }

    /// Call `f` with each non-null slot's header word and kernel object
    /// pointer. Skips slot 0 (permanently null) and unallocated pages.
    pub fn for_each_object<F>(&self, f: F)
    where
        F: FnMut(HeaderWord, NonNull<KernelObjectHeader>),
    {
        self.for_each_object_by_leaf(|| {}, f);
    }

    /// [`Self::for_each_object`], calling `leaf` before each leaf's slots are
    /// visited, once per leaf below the grow cursor.
    ///
    /// Used by `dealloc_object(CSpaceObj)` to uncount and dec-ref all objects
    /// before the `CSpace` pages are freed, opening an interrupt window from
    /// `leaf` every few leaves, since the leaf count is the owner's to choose.
    pub fn for_each_object_by_leaf<L, F>(&self, mut leaf: L, mut f: F)
    where
        L: FnMut(),
        F: FnMut(HeaderWord, NonNull<KernelObjectHeader>),
    {
        for leaf_idx in 0..self.next_leaf()
        {
            leaf();
            let page = self.leaf_ptr(leaf_idx);
            if page != sentinel_leaf()
            {
                // SAFETY: page is a live leaf of this CSpace (not the
                // sentinel, checked above), which it keeps until it is
                // dropped, and every field of a slot is an atomic.
                let page = unsafe { &*page };
                let start = usize::from(leaf_idx == 0);
                for slot in page.slots.iter().skip(start)
                {
                    let word = slot.word();
                    if word.tag() != CapTag::Null
                        && let Some(obj) = slot.object()
                    {
                        f(word, obj);
                    }
                }
            }
        }
    }
}

// ── Named capability ──────────────────────────────────────────────────────────

/// A capability a handler resolved in the running thread's `CSpace`, by its
/// slot's header and its generation, to ask later whether a receive through it
/// may still wait: a receive asks after it published its receiver
/// (`core/kernel/src/ipc/recv_park/mod.rs` § Ordering). It holds nothing, neither
/// the capability nor its object.
#[derive(Clone, Copy)]
pub struct NamedCap<'a>
{
    header: &'a SlotHeader,
    generation: u32,
}

impl<'a> NamedCap<'a>
{
    /// The capability `handle` names in the slot of `header`, which the caller
    /// resolved it from.
    pub fn new(header: &'a SlotHeader, handle: u64) -> Self
    {
        Self {
            header,
            generation: syscall::cap_handle_gen(handle),
        }
    }

    /// Whether a receive through the capability, which marked its use in the
    /// lookup, may still wait or take a caller: the slot holds the capability,
    /// no free of it has begun, and no call that carries it has ended its
    /// receives since or is ending them
    /// ([`HeaderWord::receivable`]). `SeqCst`
    /// ([`SlotHeader::load_rendezvous`]).
    pub fn receivable(&self) -> bool
    {
        self.header.load_rendezvous().receivable(self.generation)
    }
}

// ── Permits ───────────────────────────────────────────────────────────────────

/// The right to fill one free slot of a `CSpace`: the slot is counted off the
/// free ones, so the fill cannot fail. Dropped unfilled, it gives the slot
/// back.
#[must_use = "a permit dropped unfilled gives its slot back"]
pub struct SlotPermit<'a>
{
    cspace: &'a CSpace,
}

/// What a fill made: the slot, and the generation it was filled at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FilledSlot
{
    /// The slot's index.
    pub index: NonZeroU32,
    /// The slot's generation, read before the fill published the capability.
    /// A sibling can free and refill the slot from then on, so a later read
    /// could return another capability's.
    generation: u32,
}

impl FilledSlot
{
    /// The generation the slot was filled at.
    pub fn generation(self) -> u32
    {
        self.generation
    }

    /// The capability's handle, for userspace (docs/capability-model.md
    /// § Capability Handle Format).
    pub fn handle(self) -> u64
    {
        syscall::cap_handle_encode(self.index.get(), self.generation)
    }
}

impl<'a> SlotPermit<'a>
{
    /// The `CSpace` whose slot this is.
    pub fn cspace(&self) -> &'a CSpace
    {
        self.cspace
    }

    /// Fill a slot with a fresh, unlinked capability from `origin` and badge
    /// (0 for none), counting it on the object's slot counts
    /// ([`note_slot_filled`](super::object::note_slot_filled)).
    ///
    /// The badge is written with the rest of the slot, before the header word
    /// that publishes the capability to lockless lookups
    /// ([`CapabilitySlot::fill`]): a slot's badge never changes while it is
    /// occupied. The count comes before the publication too, so a free that
    /// follows it uncounts what was counted. `object` is the live object, of
    /// the type `tag` names, whose reference the caller hands the slot. Takes
    /// no lock.
    pub fn fill(
        self,
        tag: CapTag,
        rights: Rights,
        badge: u64,
        object: NonNull<KernelObjectHeader>,
        origin: Origin,
    ) -> FilledSlot
    {
        // The slot taken spends the permit: it is not given back.
        let cspace = core::mem::ManuallyDrop::new(self).cspace;
        let (index, slot) = cspace.take_slot();
        // SAFETY: the inserting caller hands this slot a reference on the live
        // object, of the type `tag` names.
        unsafe { super::object::note_slot_filled(tag, rights, object) };
        let generation = slot.fill(tag, rights, badge, object, origin);
        FilledSlot { index, generation }
    }

    /// [`Self::fill`] of a capability the kernel makes, with no badge and the
    /// tag derived from the typed rights, as [`CSpace::insert_cap_typed`].
    pub fn fill_typed<K: super::slot::CapKind>(
        self,
        rights: super::slot::TypedRights<K>,
        object: NonNull<KernelObjectHeader>,
    ) -> FilledSlot
    {
        self.fill(K::TAG, rights.erase(), 0, object, Origin::Own)
    }
}

impl Drop for SlotPermit<'_>
{
    fn drop(&mut self)
    {
        self.cspace.free.give_permits(1);
    }
}

/// The permits of an IPC transfer's inserts, one [`SlotPermit`] at a time.
/// Dropped, it gives back those not taken out.
#[must_use = "permits dropped give their slots back"]
pub struct SlotPermits<'a>
{
    cspace: &'a CSpace,
    left: usize,
}

impl<'a> Iterator for SlotPermits<'a>
{
    type Item = SlotPermit<'a>;

    fn next(&mut self) -> Option<SlotPermit<'a>>
    {
        self.left = self.left.checked_sub(1)?;
        Some(SlotPermit {
            cspace: self.cspace,
        })
    }
}

impl Drop for SlotPermits<'_>
{
    fn drop(&mut self)
    {
        self.cspace.free.give_permits(self.left);
    }
}

impl Drop for CSpace
{
    /// Production `CSpace` is always retype-backed: pages live inside donations
    /// tracked by [`CSpaceKernelObject`] which `dealloc_object(CSpaceObj)`
    /// reclaims wholesale via `retype_free`. Drop is a no-op so we don't
    /// double-free pool pages through the global allocator.
    ///
    /// The host-test stubs allocate `CSpace` directly without wiring a
    /// `kobj`; in that build, Drop reconstructs each leaked `Box` to return
    /// pages to the host heap so unit tests do not leak.
    fn drop(&mut self)
    {
        #[cfg(test)]
        {
            if self.kobj.load(Ordering::Acquire).is_null()
            {
                for entry in &self.direct
                {
                    let p = entry.swap(sentinel_leaf(), Ordering::AcqRel);
                    if p != sentinel_leaf()
                    {
                        // SAFETY: test stub: p came from Box::into_raw via
                        // alloc_zeroed_page's heap branch.
                        unsafe { drop(Box::from_raw(p)) };
                    }
                }
                // Every non-sentinel entry came from Box::into_raw via
                // alloc_zeroed_page's heap branch (the `free_*` contract).
                for entry in &self.indirect
                {
                    // SAFETY: see above.
                    unsafe { free_dir_leaves(entry.swap(sentinel_dir(), Ordering::AcqRel)) };
                }
                for entry in &self.double
                {
                    // SAFETY: see above.
                    unsafe { free_dir_level2(entry.swap(sentinel_dir2(), Ordering::AcqRel)) };
                }
                for entry in &self.triple
                {
                    let dir3 = entry.swap(sentinel_dir3(), Ordering::AcqRel);
                    if dir3 == sentinel_dir3()
                    {
                        continue;
                    }
                    // SAFETY: see above.
                    let entries = unsafe { &(*dir3).entries };
                    for e in entries
                    {
                        // SAFETY: see above.
                        unsafe { free_dir_level2(e.swap(sentinel_dir2(), Ordering::AcqRel)) };
                    }
                    // SAFETY: see above.
                    drop(unsafe { Box::from_raw(dir3) });
                }
            }
        }
    }
}

/// Host-test heap reclaim of a level-1 directory page and its leaves; a
/// sentinel is left alone.
///
/// # Safety
/// `dir` and every non-sentinel entry came from `Box::into_raw` and are
/// owned by the dropping `CSpace`.
#[cfg(test)]
unsafe fn free_dir_leaves(dir: *mut DirLeaves)
{
    if dir == sentinel_dir()
    {
        return;
    }
    // SAFETY: the caller's contract: `dir` came from `Box::into_raw` and is owned by the dropping
    // `CSpace`.
    let entries = unsafe { &(*dir).entries };
    for leaf in entries
    {
        let p = leaf.swap(sentinel_leaf(), Ordering::AcqRel);
        if p != sentinel_leaf()
        {
            // SAFETY: the caller's contract: every non-sentinel entry came from `Box::into_raw`
            // and is owned by the dropping `CSpace`.
            drop(unsafe { Box::from_raw(p) });
        }
    }
    // SAFETY: the caller's contract: `dir` came from `Box::into_raw` and is owned by the dropping
    // `CSpace`; its entries are freed above.
    drop(unsafe { Box::from_raw(dir) });
}

/// Host-test heap reclaim of a level-2 directory page and everything under
/// it; a sentinel is left alone.
///
/// # Safety
/// As [`free_dir_leaves`].
#[cfg(test)]
unsafe fn free_dir_level2(dir: *mut DirLevel2)
{
    if dir == sentinel_dir2()
    {
        return;
    }
    // SAFETY: the caller's contract: `dir` came from `Box::into_raw` and is owned by the dropping
    // `CSpace`.
    let entries = unsafe { &(*dir).entries };
    for e in entries
    {
        // SAFETY: the caller's contract: every non-sentinel entry came from `Box::into_raw` and is
        // owned by the dropping `CSpace`.
        unsafe { free_dir_leaves(e.swap(sentinel_dir(), Ordering::AcqRel)) };
    }
    // SAFETY: the caller's contract: `dir` came from `Box::into_raw` and is owned by the dropping
    // `CSpace`; its entries are freed above.
    drop(unsafe { Box::from_raw(dir) });
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(super) mod tests
{
    use super::*;
    use crate::cap::object::{KernelObjectHeader, MemoryObject, ObjectType};
    use crate::cap::slot::MemRights;
    use core::ptr::NonNull;

    /// Construct a dummy `NonNull`<KernelObjectHeader> backed by a leaked Box
    /// so tests don't need unsafe pointer arithmetic.
    pub(in crate::cap) fn dummy_object() -> NonNull<KernelObjectHeader>
    {
        let obj = Box::new(MemoryObject {
            header: KernelObjectHeader::new(ObjectType::Memory),
            base: 0,
            size: 0x1000,
            available_bytes: core::sync::atomic::AtomicU64::new(0),
            owns_memory: core::sync::atomic::AtomicBool::new(false),
            allocator: crate::cap::retype::RetypeAllocator::new_inline(),
            lock: core::sync::atomic::AtomicU32::new(0),
            slot_count: core::sync::atomic::AtomicU32::new(0),
        });
        let raw = Box::into_raw(obj).cast::<KernelObjectHeader>();
        // SAFETY: Box::into_raw never returns null.
        unsafe { NonNull::new_unchecked(raw) }
    }

    /// Fill one slot as a general insert does.
    fn take(cs: &CSpace) -> Result<NonZeroU32, CapError>
    {
        cs.insert_cap(CapTag::Memory, MemRights::MAP.erase(), 0, dummy_object())
    }

    /// Fill one slot as an IPC transfer does, the reserve included.
    fn take_transfer(cs: &CSpace) -> Result<NonZeroU32, CapError>
    {
        transfer(cs, CapTag::Memory, MemRights::MAP.erase(), dummy_object())
    }

    /// [`take_transfer`] of a given capability.
    fn transfer(
        cs: &CSpace,
        tag: CapTag,
        rights: Rights,
        object: NonNull<KernelObjectHeader>,
    ) -> Result<NonZeroU32, CapError>
    {
        let permit = cs.transfer_permits(1)?.next().unwrap();
        Ok(permit.fill(tag, rights, 0, object, Origin::Own).index)
    }

    #[test]
    fn new_cspace_is_empty()
    {
        let cs = CSpace::new(0);
        assert_eq!(cs.populated_count(), 0);
        assert_eq!(cs.allocated_slots(), 0);
    }

    #[test]
    fn slot_zero_is_null()
    {
        let cs = CSpace::new(0);
        // Force page 0 to be allocated by requesting slot 1.
        let _idx = take(&cs).unwrap();
        // Slot 0 must exist and be null.
        let s = cs.slot(0).expect("slot 0 should exist after grow");
        assert!(s.is_null());
    }

    #[test]
    fn allocate_and_lookup_round_trip()
    {
        let cs = CSpace::new(0);
        let obj = dummy_object();
        let idx = cs
            .insert_cap_typed(MemRights::MAP | MemRights::WRITE, obj)
            .unwrap();
        let slot = cs.slot(idx.get()).unwrap();
        assert_eq!(slot.tag(), CapTag::Memory);
        assert!(slot.rights().contains(MemRights::MAP.erase()));
        assert!(slot.rights().contains(MemRights::WRITE.erase()));
        assert_eq!(slot.object(), Some(obj));
    }

    #[test]
    fn a_live_slot_is_found_by_its_own_handle_alone()
    {
        let cs = CSpace::new(0);
        let object = dummy_object();
        let index = cs.insert_cap_typed(MemRights::MAP, object).unwrap();
        let generation = cs.slot(index.get()).unwrap().generation();
        let handle = |index, generation| syscall::cap_handle_encode(index, generation);
        let find = |handle| cs.live_slot(handle).map(|(i, slot)| (i, slot.object()));
        let own = handle(index.get(), generation);
        assert_eq!(find(own), Some((index, Some(object))));
        assert_eq!(find(handle(index.get(), generation + 1)), None);
        assert_eq!(find(handle(0, 0)), None, "the null slot");
        assert_eq!(
            find(handle(3 * L2_SIZE as u32, generation)),
            None,
            "no page"
        );
        cs.free_slot(index.get());
        assert_eq!(find(own), None, "a freed slot");
        assert_eq!(
            find(handle(index.get(), generation + 1)),
            None,
            "an empty slot has no capability of its next generation"
        );
    }

    #[test]
    fn growth_across_l2_boundary()
    {
        // Allocate L2_SIZE - 1 slots (page 0 has 55 usable slots after skipping 0).
        let cs = CSpace::new(0);
        let mut indices = Vec::new();
        for _ in 0..(L2_SIZE - 1)
        {
            indices.push(take(&cs).unwrap());
        }
        // Next allocation must cross into page 1.
        let idx = take(&cs).unwrap();
        assert!(
            idx.get() as usize >= L2_SIZE,
            "expected index in page 1 or beyond"
        );
        assert!(!indices.contains(&idx));
    }

    #[test]
    fn free_and_reallocate()
    {
        let cs = CSpace::new(0);
        let idx1 = take(&cs).unwrap();
        cs.free_slot(idx1.get());
        // After freeing, the next allocate should return the same index.
        let idx2 = take(&cs).unwrap();
        assert_eq!(idx1, idx2, "freed slot should be reused");
    }

    #[test]
    fn pool_exhaustion_is_distinct()
    {
        // A retype-backed CSpace (non-null kobj) with no pool page left
        // fails grow with PoolExhausted, not the structural OutOfSlots.
        // The test-mode grow path returns before dereferencing the kobj
        // pointer, so a dangling marker stands in for a real wrapper.
        let cs = CSpace::new(0);
        cs.set_kobj(NonNull::dangling().as_ptr());
        let err = take(&cs).unwrap_err();
        assert_eq!(err, CapError::PoolExhausted);
    }

    #[test]
    fn write_execute_cap_allowed()
    {
        let cs = CSpace::new(0);
        let obj = dummy_object();
        let slot = cs
            .insert_cap_typed(MemRights::WRITE | MemRights::EXECUTE, obj)
            .expect("WRITE|EXECUTE cap should be allowed at cap level");
        let s = cs.slot(slot.get()).unwrap();
        assert!(
            s.rights()
                .contains((MemRights::WRITE | MemRights::EXECUTE).erase())
        );
    }

    #[test]
    fn pre_allocate_succeeds()
    {
        let cs = CSpace::new(0);
        cs.pre_allocate(10).unwrap();
        assert!(cs.free_count() >= 10);
    }

    #[test]
    fn populated_count_tracks_inserts()
    {
        let cs = CSpace::new(0);
        assert_eq!(cs.populated_count(), 0);
        let obj = dummy_object();
        cs.insert_cap_typed(MemRights::MAP, obj).unwrap();
        assert_eq!(cs.populated_count(), 1);
    }

    #[test]
    fn a_recycled_slot_is_reused_before_an_unused_one()
    {
        // Allocate 3 slots; free the first; verify next alloc reuses it rather
        // than consuming a brand-new slot beyond the current high-water mark.
        let cs = CSpace::new(0);
        let s1 = take(&cs).unwrap();
        let s2 = take(&cs).unwrap();
        let s3 = take(&cs).unwrap();

        cs.free_slot(s1.get());

        // Must return s1 (recycled), not a fresh slot past s3.
        let s4 = take(&cs).unwrap();
        assert_eq!(
            s4, s1,
            "a recycled slot must be reused before an unused one"
        );
        assert_ne!(
            s4.get(),
            s3.get() + 1,
            "an unused slot was taken with a recycled one free"
        );
        let _ = (s2, s3);
    }

    #[test]
    fn populated_count_accurate_after_repeated_inserts()
    {
        // populated_count must increment by exactly 1 for each successful insert.
        let cs = CSpace::new(0);
        let obj = dummy_object();

        for expected in 1..=5usize
        {
            cs.insert_cap_typed(MemRights::MAP, obj).unwrap();
            assert_eq!(
                cs.populated_count(),
                expected,
                "populated_count should be {expected} after {expected} inserts"
            );
        }
    }

    #[test]
    fn memory_slot_count_follows_every_fill_and_free()
    {
        // Every insert path fills through one helper that counts the slots
        // naming a Memory object, and a free uncounts it, so a split can tell
        // whether another slot shares the object; a refused insert counts
        // nothing.
        let count = |obj: NonNull<KernelObjectHeader>| {
            // SAFETY: dummy_object leaks a live MemoryObject with the header
            // at offset 0.
            unsafe {
                (*obj.as_ptr().cast::<MemoryObject>())
                    .slot_count
                    .load(Ordering::Relaxed)
            }
        };
        let cs = CSpace::new(0);
        let obj = dummy_object();
        let a = cs
            .insert_cap(CapTag::Memory, MemRights::MAP.erase(), 0, obj)
            .unwrap();
        let b = cs
            .insert_cap(CapTag::Memory, MemRights::MAP.erase(), 0, obj)
            .unwrap();
        let c = transfer(&cs, CapTag::Memory, MemRights::MAP.erase(), obj).unwrap();
        assert_eq!(
            poolless_cspace().insert_cap(CapTag::Memory, MemRights::MAP.erase(), 0, obj),
            Err(CapError::PoolExhausted)
        );
        assert_eq!(count(obj), 3);
        cs.free_slot(a.get());
        cs.free_slot(b.get());
        assert_eq!(count(obj), 1);
        cs.free_slot(b.get());
        assert_eq!(count(obj), 1, "a double free must not uncount");
        cs.free_slot(c.get());
        assert_eq!(count(obj), 0);
    }

    #[test]
    fn endpoint_receivers_follow_every_fill_and_free_with_receive()
    {
        // The slots that name an endpoint with the Receive right are counted
        // on every fill path and uncounted on a free, so a call can tell that
        // no thread can receive again; a slot without the right, a refused
        // insert, and a double free count nothing. The free of the last one
        // owes the endpoint the end of its receives, or its callers would wait
        // for good.
        use crate::cap::object::EndpointObject;
        use crate::cap::slot::EpRights;
        use crate::ipc::endpoint::EndpointState;
        let state = Box::into_raw(Box::new(EndpointState::new()));
        let obj = Box::into_raw(Box::new(EndpointObject {
            header: KernelObjectHeader::new(ObjectType::Endpoint),
            state,
            deferred_next: core::ptr::null_mut(),
        }));
        // SAFETY: Box::into_raw never returns null.
        let obj = unsafe { NonNull::new_unchecked(obj.cast::<KernelObjectHeader>()) };
        // SAFETY: the state is leaked, so live for the test.
        let count = || unsafe { (*state).receivers.load(Ordering::Relaxed) };
        let recv = EpRights::RECEIVE.erase();
        let send = EpRights::SEND.erase();
        let all = send | recv | EpRights::GRANT.erase();
        let cs = CSpace::new(0);
        let a = cs.insert_cap(CapTag::Endpoint, all, 0, obj).unwrap();
        let b = cs.insert_cap(CapTag::Endpoint, recv, 0, obj).unwrap();
        let c = transfer(&cs, CapTag::Endpoint, recv, obj).unwrap();
        let s = cs.insert_cap(CapTag::Endpoint, send, 0, obj).unwrap();
        assert_eq!(
            poolless_cspace().insert_cap(CapTag::Endpoint, recv, 0, obj),
            Err(CapError::PoolExhausted)
        );
        assert_eq!(count(), 3, "the Send-only slot is not counted");
        // SAFETY: the state is leaked, so live for the test.
        assert!(unsafe { (*state).has_receiver() });
        assert_eq!(
            cs.free_slot(s.get()),
            Some(FreedRef::new(obj, Receives::default(), Origin::Own))
        );
        assert_eq!(count(), 3, "freeing the Send-only slot uncounts nothing");
        for slot in [a, b]
        {
            assert_eq!(
                cs.free_slot(slot.get()),
                Some(FreedRef::new(obj, Receives::default(), Origin::Own))
            );
        }
        assert_eq!(count(), 1);
        assert_eq!(cs.free_slot(b.get()), None);
        assert_eq!(count(), 1, "a double free must not uncount");
        assert_eq!(
            cs.free_slot(c.get()),
            Some(FreedRef::new(
                obj,
                Receives {
                    used: false,
                    last: true
                },
                Origin::Own
            ))
        );
        assert_eq!(count(), 0);
        // The Receive bit's value is another right on another type.
        let other = cs
            .insert_cap(CapTag::Notification, recv, 0, NonNull::dangling())
            .unwrap();
        assert_eq!(
            cs.free_slot(other.get()),
            Some(FreedRef::new(
                NonNull::dangling(),
                Receives::default(),
                Origin::Own
            ))
        );
        // SAFETY: the state is leaked, so live for the test.
        assert!(!unsafe { (*state).has_receiver() });
    }

    // Defects guarded: a free that leaves a receive waiting that came through
    // the freed capability, one that a call is still ending included; and a
    // free that ends the receives of an endpoint none came through this
    // capability of, which a server would pay for a capability it was sent.
    #[test]
    fn a_free_ends_the_receives_it_owes_and_no_others()
    {
        use crate::cap::object::EndpointObject;
        use crate::cap::slot::EpRights;
        let obj = NonNull::from(Box::leak(Box::new(EndpointObject {
            header: KernelObjectHeader::new(ObjectType::Endpoint),
            state: Box::into_raw(Box::new(crate::ipc::endpoint::EndpointState::new())),
            deferred_next: core::ptr::null_mut(),
        })))
        .cast();
        let cs = CSpace::new(0);
        let insert = || {
            let index = cs
                .insert_cap(CapTag::Endpoint, EpRights::RECEIVE.erase(), 0, obj)
                .unwrap();
            (index, cs.cap_handle(index))
        };
        let (_kept, _) = insert();
        let ends = |index: NonZeroU32| cs.free_slot(index.get()).unwrap().ends_receives();

        assert!(!ends(insert().0), "no receive came through it");
        let (used, handle) = insert();
        cs.with_header(handle, SlotHeader::mark_used);
        assert!(ends(used));
        let (barred, handle) = insert();
        cs.with_header(handle, SlotHeader::mark_used);
        cs.with_header(handle, |header| {
            header.bar();
        });
        assert!(
            ends(barred),
            "the call that barred it may still be ending them"
        );
        let (ended, handle) = insert();
        cs.with_header(handle, SlotHeader::mark_used);
        cs.with_header(handle, SlotHeader::end_use);
        assert!(!ends(ended), "its call ended them");
        // A call's transfer frees the slot it barred, whatever marked it since.
        let (moved, handle) = insert();
        cs.with_header(handle, |header| {
            header.bar();
        });
        cs.with_header(handle, SlotHeader::mark_used);
        let slot = cs.slot(moved.get()).unwrap();
        assert!(!cs.free_barred(moved, slot).unwrap().ends_receives());
        let mut ran = false;
        cs.with_header(handle, |_| ran = true);
        assert!(!ran, "a stale handle reaches no header");
    }

    #[test]
    fn for_each_object_yields_each_slot_tag_and_rights()
    {
        // A dying CSpace's release uncounts each slot from the tag and rights
        // this walk passes, so they must be the slot's own.
        use crate::cap::slot::EpRights;
        let cs = CSpace::new(0);
        let obj = dummy_object();
        cs.insert_cap(CapTag::Memory, MemRights::MAP.erase(), 0, obj)
            .unwrap();
        cs.insert_cap(CapTag::Endpoint, EpRights::SEND.erase(), 0, obj)
            .unwrap();
        let mut seen = Vec::new();
        cs.for_each_object(|word, o| {
            assert_eq!(o, obj);
            seen.push((word.tag(), word.rights()));
        });
        assert_eq!(
            seen,
            [
                (CapTag::Memory, MemRights::MAP.erase()),
                (CapTag::Endpoint, EpRights::SEND.erase())
            ]
        );
    }

    // The defect caught: a release pass whose leaf hook, where its interrupt
    // windows open, skips a leaf or runs after the slots it should precede,
    // so a pass over many leaves visits them with no window between.
    #[test]
    fn for_each_object_by_leaf_runs_the_hook_before_each_leaf()
    {
        use core::cell::Cell;
        let cs = CSpace::new(0);
        let obj = dummy_object();
        // One cap in each of the first three leaves: an insert into a CSpace
        // with no free slot grows a leaf, and the leaf's other slots are taken
        // but left empty.
        for _ in 0..3
        {
            transfer(&cs, CapTag::Memory, MemRights::MAP.erase(), obj).unwrap();
            while cs.free.take_permits(1, 0)
            {
                let _empty = cs.take_slot();
            }
        }
        let leaves = Cell::new(0usize);
        let mut seen_in_leaf = Vec::new();
        cs.for_each_object_by_leaf(
            || leaves.set(leaves.get() + 1),
            |_, _| seen_in_leaf.push(leaves.get()),
        );
        assert_eq!(leaves.get(), cs.next_leaf());
        // Each cap is passed after its own leaf's hook and before the next's.
        assert_eq!(seen_in_leaf, [1, 2, 3]);
    }

    #[test]
    fn structural_ceiling_returns_out_of_slots()
    {
        // Filling all 4.29G slots is not host-viable (~290 GiB of pages);
        // force the grow cursor to the ceiling instead — with an empty free
        // list, the next allocation's grow must fail with the structural
        // OutOfSlots, not PoolExhausted.
        let cs = CSpace::new(0);
        cs.next_leaf.store(MAX_LEAVES as u32, Ordering::Relaxed);
        let err = take(&cs).unwrap_err();
        assert_eq!(err, CapError::OutOfSlots);
    }

    #[test]
    fn growth_crosses_direct_indirect_boundary()
    {
        // Exhaust the direct region (128 leaves x 56 slots, minus reserved
        // slot 0), then verify the next allocation materialises the first
        // indirect leaf — directory page included — and that slots on both
        // sides of the boundary round-trip.
        let cs = CSpace::new(0);
        let direct_slots = L1_DIRECT * L2_SIZE - 1;
        let mut last_direct = 0u32;
        for i in 0..direct_slots
        {
            // Transfer allocations take every free slot, the reserve
            // included, so the direct region fills exactly.
            let idx = take_transfer(&cs)
                .unwrap_or_else(|e| panic!("direct-region allocation {i} failed: {e:?}"));
            last_direct = idx.get();
        }
        assert!(
            (last_direct as usize) < L1_DIRECT * L2_SIZE,
            "direct region overflowed early"
        );
        assert_eq!(cs.next_leaf(), L1_DIRECT);

        // Crossing allocation: leaf 128, the first indirect leaf.
        let obj = dummy_object();
        let idx = cs
            .insert_cap_typed(MemRights::MAP, obj)
            .expect("first indirect-region insert failed");
        assert!(
            idx.get() as usize >= L1_DIRECT * L2_SIZE,
            "expected an index in the indirect region"
        );
        let slot = cs.slot(idx.get()).expect("indirect slot unmapped");
        assert_eq!(slot.tag(), CapTag::Memory);
        assert_eq!(slot.object(), Some(obj));

        // A direct-region slot still resolves after the boundary crossing.
        assert!(cs.slot(1).is_some(), "direct-region slot lost");
        assert_eq!(cs.populated_count(), direct_slots + 1);
    }

    #[test]
    fn a_slot_freed_twice_is_refused_the_second_time()
    {
        let cs = CSpace::new(0);
        let a = take(&cs).unwrap();
        let b = take(&cs).unwrap();
        let c = take(&cs).unwrap();

        // Build a multi-entry stack: a over b over c.
        cs.free_slot(c.get());
        cs.free_slot(b.get());
        cs.free_slot(a.get());

        let free_before = cs.free_count();
        // Free a slot below the top of the stack again: pushed twice, it would
        // cycle the stack.
        cs.free_slot(b.get());
        assert_eq!(cs.free_count(), free_before, "a double free was accepted");

        // Take every free slot: each index once, the recycled ones first, top
        // to bottom.
        let taken: Vec<_> = (0..free_before)
            .map(|_| take_transfer(&cs).expect("a free slot is missing"))
            .collect();
        assert_eq!(taken[..3], [a, b, c]);
        let mut distinct = taken.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), taken.len(), "an index was handed out twice");
        assert_eq!(cs.next_leaf(), 1, "the free slots ran out early");
    }

    // Defect guarded: an insert, a free or a receive's check that waits for
    // the CSpace lock, whose queue then holds up DERIVATION_LOCK and every CPU
    // that wants it (#2633).
    #[test]
    fn slots_are_taken_and_given_back_without_the_cspace_lock()
    {
        let cs = CSpace::new(0);
        let kept = take(&cs).unwrap();
        // SAFETY: the flags are passed to the unlock_raw below.
        let saved = unsafe { cs.lock.lock_raw() };
        for _ in 0..3
        {
            let index = take(&cs).unwrap();
            let slot = cs.slot(index.get()).unwrap();
            assert!(cs.enter_slot(slot, slot.generation()).is_some());
            slot.header().exit();
            cs.free_slot(index.get());
        }
        assert_eq!(cs.pre_allocate(IPC_RECV_RESERVE), Ok(()));
        let mut permits = cs.try_transfer_permits(2).unwrap();
        permits.next().unwrap().fill(
            CapTag::Memory,
            MemRights::MAP.erase(),
            0,
            dummy_object(),
            Origin::Own,
        );
        drop(permits);
        cs.free_slot(kept.get());
        // SAFETY: paired with the lock_raw above.
        unsafe { cs.lock.unlock_raw(saved) };
        assert_eq!(cs.populated_count(), 1);
    }

    // Defect guarded: a permit lost on a refusal between its take and its
    // fill, which would shrink the CSpace for good.
    #[test]
    fn a_permit_dropped_unfilled_gives_its_slot_back()
    {
        let cs = one_leaf_cspace();
        let free = |cs: &CSpace| cs.free_count();
        drop(cs.general_permit().unwrap());
        let all = L2_SIZE - 1;
        assert_eq!(free(&cs), all);
        let mut permits = cs.transfer_permits(IPC_RECV_RESERVE).unwrap();
        assert_eq!(free(&cs), all - IPC_RECV_RESERVE);
        let one = permits.next().unwrap();
        drop(permits);
        assert_eq!(free(&cs), all - 1);
        drop(one);
        assert_eq!(free(&cs), all);
        assert_eq!(cs.populated_count(), 0);
    }

    // Defect guarded: a transfer that grows and then competes for the slots it
    // added, and so can lose them to its receiver's siblings without end.
    #[test]
    fn a_transfer_short_of_slots_takes_its_permits_from_the_leaf_it_adds()
    {
        let cs = CSpace::new(0);
        cs.set_test_page_budget(2);
        while cs.free_count() != 1
        {
            take_transfer(&cs).unwrap();
        }
        assert!(cs.try_transfer_permits(2).is_none());
        assert_eq!(cs.free_count(), 1, "a refused take changes nothing");
        let permits = cs.transfer_permits(2).unwrap();
        assert_eq!(cs.next_leaf(), 2, "one grow");
        assert_eq!(cs.free_count(), 1 + L2_SIZE - 2);
        drop(permits);
        assert_eq!(cs.free_count(), 1 + L2_SIZE);
    }

    // Defect guarded: two CPUs handed one slot, a slot lost, or a handle that
    // names another CPU's capability, when CPUs insert, grow and free at once.
    #[test]
    fn threads_fill_and_free_distinct_slots_at_once()
    {
        let cs = CSpace::new(0);
        std::thread::scope(|s| {
            for _ in 0..4
            {
                s.spawn(|| {
                    let object = dummy_object();
                    for round in 0..200
                    {
                        let filled: Vec<_> = (0..round)
                            .map(|_| {
                                cs.general_permit().unwrap().fill(
                                    CapTag::Memory,
                                    MemRights::MAP.erase(),
                                    0,
                                    object,
                                    Origin::Own,
                                )
                            })
                            .collect();
                        for f in filled
                        {
                            let slot = cs.slot(f.index.get()).unwrap();
                            assert_eq!(slot.object(), Some(object));
                            assert_eq!(slot.generation(), f.generation);
                            cs.free_slot(f.index.get());
                        }
                    }
                });
            }
        });
        assert_eq!(cs.populated_count(), 0);
    }

    /// A `CSpace` with no slot and no pool page to grow with.
    fn poolless_cspace() -> CSpace
    {
        let cs = CSpace::new(0);
        cs.set_test_page_budget(0);
        cs
    }

    /// A one-leaf `CSpace` whose pool is spent: `L2_SIZE - 1` usable slots.
    fn one_leaf_cspace() -> CSpace
    {
        let cs = CSpace::new(0);
        cs.set_test_page_budget(1);
        cs
    }

    #[test]
    fn general_allocations_stop_at_the_ipc_reserve()
    {
        let cs = one_leaf_cspace();
        let general = L2_SIZE - 1 - IPC_RECV_RESERVE;
        for i in 0..general
        {
            take(&cs).unwrap_or_else(|e| panic!("general allocation {i} failed: {e:?}"));
        }
        assert_eq!(take(&cs), Err(CapError::PoolExhausted));
        assert_eq!(cs.free_count(), IPC_RECV_RESERVE);
    }

    #[test]
    fn transfer_allocations_take_the_reserve_then_fail()
    {
        let cs = one_leaf_cspace();
        while take(&cs).is_ok()
        {}
        // A receive's pre-allocation is met without growth.
        assert_eq!(cs.pre_allocate(IPC_RECV_RESERVE), Ok(()));
        for i in 0..IPC_RECV_RESERVE
        {
            take_transfer(&cs).unwrap_or_else(|e| panic!("reserved allocation {i} failed: {e:?}"));
        }
        assert_eq!(take_transfer(&cs), Err(CapError::PoolExhausted));
        assert_eq!(cs.pre_allocate(1), Err(CapError::PoolExhausted));
    }

    #[test]
    fn freeing_a_slot_reopens_general_allocation()
    {
        let cs = one_leaf_cspace();
        let mut last = None;
        while let Ok(idx) = take(&cs)
        {
            last = Some(idx);
        }
        let freed = last.expect("at least one general allocation");
        cs.free_slot(freed.get());
        assert_eq!(take(&cs), Ok(freed));
    }

    #[test]
    fn transfer_insert_fills_a_reserved_slot()
    {
        let cs = one_leaf_cspace();
        let obj = dummy_object();
        while take(&cs).is_ok()
        {}
        let idx = transfer(&cs, CapTag::Memory, MemRights::MAP.erase(), obj)
            .expect("transfer insert into the reserve");
        let slot = cs.slot(idx.get()).unwrap();
        assert_eq!(slot.tag(), CapTag::Memory);
        assert_eq!(slot.object(), Some(obj));
        assert_eq!(cs.free_count(), IPC_RECV_RESERVE - 1);
    }

    #[test]
    fn general_allocations_stay_ascending_across_a_grow()
    {
        // The reserve makes a general insert grow while slots are still free;
        // those slots must still be handed out before the new leaf's, so a
        // run of inserts gets consecutive indices across the leaf boundary.
        let cs = CSpace::new(0);
        let mut last = take(&cs).unwrap().get();
        for _ in 0..3 * L2_SIZE
        {
            let idx = take(&cs).unwrap().get();
            assert_eq!(idx, last + 1, "allocation skipped or reordered an index");
            last = idx;
        }
    }

    /// Every byte of the sentinel leaf is zero (every slot `Null`) and every
    /// sentinel-directory entry names the sentinel leaf.
    fn assert_sentinels_pristine()
    {
        // SAFETY: SENTINEL_LEAF is a live static of `size_of::<CSpacePage>()`
        // bytes, read as bytes only.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const SENTINEL_LEAF).cast::<u8>(),
                core::mem::size_of::<CSpacePage>(),
            )
        };
        assert!(bytes.iter().all(|&b| b == 0), "sentinel leaf written");
        assert!(
            SENTINEL_DIR
                .entries
                .iter()
                .all(|e| e.load(Ordering::Relaxed) == sentinel_leaf()),
            "sentinel directory written"
        );
        assert!(
            SENTINEL_DIR2
                .entries
                .iter()
                .all(|e| e.load(Ordering::Relaxed) == sentinel_dir()),
            "level-2 sentinel directory written"
        );
        assert!(
            SENTINEL_DIR3
                .entries
                .iter()
                .all(|e| e.load(Ordering::Relaxed) == sentinel_dir2()),
            "level-3 sentinel directory written"
        );
    }

    #[test]
    fn unallocated_and_out_of_range_indices_resolve_nothing()
    {
        let cs = CSpace::new(0);
        let probes = [
            0u32,
            1,
            (L1_DIRECT * L2_SIZE - 1) as u32,
            (L1_DIRECT * L2_SIZE) as u32,
            (MAX_SLOTS_STRUCTURAL - 1) as u32,
            MAX_SLOTS_STRUCTURAL as u32,
            u32::MAX,
        ];
        for &i in &probes
        {
            assert!(cs.slot(i).is_none(), "fresh CSpace resolved index {i}");
            assert!(
                cs.slot(i).is_none(),
                "fresh CSpace resolved index {i} mutably"
            );
        }
        take(&cs).unwrap();
        assert!(cs.slot(0).is_some_and(CapabilitySlot::is_null));
        for &i in &probes[2..]
        {
            assert!(cs.slot(i).is_none(), "one-leaf CSpace resolved index {i}");
            assert!(
                cs.slot(i).is_none(),
                "one-leaf CSpace resolved index {i} mutably"
            );
        }
        assert_sentinels_pristine();
    }

    #[test]
    fn unallocated_leaf_under_a_live_directory_resolves_nothing()
    {
        // Grow one leaf into the indirect region: its directory page is live,
        // and every other entry of that directory names the sentinel leaf.
        let cs = CSpace::new(0);
        while cs.next_leaf() <= L1_DIRECT
        {
            cs.grow(0).unwrap();
        }
        let first_indirect = (L1_DIRECT * L2_SIZE) as u32;
        assert!(cs.slot(first_indirect).is_some());
        let next_leaf = ((L1_DIRECT + 1) * L2_SIZE) as u32;
        let last_in_dir = ((L1_DIRECT + DIR_FANOUT) * L2_SIZE - 1) as u32;
        let next_dir = ((L1_DIRECT + DIR_FANOUT) * L2_SIZE) as u32;
        for i in [next_leaf, last_in_dir, next_dir]
        {
            assert!(cs.slot(i).is_none(), "unallocated index {i} resolved");
            assert!(
                cs.slot(i).is_none(),
                "unallocated index {i} resolved mutably"
            );
        }
        assert_sentinels_pristine();
        drop(cs);
        assert_sentinels_pristine();
    }

    #[test]
    fn leaf_ptr_falls_back_to_the_sentinel()
    {
        let cs = CSpace::new(0);
        take(&cs).unwrap();
        assert_ne!(cs.leaf_ptr(0), sentinel_leaf());
        for leaf in [
            1,
            L1_DIRECT,
            DOUBLE_BASE - 1,
            DOUBLE_BASE,
            TRIPLE_BASE - 1,
            TRIPLE_BASE,
            MAX_LEAVES - 1,
            MAX_LEAVES,
            MAX_LEAVES + 1,
            GEOMETRY_LEAVES,
            usize::MAX,
        ]
        {
            assert_eq!(cs.leaf_ptr(leaf), sentinel_leaf(), "leaf {leaf}");
        }
    }

    /// A `CSpace` whose grow cursor stands at `leaf`, as if every leaf below
    /// it existed, with `budget` pool pages.
    fn cspace_from_leaf(leaf: usize, budget: usize) -> CSpace
    {
        let cs = CSpace::new(0);
        cs.next_leaf.store(leaf as u32, Ordering::Relaxed);
        cs.free.set_unused((leaf * L2_SIZE).max(1) as u32);
        cs.set_test_page_budget(budget);
        cs
    }

    // Defect guarded: a region crossing that buys a directory page twice, or
    // leaves out a level, so the leaf hangs off a sentinel.
    #[test]
    fn a_grow_buys_the_directory_pages_its_leaf_lacks()
    {
        let cases: [(usize, [usize; 2]); 7] = [
            // The direct region has no directory page.
            (0, [1, 1]),
            // The indirect region: its page, then a leaf under it.
            (INDIRECT_BASE, [2, 1]),
            // Across a level-1 page boundary.
            (INDIRECT_BASE + DIR_FANOUT - 1, [2, 2]),
            // Into the double region: its level-2 and level-1 pages.
            (DOUBLE_BASE - 1, [2, 3]),
            // Across a level-1 page boundary under one level-2 page.
            (DOUBLE_BASE + DIR_FANOUT - 1, [3, 2]),
            // Into the triple region: all three of its levels.
            (TRIPLE_BASE - 1, [3, 4]),
            // The last two leaves under the ceiling.
            (MAX_LEAVES - 2, [4, 1]),
        ];
        for (leaf, expected) in cases
        {
            let budget = 16;
            let cs = cspace_from_leaf(leaf, budget);
            let mut left = budget;
            for pages in expected
            {
                assert_eq!(cs.grow(0), Ok(()));
                let now = cs.test_page_budget.load(Ordering::Relaxed);
                assert_eq!(left - now, pages, "growing from leaf {leaf}");
                left = now;
            }
        }
    }

    #[test]
    fn deep_region_slots_round_trip_and_lookups_stay_in_their_leaf()
    {
        let obj = dummy_object();
        for base in [DOUBLE_BASE, TRIPLE_BASE, MAX_LEAVES - 1]
        {
            let cs = cspace_from_leaf(base, 16);
            // The leaves below `base` count as allocated.
            let below = cs.populated_count();
            let first = (base * L2_SIZE) as u32;
            let index = cs
                .insert_cap(CapTag::Memory, MemRights::MAP.erase(), 0, obj)
                .unwrap_or_else(|e| panic!("insert at leaf {base} failed: {e:?}"));
            assert_eq!(index.get(), first);
            assert_eq!(cs.slot(first).and_then(CapabilitySlot::object), Some(obj));
            assert!(
                cs.slot(first - 1).is_none(),
                "the leaf below {base} resolved"
            );
            assert!(
                cs.slot(((base + 1) * L2_SIZE) as u32).is_none(),
                "the leaf above {base} resolved"
            );
            assert_eq!(cs.populated_count(), below + 1);
        }
        assert_sentinels_pristine();
    }

    #[test]
    fn the_ceiling_is_the_last_whole_leaf_of_the_index_field()
    {
        let cs = cspace_from_leaf(MAX_LEAVES - 1, 16);
        // The last leaf's slots end at the last index; past them the directory
        // is structurally full, with pool pages left.
        let mut last = 0;
        while let Ok(index) = take_transfer(&cs)
        {
            last = index.get();
        }
        assert_eq!(last, (MAX_SLOTS_STRUCTURAL - 1) as u32);
        assert!(cs.slot(last).is_some());
        assert_eq!(take_transfer(&cs), Err(CapError::OutOfSlots));
        for past in [MAX_SLOTS_STRUCTURAL as u32, u32::MAX]
        {
            assert!(
                cs.slot(past).is_none(),
                "index {past} past the ceiling resolved"
            );
        }
    }

    #[test]
    fn deep_directory_pages_survive_a_failed_leaf_and_are_not_recharged()
    {
        // At the first triple-region leaf a grow buys three directory pages
        // and the leaf. With only the three, the leaf fails; the pages stay
        // published, so one more page completes the grow.
        let cs = cspace_from_leaf(TRIPLE_BASE, 3);
        let index = (TRIPLE_BASE * L2_SIZE) as u32;
        assert_eq!(cs.grow(0), Err(CapError::PoolExhausted));
        assert!(cs.slot(index).is_none());
        cs.set_test_page_budget(1);
        assert_eq!(cs.grow(0), Ok(()));
        assert!(cs.slot(index).is_some());
    }
}
