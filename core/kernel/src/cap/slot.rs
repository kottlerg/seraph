// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/slot.rs

//! Capability slot foundation types.
//!
//! [`CapabilitySlot`] is the fixed-size record stored in `CSpace` pages.
//! The layout is `#[repr(C)]` and exactly 72 bytes.
//!
//! ## Intrusive free list
//!
//! When a slot is free (`tag == Null`), the `deriv_parent` field is repurposed
//! to store the next-free index and `deriv_first_child` the previous-free
//! index (the doubly-linked list makes arbitrary unlinks O(1)). Call
//! [`CapabilitySlot::free`] or [`CapabilitySlot::set_free`] /
//! [`CapabilitySlot::next_free`] and
//! [`CapabilitySlot::set_prev_free_link`] / [`CapabilitySlot::prev_free`]
//! to encode/decode; do not read the fields directly on a free slot. The
//! encoded `SlotId` carries the free-list sentinel epoch `0` (see
//! core/kernel/docs/capability-internals.md § Free Slot Tracking).
//!
//! ## Size derivation
//!
//! `SlotId` is 12 bytes: `(cspace_id: u32, epoch: u32, index: NonZeroU32)`.
//! `Option<SlotId>` is 12 bytes because `SlotId.index` is [`NonZeroU32`],
//! which provides a niche enabling the Option discriminant to be stored in
//! the zero value — no extra bytes needed. Verified by the size tests below.

use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use super::object::KernelObjectHeader;
use super::slot_header::{HeaderWord, SlotHeader};

// ── Identifiers ───────────────────────────────────────────────────────────────

/// Unique identifier for a capability space.
pub type CSpaceId = u32;

/// A reference to a specific capability slot by `CSpace` ID, generation
/// epoch, and index.
///
/// `index` is [`NonZeroU32`] because slot 0 is permanently null and is never
/// a valid derivation target. This gives `Option<SlotId>` the same 12-byte
/// size as `SlotId` itself via niche optimization.
///
/// `epoch` is the `CSpace` registry epoch current when this `SlotId` was
/// stamped. `lookup_cspace` compares it to the registry's current epoch and
/// fails on mismatch, so a stale `SlotId` referring to a freed `CSpace`
/// cannot mis-target a recycled id (see
/// core/kernel/docs/capability-internals.md § Representation).
///
/// Epoch `0` is the free-list sentinel, carried by the intrusive
/// next-free and previous-free encodings in a `CapTag::Null` slot (see
/// core/kernel/docs/capability-internals.md § Free Slot Tracking).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotId
{
    /// The `CSpace` this slot belongs to.
    pub cspace_id: CSpaceId,
    /// Registry generation counter stamped at construction. Compared by
    /// `lookup_cspace`.
    pub epoch: u32,
    /// Slot index within that `CSpace`. Never zero.
    pub index: NonZeroU32,
}

impl SlotId
{
    /// Construct a `SlotId` with epoch `0`, the free-list sentinel.
    ///
    /// No registry entry carries epoch `0`, so `lookup_cspace` never resolves
    /// a `SlotId` built this way. Derivation-link sites use [`Self::current`]
    /// or [`Self::with_epoch`] with `cap::registry_epoch`.
    ///
    /// Callers holding a raw `u32` must first convert via [`NonZeroU32::new`]
    /// and route the `None` case through their subsystem's error channel
    /// (e.g. `SyscallError::InvalidCapability`), so that user-controlled
    /// zero indices become graceful errors rather than kernel panics.
    pub fn new(cspace_id: CSpaceId, index: NonZeroU32) -> Self
    {
        Self {
            cspace_id,
            epoch: 0,
            index,
        }
    }

    /// Construct a `SlotId` with an explicit epoch.
    pub fn with_epoch(cspace_id: CSpaceId, epoch: u32, index: NonZeroU32) -> Self
    {
        Self {
            cspace_id,
            epoch,
            index,
        }
    }

    /// Construct a `SlotId` by snapshotting the registry's current epoch
    /// for `cspace_id`.
    ///
    /// The natural form for derivation-tree write sites: the link is being
    /// stamped now, so the current registry epoch is the correct value.
    /// Callers must hold a proof that the cspace is currently live (e.g.
    /// they just resolved a slot in it, or it is the caller's own cspace).
    /// If the registry has already retired this id, `registry_epoch`
    /// returns the epoch `free_cspace_id` redrew, and the `SlotId` stamps with
    /// that, but the caller's proof-of-life should make that case impossible.
    pub fn current(cspace_id: CSpaceId, index: NonZeroU32) -> Self
    {
        Self::with_epoch(cspace_id, crate::cap::registry_epoch(cspace_id), index)
    }
}

// ── Capability tag ────────────────────────────────────────────────────────────

/// Discriminant identifying the type of kernel object a capability refers to.
///
/// `Null` means the slot is empty. All other variants correspond to a specific
/// kernel object type with its own rights and operations.
///
/// To add a new type: append a variant here, add its byte to the decode in
/// `HeaderWord::tag` (`core/kernel/src/cap/slot_header.rs`, whose wildcard arm
/// reads any other byte as `Null`) and the tag bound of that file's Kani
/// `any_word` and `occupied_round_trips_every_field` harnesses, define its
/// rights space with `define_typed_rights!` below, and mint it from the
/// relevant object creation path (`CSpace::insert_cap` in
/// core/kernel/src/cap/cspace.rs stores any tag unchanged).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapTag
{
    /// Empty slot — no capability present.
    Null = 0,
    /// Memory authority (Untyped/retype source).
    Memory = 1,
    /// Virtual address space.
    AddressSpace = 2,
    /// IPC endpoint.
    Endpoint = 3,
    /// Bitmask-based async notification.
    Notification = 4,
    /// Ordered event queue.
    EventQueue = 5,
    /// Hardware interrupt line.
    Interrupt = 6,
    /// Memory-mapped I/O region.
    Mmio = 7,
    /// Thread control block.
    Thread = 8,
    /// Capability space.
    CSpace = 9,
    /// Wait set (multi-object poll).
    WaitSet = 10,
    /// x86-64 I/O port range.
    IoPort = 11,
    /// Scheduling control authority.
    SchedControl = 12,
    /// SBI forwarding authority (RISC-V only).
    SbiControl = 13,
    /// Authority to mix bytes into the kernel entropy pool.
    EntropyControl = 14,
    /// Authority to read the kernel log.
    KernelLog = 15,
    /// Authority to program this CPU's performance counters for user mode.
    PmuControl = 16,
}

// ── Rights ────────────────────────────────────────────────────────────────────

/// Erased per-slot rights word.
///
/// Rights are scoped per capability type: this word stores the bits, and the
/// slot's `CapTag` selects which type's rights space interprets them (every
/// type numbers its bits from 0 in its own full-width space). `Rights` itself
/// names no bits — typed constants live on the per-type [`TypedRights`]
/// aliases ([`MemRights`], [`EpRights`], …).
///
/// Attenuation semantics are defined in docs/capability-model.md § Rights
/// and Attenuation; the AND-mask attenuation is bitwise-uniform and needs
/// no type dispatch.
///
/// To add a new right: define its `u64` constant in `abi/syscall` (the single
/// source of truth for bit values) and list it in the owning type's
/// `define_typed_rights!` table below.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(pub u16);

impl Rights
{
    /// No rights.
    pub const NONE: Rights = Rights(0);

    /// Decode a rights mask passed in a syscall argument register.
    ///
    /// Every ABI right is below bit 16 (`TypedRights::from_abi` asserts it),
    /// so the bits above the 16-bit word name no right of any type and
    /// dropping them leaves the mask's attenuation unchanged: `RIGHTS_ALL`
    /// still keeps every right.
    pub fn from_mask(mask: u64) -> Rights
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the mask keeps the 16 low bits only"
        )]
        let word = (mask & u64::from(u16::MAX)) as u16;
        Rights(word)
    }

    /// Return `true` if all bits in `mask` are present in `self`.
    pub fn contains(self, mask: Rights) -> bool
    {
        (self.0 & mask.0) == mask.0
    }
}

impl core::ops::BitOr for Rights
{
    type Output = Rights;

    fn bitor(self, rhs: Rights) -> Rights
    {
        Rights(self.0 | rhs.0)
    }
}

impl core::ops::BitAnd for Rights
{
    type Output = Rights;

    fn bitand(self, rhs: Rights) -> Rights
    {
        Rights(self.0 & rhs.0)
    }
}

impl core::ops::BitOrAssign for Rights
{
    fn bitor_assign(&mut self, rhs: Rights)
    {
        self.0 |= rhs.0;
    }
}

// ── Typed rights ──────────────────────────────────────────────────────────────

/// Marker pairing a per-type rights space with the `CapTag` it belongs to.
///
/// `lookup_cap` is generic over this trait: the required-rights argument's
/// type fixes the expected slot tag, so a rights constant of the wrong
/// capability type is a compile error instead of a silently aliased bit
/// check.
pub trait CapKind
{
    /// The slot tag whose rights space this marker names.
    const TAG: CapTag;
}

/// A rights word statically scoped to one capability type.
///
/// Same 16-bit representation as the erased [`Rights`] stored in a slot; the
/// type parameter exists purely at compile time to pair a rights constant
/// with its `CapTag`.
#[repr(transparent)]
pub struct TypedRights<K: CapKind>(u16, PhantomData<K>);

impl<K: CapKind> TypedRights<K>
{
    /// No rights. Also the full authority encoding for presence-only
    /// capability types (`SchedControl`).
    pub const NONE: Self = Self(0, PhantomData);

    #[expect(
        clippy::cast_possible_truncation,
        reason = "Bridge from the ABI's u64 rights constants. The assert makes an ABI bit outside \
                  the 16-bit slot word a compile error, so the cast is exact"
    )]
    const fn from_abi(bits: u64) -> Self
    {
        assert!(bits <= u16::MAX as u64);
        Self(bits as u16, PhantomData)
    }

    /// Erase the compile-time type scope, e.g. for storage in a
    /// [`CapabilitySlot`] or comparison against a slot's rights word.
    pub const fn erase(self) -> Rights
    {
        Rights(self.0)
    }
}

impl<K: CapKind> Clone for TypedRights<K>
{
    fn clone(&self) -> Self
    {
        *self
    }
}

impl<K: CapKind> Copy for TypedRights<K> {}

impl<K: CapKind> PartialEq for TypedRights<K>
{
    fn eq(&self, other: &Self) -> bool
    {
        self.0 == other.0
    }
}

impl<K: CapKind> Eq for TypedRights<K> {}

impl<K: CapKind> core::fmt::Debug for TypedRights<K>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        write!(f, "TypedRights({:#x})", self.0)
    }
}

impl<K: CapKind> core::ops::BitOr for TypedRights<K>
{
    type Output = TypedRights<K>;

    fn bitor(self, rhs: TypedRights<K>) -> TypedRights<K>
    {
        TypedRights(self.0 | rhs.0, PhantomData)
    }
}

impl<K: CapKind> core::ops::BitOrAssign for TypedRights<K>
{
    fn bitor_assign(&mut self, rhs: TypedRights<K>)
    {
        self.0 |= rhs.0;
    }
}

/// Define one capability type's rights space: the [`CapKind`] marker, the
/// `TypedRights` alias, and its constants bridged from the ABI's `u64` bit
/// values.
macro_rules! define_typed_rights
{
    (
        $(#[$kind_doc:meta])*
        $kind:ident, $alias:ident, $tag:ident
        { $( $(#[$doc:meta])* $name:ident = $abi:path; )* }
    ) =>
    {
        $(#[$kind_doc])*
        pub enum $kind {}

        impl CapKind for $kind
        {
            const TAG: CapTag = CapTag::$tag;
        }

        #[doc = concat!("Rights word scoped to [`CapTag::", stringify!($tag), "`] capabilities.")]
        pub type $alias = TypedRights<$kind>;

        impl $alias
        {
            $(
                $(#[$doc])*
                pub const $name: $alias = $alias::from_abi($abi);
            )*
        }
    };
}

define_typed_rights! {
    /// Rights-space marker for `Memory` capabilities.
    MemoryCap, MemRights, Memory
    {
        /// May map this memory into an address space, and be the source of
        /// `SYS_MEMORY_COPY`.
        MAP = syscall::RIGHTS_MEM_MAP;
        /// Authority to create writable mappings from this memory, and, with
        /// `MAP`, to have the kernel zero its pages (`SYS_MEMORY_ZERO`), write
        /// the caller's bytes into them (`SYS_MEMORY_WRITE`) and copy another
        /// Memory cap's pages into them (`SYS_MEMORY_COPY`).
        WRITE = syscall::RIGHTS_MEM_WRITE;
        /// Authority to create executable mappings from this memory.
        EXECUTE = syscall::RIGHTS_MEM_EXECUTE;
        /// Authority to retype this Memory cap's region into kernel objects;
        /// every retype-consuming syscall requires it. Which boot-minted caps
        /// carry it is defined in docs/capability-model.md § Memory.
        RETYPE = syscall::RIGHTS_MEM_RETYPE;
        /// Authority to read this region's physical base
        /// (`CAP_INFO_MEMORY_PHYS_BASE`). Which caps carry it is defined in
        /// docs/capability-model.md § Memory.
        PHYS = syscall::RIGHTS_MEM_PHYS;
    }
}

impl MemRights
{
    /// The rights of every boot-minted Memory cap over RAM: usable RAM, boot
    /// modules, init's segments, `InitInfo` pages and stack, and reclaimed
    /// boot scratch. All of them reach memmgr's pool, whose frames need every
    /// right a consumer may narrow from (docs/capability-model.md § Memory).
    pub const BOOT_RAM: MemRights = MemRights::from_abi(
        syscall::RIGHTS_MEM_MAP
            | syscall::RIGHTS_MEM_WRITE
            | syscall::RIGHTS_MEM_EXECUTE
            | syscall::RIGHTS_MEM_RETYPE
            | syscall::RIGHTS_MEM_PHYS,
    );
}

define_typed_rights! {
    /// Rights-space marker for `AddressSpace` capabilities.
    AddressSpaceCap, AsRights, AddressSpace
    {
        /// May map into this address space.
        MAP = syscall::RIGHTS_AS_MAP;
        /// May read/inspect mappings (`SYS_ASPACE_QUERY`).
        READ = syscall::RIGHTS_AS_READ;
        /// May register terminal-end death observers
        /// (`aspace_bind_notification`).
        CONTROL = syscall::RIGHTS_AS_CONTROL;
        /// May hold and release the space's threads (`SYS_ASPACE_HOLD`,
        /// `SYS_ASPACE_RELEASE`).
        HOLD = syscall::RIGHTS_AS_HOLD;
    }
}

define_typed_rights! {
    /// Rights-space marker for `Endpoint` capabilities.
    EndpointCap, EpRights, Endpoint
    {
        /// May call (send to) this endpoint.
        SEND = syscall::RIGHTS_EP_SEND;
        /// May receive calls on this endpoint.
        RECEIVE = syscall::RIGHTS_EP_RECEIVE;
        /// May include capabilities in IPC messages.
        GRANT = syscall::RIGHTS_EP_GRANT;
        /// May ask whether another capability of the holder names this
        /// endpoint (`SYS_ENDPOINT_IDENTIFY`).
        IDENTIFY = syscall::RIGHTS_EP_IDENTIFY;
    }
}

define_typed_rights! {
    /// Rights-space marker for `Notification` capabilities.
    NotificationCap, NtfRights, Notification
    {
        /// May deliver a notification to the notification object.
        NOTIFY = syscall::RIGHTS_NTF_NOTIFY;
        /// May wait on the notification object.
        WAIT = syscall::RIGHTS_NTF_WAIT;
    }
}

define_typed_rights! {
    /// Rights-space marker for `EventQueue` capabilities.
    EventQueueCap, EqRights, EventQueue
    {
        /// May post an entry to the event queue.
        POST = syscall::RIGHTS_EQ_POST;
        /// May receive entries from the event queue.
        RECV = syscall::RIGHTS_EQ_RECV;
    }
}

define_typed_rights! {
    /// Rights-space marker for `Interrupt` capabilities.
    InterruptCap, IrqRights, Interrupt
    {
        /// May register/acknowledge the line and receive its notifications.
        NOTIFY = syscall::RIGHTS_IRQ_NOTIFY;
        /// May mint message-signaled Interrupt capabilities
        /// (`SYS_IRQ_MSG_ALLOC`).
        MINT = syscall::RIGHTS_IRQ_MINT;
    }
}

define_typed_rights! {
    /// Rights-space marker for `Mmio` capabilities.
    MmioCap, MmioRights, Mmio
    {
        /// May map the MMIO region into an address space.
        MAP = syscall::RIGHTS_MMIO_MAP;
        /// May map the MMIO region writable.
        WRITE = syscall::RIGHTS_MMIO_WRITE;
    }
}

define_typed_rights! {
    /// Rights-space marker for `Thread` capabilities.
    ThreadCap, ThreadRights, Thread
    {
        /// May start, stop, and configure the thread, write its registers,
        /// and read and write the memory of the address space it executes
        /// in (docs/capability-model.md § Thread).
        CONTROL = syscall::RIGHTS_THREAD_CONTROL;
        /// May read thread register state.
        OBSERVE = syscall::RIGHTS_THREAD_OBSERVE;
        /// May post an upcall to the thread.
        UPCALL = syscall::RIGHTS_THREAD_UPCALL;
    }
}

define_typed_rights! {
    /// Rights-space marker for `CSpace` capabilities.
    CSpaceCap, CsRights, CSpace
    {
        /// May insert a capability into a slot.
        INSERT = syscall::RIGHTS_CS_INSERT;
        /// May clear a slot.
        DELETE = syscall::RIGHTS_CS_DELETE;
        /// May derive a new capability from an existing slot.
        DERIVE = syscall::RIGHTS_CS_DERIVE;
        /// May revoke a capability and all its descendants.
        REVOKE = syscall::RIGHTS_CS_REVOKE;
    }
}

define_typed_rights! {
    /// Rights-space marker for `WaitSet` capabilities.
    WaitSetCap, WsRights, WaitSet
    {
        /// May add or remove wait set members.
        MODIFY = syscall::RIGHTS_WS_MODIFY;
        /// May poll/wait on the set.
        WAIT = syscall::RIGHTS_WS_WAIT;
    }
}

define_typed_rights! {
    /// Rights-space marker for `IoPort` capabilities.
    IoPortCap, IoPortRights, IoPort
    {
        /// May bind the port range to a thread for in/out access.
        USE = syscall::RIGHTS_IOPORT_USE;
    }
}

define_typed_rights! {
    /// Rights-space marker for `SchedControl` capabilities.
    ///
    /// No rights bits: a `SchedControl` cap's authority is its presence plus
    /// the `[min, max]` priority band it carries (see `SchedControlObject`);
    /// there is nothing to gate with a right. Lookups use
    /// `SchedRights::NONE`.
    SchedControlCap, SchedRights, SchedControl
    {
    }
}

define_typed_rights! {
    /// Rights-space marker for `SbiControl` capabilities.
    ///
    /// One right per SBI extension the kernel floor admits (RISC-V only).
    /// `sys_sbi_call` requires the right of the extension of each call
    /// `syscall::sbi::sbi_floor` admits; a call outside the floor, including
    /// every call of an extension without a right here, is never forwarded. The
    /// kernel floor and the distribution policy are defined in
    /// docs/capability-model.md § `SbiControl` (RISC-V only).
    SbiControlCap, SbiRights, SbiControl
    {
        /// May forward the SBI System Reset (SRST) calls the kernel floor admits
        /// to firmware.
        RESET = syscall::RIGHTS_SBI_RESET;
        /// May forward the read-only SBI Base calls the kernel floor admits
        /// (version, IDs, extension probe).
        BASE = syscall::RIGHTS_SBI_BASE;
    }
}

define_typed_rights! {
    /// Rights-space marker for `EntropyControl` capabilities.
    ///
    /// One right: `sys_entropy_contribute` requires `CONTRIBUTE` to mix a
    /// caller's bytes into the entropy pool (docs/capability-model.md
    /// § `EntropyControl`).
    EntropyControlCap, EntropyRights, EntropyControl
    {
        /// May mix bytes into the kernel entropy pool.
        CONTRIBUTE = syscall::RIGHTS_ENTROPY_CONTRIBUTE;
    }
}

define_typed_rights! {
    /// Rights-space marker for `KernelLog` capabilities.
    ///
    /// One right: `sys_kernel_log_read` and `sys_kernel_log_bind` require
    /// `READ` (docs/capability-model.md § `KernelLog`).
    KernelLogCap, KlogRights, KernelLog
    {
        /// May read and acknowledge the kernel's log records and bind their
        /// notification.
        READ = syscall::RIGHTS_KLOG_READ;
    }
}

define_typed_rights! {
    /// Rights-space marker for `PmuControl` capabilities.
    ///
    /// One right: `sys_pmu_info`, `sys_pmu_configure` and `sys_pmu_bind`
    /// require `CONFIGURE` (docs/capability-model.md § `PmuControl`).
    PmuControlCap, PmuRights, PmuControl
    {
        /// May read the PMU's description, program user counters on the
        /// caller's CPU, and grant a thread user-mode counter reads.
        CONFIGURE = syscall::RIGHTS_PMU_CONFIGURE;
    }
}

// ── CapabilitySlot ────────────────────────────────────────────────────────────

/// One derivation link of a slot: an `Option<SlotId>` in three 32-bit atomic
/// words, the index word zero for `None` (a [`SlotId`]'s index is never
/// zero).
///
/// Written under `DERIVATION_LOCK` on an occupied slot, or under the slot's
/// `CSpace` lock on a Null slot, where the free list reuses two of the links;
/// the lock orders every read that acts on a link. The words are atomics
/// (Relaxed, plain moves on both architectures) so that the slot is shared
/// only through `&CapabilitySlot`: a lockless lookup of the same slot reads
/// none of them, and no access to them is a data race.
#[repr(C)]
pub struct SlotLink
{
    cspace_id: AtomicU32,
    epoch: AtomicU32,
    index: AtomicU32,
}

impl SlotLink
{
    /// A link to no slot.
    pub const fn none() -> Self
    {
        Self {
            cspace_id: AtomicU32::new(0),
            epoch: AtomicU32::new(0),
            index: AtomicU32::new(0),
        }
    }

    /// The slot this link names, or `None`.
    pub fn get(&self) -> Option<SlotId>
    {
        NonZeroU32::new(self.index.load(Ordering::Relaxed)).map(|index| SlotId {
            cspace_id: self.cspace_id.load(Ordering::Relaxed),
            epoch: self.epoch.load(Ordering::Relaxed),
            index,
        })
    }

    /// Make this link name `to`, or no slot.
    pub fn set(&self, to: Option<SlotId>)
    {
        let (cspace_id, epoch, index) =
            to.map_or((0, 0, 0), |s| (s.cspace_id, s.epoch, s.index.get()));
        self.cspace_id.store(cspace_id, Ordering::Relaxed);
        self.epoch.store(epoch, Ordering::Relaxed);
        self.index.store(index, Ordering::Relaxed);
    }
}

/// A single capability slot in a `CSpace` page.
///
/// Fixed at 72 bytes (`#[repr(C)]`). Slot 0 in every `CSpace` is permanently
/// null. Non-null slots hold a typed reference to a kernel object and an
/// associated rights bitmask.
///
/// ## Layout (72 bytes)
///
/// ```text
///  offset  size  field
///       0     8  header (`SlotHeader`): tag, in-flight pin, read section,
///                rights, generation (see cap/slot_header.rs)
///       8     8  badge  (caller-identifying label; 0 = unbadged; the
///                        free-list marker when tag == Null)
///      16     8  object (null when tag == Null)
///      24    12  deriv_parent   (next_free index when tag == Null)
///      36    12  deriv_first_child (prev_free index when tag == Null)
///      48    12  deriv_next_sibling
///      60    12  deriv_prev_sibling
/// total: 72 bytes
/// ```
///
/// Every field is an atomic, so a slot is shared only through
/// `&CapabilitySlot` and no `&mut` to a published slot exists. A lookup reads
/// the header, the badge and the object inside the slot's read section,
/// without a lock; the fields' writers keep that read whole
/// (core/kernel/docs/capability-internals.md § Lockless Lookup): only a fill
/// of a Null slot and a free that has closed and drained the slot write the
/// badge or the object, and the header's tag, rights and generation change
/// only with them. The derivation links are written under the lock domains
/// [`SlotLink`] names. The struct alignment is 8; 72 is a multiple of 8, so no
/// trailing pad is required.
#[repr(C)]
pub struct CapabilitySlot
{
    /// Tag, in-flight pin, read section, rights and generation.
    header: SlotHeader,
    /// Caller-identifying badge, set when the slot is filled (`SYS_CAP_DERIVE_BADGE`
    /// and the copies and derivations that inherit it). Zero means
    /// unbadged. For endpoint caps, the kernel delivers the badge to the
    /// receiver on `ipc_recv`. On a Null slot it holds the intrusive free-list
    /// membership marker instead ([`FREE_LIST_MARKER`] while the slot is
    /// linked on a `CSpace` free list, see [`CapabilitySlot::is_on_free_list`]).
    badge: AtomicU64,
    /// The kernel object; null when the slot is Null.
    object: AtomicPtr<KernelObjectHeader>,
    /// Derivation parent, or next-free index when tag == Null.
    pub deriv_parent: SlotLink,
    /// First child in the derivation tree (None if leaf), or the
    /// previous-free index when tag == Null.
    pub deriv_first_child: SlotLink,
    /// Next sibling in the derivation tree.
    pub deriv_next_sibling: SlotLink,
    /// Previous sibling in the derivation tree.
    pub deriv_prev_sibling: SlotLink,
}

// The 72-byte size is what lets `L2_SIZE` (56) slots fit a 4 KiB `CSpacePage`
// (see core/kernel/docs/capability-internals.md § Representation). The
// header word packs the tag, the pin, the read section, the rights and the
// per-slot generation and must not grow the slot.
const _: () = assert!(core::mem::size_of::<CapabilitySlot>() == 72);
const _: () = assert!(core::mem::offset_of!(CapabilitySlot, badge) == 8);
const _: () = assert!(core::mem::offset_of!(CapabilitySlot, object) == 16);
const _: () = assert!(core::mem::offset_of!(CapabilitySlot, deriv_parent) == 24);

/// Value stamped into the badge while a Null slot is linked on a `CSpace`
/// intrusive free list. A free-list **tail** slot has no `deriv_parent`,
/// identical to a freshly-allocated-but-unpopulated Null slot (whose badge is
/// 0); this marker is the O(1) discriminator that lets `free_slot` reject a
/// double-free of any slot, not just the current free-list head. A Null slot
/// carries no badge, so the word is free to hold it.
const FREE_LIST_MARKER: u64 = 1;

/// A free-list link: the `SlotId` encoding with the sentinel `cspace_id` and
/// epoch `0` (core/kernel/docs/capability-internals.md § Free Slot Tracking).
fn free_link(index: Option<NonZeroU32>) -> Option<SlotId>
{
    index.map(|index| SlotId {
        cspace_id: 0,
        epoch: 0,
        index,
    })
}

impl CapabilitySlot
{
    /// Construct a canonical null (empty) slot of generation 0.
    pub const fn null() -> Self
    {
        Self {
            header: SlotHeader::new(HeaderWord::null(0)),
            badge: AtomicU64::new(0),
            object: AtomicPtr::new(core::ptr::null_mut()),
            deriv_parent: SlotLink::none(),
            deriv_first_child: SlotLink::none(),
            deriv_next_sibling: SlotLink::none(),
            deriv_prev_sibling: SlotLink::none(),
        }
    }

    /// The header word, as one snapshot of tag, pin, rights and generation.
    pub fn word(&self) -> HeaderWord
    {
        self.header.load()
    }

    /// The slot's header, for the lookup's read section
    /// (`syscall::pin_checked`).
    pub fn header(&self) -> &SlotHeader
    {
        &self.header
    }

    /// The capability type; `Null` means the slot is empty.
    pub fn tag(&self) -> CapTag
    {
        self.word().tag()
    }

    /// The rights bitmask (type-specific).
    pub fn rights(&self) -> Rights
    {
        self.word().rights()
    }

    /// The badge; on a Null slot, the free-list marker or zero.
    pub fn badge(&self) -> u64
    {
        self.badge.load(Ordering::Relaxed)
    }

    /// The kernel object, `None` on a Null slot.
    pub fn object(&self) -> Option<NonNull<KernelObjectHeader>>
    {
        NonNull::new(self.object.load(Ordering::Relaxed))
    }

    /// Return `true` if this slot holds no capability.
    pub fn is_null(&self) -> bool
    {
        self.tag() == CapTag::Null
    }

    /// Make the slot Null, with no links and no marker, keeping its per-slot
    /// generation. The slot is Null already, under its `CSpace` lock: no
    /// lookup enters a Null slot.
    ///
    /// Used on the allocation path: `CSpace::allocate_slot` pops a free slot
    /// and must hand out the generation the previous `free_slot` left behind,
    /// so the minted cap handle's generation matches the slot the recipient
    /// resolves.
    pub fn clear_keep_generation(&self)
    {
        debug_assert!(self.is_null(), "clear_keep_generation on an occupied slot");
        self.write_null_fields(None, None, 0);
        self.header.publish(HeaderWord::null(self.generation()));
    }

    /// Fill this Null slot with a capability, unlinked: the badge and the
    /// object first, then the header word, published with Release so that a
    /// lookup's Acquire entry on it reads them. Keeps the slot's generation.
    /// Called under the slot's `CSpace` lock.
    pub fn fill(&self, tag: CapTag, rights: Rights, badge: u64, object: NonNull<KernelObjectHeader>)
    {
        debug_assert!(self.is_null(), "fill of an occupied slot");
        debug_assert_ne!(tag, CapTag::Null, "fill with the Null tag");
        self.badge.store(badge, Ordering::Relaxed);
        self.object.store(object.as_ptr(), Ordering::Relaxed);
        for link in self.links()
        {
            link.set(None);
        }
        self.header
            .publish(HeaderWord::occupied(tag, rights, self.generation()));
    }

    /// Give this occupied slot another object, in place. Host tests only: no
    /// kernel path writes an occupied slot's object in place, since a
    /// lockless lookup reads it (core/kernel/docs/capability-internals.md
    /// § Lockless Lookup).
    #[cfg(test)]
    pub(crate) fn set_object(&self, object: NonNull<KernelObjectHeader>)
    {
        self.object.store(object.as_ptr(), Ordering::Relaxed);
    }

    /// The four derivation links.
    fn links(&self) -> [&SlotLink; 4]
    {
        [
            &self.deriv_parent,
            &self.deriv_first_child,
            &self.deriv_next_sibling,
            &self.deriv_prev_sibling,
        ]
    }

    /// Write the fields of a Null slot: the free-list successor and
    /// predecessor links, the badge word (the marker or zero), no object and
    /// no derivation siblings. The header is the caller's.
    fn write_null_fields(&self, next: Option<NonZeroU32>, prev: Option<NonZeroU32>, badge: u64)
    {
        self.badge.store(badge, Ordering::Relaxed);
        self.object.store(core::ptr::null_mut(), Ordering::Relaxed);
        self.deriv_parent.set(free_link(next));
        self.deriv_first_child.set(free_link(prev));
        self.deriv_next_sibling.set(None);
        self.deriv_prev_sibling.set(None);
    }

    /// Read this slot's per-slot generation counter.
    ///
    /// `CSpace::free_slot` bumps the generation each time the slot is recycled.
    /// It is encoded into the cap handle ([`syscall::cap_handle_encode`]), so a
    /// stale handle to a recycled slot fails `lookup_cap` with `InvalidCapability`
    /// instead of aliasing the new occupant (#349). Distinct from
    /// [`SlotId::epoch`], which is the `CSpace`-registry generation.
    pub fn generation(&self) -> u32
    {
        self.word().generation()
    }

    // ── In-flight pin ─────────────────────────────────────────────────────────

    /// Return `true` if a multi-batch operation is in flight on this slot
    /// (the pin bit of the header): a `SYS_CAP_REVOKE` on its root, a
    /// `SYS_CAP_MOVE` / IPC capability transfer on its source and
    /// destination, or a range split on its two children.
    ///
    /// The operations that refuse a pinned slot, and why, are defined in
    /// core/kernel/docs/capability-internals.md § Revocation Algorithm and
    /// § Move. Written only under `DERIVATION_LOCK` and read under it by every
    /// path that acts on it; the advisory IPC and capability-tree pre-checks
    /// read it without that lock, and their locked path re-decides. A lookup
    /// reads no pin. [`free`](Self::free) clears the pin, so a slot freed
    /// while pinned does not carry the pin to its next occupant.
    pub fn pinned(&self) -> bool
    {
        self.word().pinned()
    }

    /// Set the in-flight pin (see [`pinned`](Self::pinned)): one bit of the
    /// header, set in place.
    pub fn pin(&self)
    {
        self.header.pin();
    }

    /// Clear the in-flight pin (see [`pinned`](Self::pinned)).
    pub fn unpin(&self)
    {
        self.header.unpin();
    }

    // ── Free and the intrusive free list ──────────────────────────────────────

    /// Free this slot onto the free list, as its new head before `next`, at
    /// the next generation, under its `CSpace` lock: close the slot to
    /// lookups, wait until the lookups inside it have left, then write the
    /// Null slot and publish its word.
    ///
    /// The wait is at most one read section of each lookup inside at the
    /// close, since none enters after it (core/kernel/docs/capability-internals.md
    /// § Lockless Lookup). Bumping the generation makes every outstanding
    /// handle to the prior occupant stale; the generation wraps at
    /// `1 << syscall::CAP_GEN_BITS` (2^31), so it always fits the handle's
    /// field. A handle aliases a later occupant only when it is held across
    /// exactly a multiple of 2^31 recycles of its index (§ Per-Slot
    /// Generation). Clears the pin: a slot freed while pinned must not carry
    /// the pin into its next occupant.
    pub fn free(&self, next: Option<NonZeroU32>)
    {
        self.header.close();
        let drained = self.header.wait_drained();
        self.write_null_fields(next, None, FREE_LIST_MARKER);
        self.header
            .publish(HeaderWord::null(drained.generation().wrapping_add(1)));
    }

    /// Link this Null slot of a page not yet published onto the free list,
    /// before `next` and after `prev`, keeping its generation.
    ///
    /// The free list never contains slot 0 (it is permanently null), so the
    /// non-zero invariant is encoded in the argument type.
    pub fn set_free(&self, next: Option<NonZeroU32>, prev: Option<NonZeroU32>)
    {
        debug_assert!(self.is_null(), "set_free on an occupied slot");
        self.write_null_fields(next, prev, FREE_LIST_MARKER);
    }

    /// Read the next-free-list successor index from `deriv_parent`.
    ///
    /// Only valid when `tag == Null`. Returns `None` if end of list.
    pub fn next_free(&self) -> Option<NonZeroU32>
    {
        debug_assert!(self.is_null(), "next_free called on occupied slot");
        self.deriv_parent.get().map(|s| s.index)
    }

    /// Read the free-list predecessor index from `deriv_first_child`.
    ///
    /// Only valid on a free-list member. `None` means this slot is the
    /// list head. The predecessor link makes `CSpace::remove_from_free_list`
    /// O(1); it uses the same epoch-0 `SlotId` encoding as
    /// [`next_free`](Self::next_free).
    pub fn prev_free(&self) -> Option<NonZeroU32>
    {
        debug_assert!(self.is_null(), "prev_free called on occupied slot");
        self.deriv_first_child.get().map(|s| s.index)
    }

    /// Rewrite only the free-list successor link, leaving the rest of the
    /// slot (marker, generation, predecessor) untouched.
    pub fn set_next_free_link(&self, next: Option<NonZeroU32>)
    {
        debug_assert!(self.is_on_free_list(), "next-link rewrite off-list");
        self.deriv_parent.set(free_link(next));
    }

    /// Rewrite only the free-list predecessor link; see
    /// [`set_next_free_link`](Self::set_next_free_link).
    pub fn set_prev_free_link(&self, prev: Option<NonZeroU32>)
    {
        debug_assert!(self.is_on_free_list(), "prev-link rewrite off-list");
        self.deriv_first_child.set(free_link(prev));
    }

    /// Return `true` if this slot is currently linked on a `CSpace` free list.
    ///
    /// True iff the slot is Null-tagged with [`FREE_LIST_MARKER`] set by
    /// [`free`](Self::free) or [`set_free`](Self::set_free). The tag gate keeps
    /// a stale marker on a repopulated slot from reading as on-list. Used by
    /// `free_slot` to reject a double-free of any slot and by `allocate_slot`
    /// to assert the popped slot was a genuine free-list member.
    pub fn is_on_free_list(&self) -> bool
    {
        self.is_null() && self.badge() == FREE_LIST_MARKER
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;
    use core::mem::size_of;

    // Option<SlotId> MUST reuse SlotId's NonZeroU32 niche; losing it would grow every
    // free-list slot. Relational so a benign field change does not trip a literal.
    #[test]
    fn slot_id_option_is_niche_optimized()
    {
        assert_eq!(size_of::<Option<SlotId>>(), size_of::<SlotId>());
    }

    // Cross-boundary ABI contract: userspace receives capabilities tagged by
    // `init_protocol::CapType`, whose discriminants MUST equal the kernel's `CapTag`.
    // Anchored to the authoritative ABI enum (not a re-stated literal), so drift on
    // either side trips here instead of mis-typing a cap in userspace.
    #[test]
    fn cap_tag_discriminants_match_userspace_captype()
    {
        use init_protocol::CapType;
        assert_eq!(CapTag::Memory as u8, CapType::Memory as u8);
        assert_eq!(CapTag::Interrupt as u8, CapType::Interrupt as u8);
        assert_eq!(CapTag::Mmio as u8, CapType::Mmio as u8);
        assert_eq!(CapTag::IoPort as u8, CapType::IoPort as u8);
        assert_eq!(CapTag::SchedControl as u8, CapType::SchedControl as u8);
        assert_eq!(CapTag::SbiControl as u8, CapType::SbiControl as u8);
        assert_eq!(CapTag::EntropyControl as u8, CapType::EntropyControl as u8);
        assert_eq!(CapTag::KernelLog as u8, CapType::KernelLog as u8);
        assert_eq!(CapTag::PmuControl as u8, CapType::PmuControl as u8);
    }

    // Cross-boundary ABI contract: `cap_info(CAP_INFO_TAG_RIGHTS)` returns the
    // `CapTag` discriminant in bits 32..40, and userspace compares it against
    // the `CAP_TAG_*` constants of the syscall ABI, so each MUST equal its tag.
    #[test]
    fn cap_tag_discriminants_match_syscall_abi_constants()
    {
        assert_eq!(CapTag::Memory as u8, syscall::CAP_TAG_MEMORY);
        assert_eq!(CapTag::Notification as u8, syscall::CAP_TAG_NOTIFICATION);
        assert_eq!(CapTag::EventQueue as u8, syscall::CAP_TAG_EVENT_QUEUE);
    }

    #[test]
    fn rights_contains()
    {
        let r = (MemRights::MAP | MemRights::WRITE).erase();
        assert!(r.contains(MemRights::MAP.erase()));
        assert!(r.contains(MemRights::WRITE.erase()));
        assert!(!r.contains(MemRights::EXECUTE.erase()));
        assert!(r.contains((MemRights::MAP | MemRights::WRITE).erase()));
    }

    // Rights' bitwise operators are hand-written (impl BitOr/BitAnd/BitOrAssign); a
    // transposed `&`/`|` would silently widen or drop capability authority. One
    // behaviour: the operators compose and mask rights bits as expected.
    #[test]
    fn rights_operators_compose_bits()
    {
        let rw = Rights(0b01) | Rights(0b10);
        assert!(rw.contains(Rights(0b01)));
        assert!(rw.contains(Rights(0b10)));
        assert_eq!(rw & Rights(0b10), Rights(0b10));
        let mut acc = Rights(0b01);
        acc |= Rights(0b10);
        assert_eq!(acc, rw);
    }

    // A syscall rights mask keeps the 16-bit word: `RIGHTS_ALL` must keep every
    // right (a narrower mask would silently drop authority on every copy and
    // derive), and bits past the word must not alias a right.
    #[test]
    fn rights_mask_keeps_the_low_16_bits()
    {
        assert_eq!(Rights::from_mask(syscall::RIGHTS_ALL), Rights(u16::MAX));
        assert_eq!(Rights::from_mask(1 << 16), Rights::NONE);
        assert_eq!(
            Rights::from_mask((1 << 40) | syscall::RIGHTS_EP_GRANT),
            EpRights::GRANT.erase()
        );
    }

    // TypedRights' operators and erase() are hand-written; a transposed bit op
    // or a lossy erase would widen or drop authority at every typed call site.
    #[test]
    fn typed_rights_compose_and_erase()
    {
        let both = MemRights::MAP | MemRights::WRITE;
        assert_eq!(
            both.erase(),
            MemRights::MAP.erase() | MemRights::WRITE.erase()
        );
        let mut acc = MemRights::MAP;
        acc |= MemRights::WRITE;
        assert_eq!(acc, both);
        assert_eq!(MemRights::NONE.erase(), Rights::NONE);
    }

    #[test]
    fn null_slot_construction()
    {
        let s = CapabilitySlot::null();
        assert!(s.is_null());
        assert_eq!(s.tag(), CapTag::Null);
        assert_eq!(s.rights(), Rights::NONE);
        assert!(s.object().is_none());
        assert!(s.deriv_parent.get().is_none());
    }

    #[test]
    fn a_link_round_trips_every_slot_id_and_none()
    {
        let link = SlotLink::none();
        assert_eq!(link.get(), None);
        let id = SlotId::with_epoch(u32::MAX, 7, NonZeroU32::new(u32::MAX).unwrap());
        link.set(Some(id));
        assert_eq!(link.get(), Some(id));
        link.set(None);
        assert_eq!(link.get(), None);
    }

    // Defect guarded: a fill whose badge or object a lookup entering on its
    // published word could miss, or a fill that keeps a stale link.
    #[test]
    fn a_fill_publishes_every_field_and_keeps_the_generation()
    {
        let s = CapabilitySlot::null();
        s.free(None);
        s.clear_keep_generation();
        let mut object = KernelObjectHeader::new(super::super::object::ObjectType::Notification);
        let ptr = NonNull::from(&mut object);
        s.fill(CapTag::Endpoint, Rights(0x5), 0xBADE, ptr);
        let word = s.word();
        assert_eq!(
            (word.tag(), word.rights(), word.generation()),
            (CapTag::Endpoint, Rights(0x5), 1)
        );
        assert_eq!((s.badge(), s.object()), (0xBADE, Some(ptr)));
        assert!(s.links().iter().all(|l| l.get().is_none()));
        assert!(!s.is_on_free_list());
    }

    #[test]
    fn free_list_encoding_round_trip()
    {
        let s = CapabilitySlot::null();
        let next = NonZeroU32::new(42).unwrap();
        s.free(Some(next));
        assert_eq!(s.next_free(), Some(next));
        assert_eq!(s.tag(), CapTag::Null);
        assert!(s.is_on_free_list());
        // A fresh push enters at the head: no predecessor.
        assert_eq!(s.prev_free(), None);
        // Predecessor link round-trips independently of the successor.
        let prev = NonZeroU32::new(7).unwrap();
        s.set_prev_free_link(Some(prev));
        assert_eq!(s.prev_free(), Some(prev));
        assert_eq!(s.next_free(), Some(next));
        s.set_prev_free_link(None);
        assert_eq!(s.prev_free(), None);
        // Successor splice leaves the predecessor untouched.
        s.set_prev_free_link(Some(prev));
        s.set_next_free_link(None);
        assert_eq!(s.next_free(), None);
        assert_eq!(s.prev_free(), Some(prev));
        // A new page's slot links both ways at once.
        let t = CapabilitySlot::null();
        t.set_free(Some(next), Some(prev));
        assert_eq!((t.next_free(), t.prev_free()), (Some(next), Some(prev)));
        assert!(t.is_on_free_list());
    }

    #[test]
    fn free_list_marker_distinguishes_membership()
    {
        // A canonical null slot is off the list.
        let s = CapabilitySlot::null();
        assert!(!s.is_on_free_list());

        // Linking sets the marker even at the list tail (next == None).
        s.free(None);
        assert!(s.is_on_free_list());

        // clear_keep_generation, the allocate-on-pop path, drops the marker.
        s.clear_keep_generation();
        assert!(!s.is_on_free_list());
    }

    // The per-slot generation (#349) must advance on every free and survive
    // the allocate-on-pop clear, or a recycled index would hand out a stale
    // generation and the backstop would never fire. Mirrors the CSpace
    // free_slot / allocate_slot (clear_keep_generation) sequence.
    #[test]
    fn generation_survives_free_then_alloc_cycle()
    {
        let s = CapabilitySlot::null();
        assert_eq!(s.generation(), 0);
        s.free(None);
        assert!(s.is_on_free_list());
        assert_eq!(s.generation(), 1, "a free bumps the generation");
        s.clear_keep_generation();
        assert!(!s.is_on_free_list());
        assert_eq!(
            s.generation(),
            1,
            "the allocate path must keep the bumped generation"
        );
    }

    // A free clears the in-flight pin, so a slot freed while pinned does not
    // carry the pin to its next occupant.
    #[test]
    fn a_free_clears_the_pin()
    {
        let s = CapabilitySlot::null();
        s.pin();
        assert!(s.pinned());
        s.free(None);
        assert!(!s.pinned());
    }

    // The generation passes 255 without wrapping (an 8-bit store would wrap
    // there and reopen the 256-recycle alias window) and wraps at 2^31, never
    // reaching the handle's bit 63.
    #[test]
    fn a_free_passes_generation_255_and_wraps_at_the_handle_field()
    {
        let s = CapabilitySlot::null();
        for _ in 0..256
        {
            s.free(None);
        }
        assert_eq!(s.generation(), 256);
        let s = CapabilitySlot {
            header: SlotHeader::new(HeaderWord::null(syscall::CAP_GEN_MASK)),
            ..CapabilitySlot::null()
        };
        s.free(None);
        assert_eq!(s.generation(), 0);
    }

    #[test]
    fn slot_id_new_nonzero()
    {
        let id = SlotId::new(1, NonZeroU32::new(5).unwrap());
        assert_eq!(id.cspace_id, 1);
        assert_eq!(id.epoch, 0);
        assert_eq!(id.index.get(), 5);
    }

    #[test]
    fn slot_id_with_epoch()
    {
        let id = SlotId::with_epoch(7, 42, NonZeroU32::new(3).unwrap());
        assert_eq!(id.cspace_id, 7);
        assert_eq!(id.epoch, 42);
        assert_eq!(id.index.get(), 3);
    }
}

/// Bounded proofs of the rights algebra (docs/testing.md § Bounded
/// verification). A rights word is the slot's 16 bits and a syscall's rights
/// argument its full 64, each symbolic over every value, and a right is any
/// one of the word's 16 bits; no harness loops.
#[cfg(kani)]
mod proofs
{
    use core::marker::PhantomData;

    use super::{MemoryCap, Rights, TypedRights};

    /// Any rights word.
    fn any_rights() -> Rights
    {
        Rights(kani::any())
    }

    /// Any single right of the 16-bit word.
    fn any_right() -> Rights
    {
        let bit: u32 = kani::any();
        kani::assume(bit < u16::BITS);
        Rights(1 << bit)
    }

    /// Attenuation, the word `Rights::from_mask(arg) & src` the copy, derive
    /// and badge handlers store (`syscall::cap`), holds a right exactly when
    /// the source holds it and the argument names its bit: it never grows the
    /// source's rights, the bits above the word drop no right, and the full
    /// mask (`syscall::RIGHTS_ALL`) keeps the source whole.
    #[kani::proof]
    fn attenuation_keeps_exactly_the_rights_the_source_and_the_mask_share()
    {
        let src = any_rights();
        let arg: u64 = kani::any();
        let derived = Rights::from_mask(arg) & src;
        let right = any_right();
        let named = arg & u64::from(right.0) != 0;
        assert_eq!(derived.contains(right), src.contains(right) && named);
        assert!(src.contains(derived));
        assert_eq!(Rights::from_mask(syscall::RIGHTS_ALL) & src, src);
    }

    /// `contains` is a partial order on rights words (reflexive,
    /// antisymmetric, transitive), `&` is the greatest lower bound under it
    /// and `|` the least upper bound, so attenuating twice is attenuating by
    /// the meet, and a derived capability never regains a right an ancestor
    /// dropped.
    #[kani::proof]
    fn containment_is_a_lattice_order_with_and_as_meet_and_or_as_join()
    {
        let a = any_rights();
        let b = any_rights();
        let c = any_rights();
        assert!(a.contains(a));
        if a.contains(b) && b.contains(a)
        {
            assert_eq!(a, b);
        }
        if a.contains(b) && b.contains(c)
        {
            assert!(a.contains(c));
        }
        let meet = a & b;
        assert!(a.contains(meet) && b.contains(meet));
        assert_eq!(a.contains(c) && b.contains(c), meet.contains(c));
        let join = a | b;
        assert!(join.contains(a) && join.contains(b));
        assert_eq!(c.contains(a) && c.contains(b), c.contains(join));
        let mut assigned = a;
        assigned |= b;
        assert_eq!(assigned, join);
    }

    /// A typed rights word erases to the same 16 bits, so a typed constant
    /// tests the slot's word bit for bit, and `|` and `|=` on typed words
    /// erase to `|` on the erased words (`TypedRights` is generic over its
    /// marker, which carries no data, so one marker proves every type).
    #[kani::proof]
    fn typed_rights_erase_to_the_same_word_and_commute_with_or()
    {
        let a: TypedRights<MemoryCap> = TypedRights(kani::any(), PhantomData);
        let b: TypedRights<MemoryCap> = TypedRights(kani::any(), PhantomData);
        assert_eq!(a.erase(), Rights(a.0));
        assert_eq!((a | b).erase(), a.erase() | b.erase());
        let mut assigned = a;
        assigned |= b;
        assert_eq!(assigned.erase(), a.erase() | b.erase());
    }
}
