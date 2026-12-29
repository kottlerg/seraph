// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/create.rs

//! Kernel objects retyped from Memory, and pages donated to an existing one.
//!
//! - `SYS_CAP_CREATE` (7): retype a Memory cap into one new object.
//! - `SYS_POOL_DONATE` (8): give pages of a Memory cap to the growth pool of
//!   an address space or a `CSpace`.
//!
//! A create is one sequence for every type ([`sys_cap_create`]): check
//! `RETYPE`, carve the bytes ([`Carve`]), construct the object in them
//! ([`NewObject::build`]), insert its capability. A thread is created by
//! `SYS_CAP_CREATE_THREAD` (`syscall::cap`), which takes capabilities to what
//! the thread runs in.
//!
//! # Adding a creatable type
//! 1. Add a [`NewObject`] variant and its arm in `from_args`, `raw_bytes`,
//!    `creation_cap` and `build`.
//! 2. Write its constructor beside the others here, and its teardown in
//!    `cap::object` (`free_object`, or steps of `cap::object::teardown`), which
//!    also undoes a create whose insert fails.
//! 3. Add its row to core/kernel/docs/syscalls.md § `SYS_CAP_CREATE`.

#[cfg(not(test))]
use super::UserFrame;
#[cfg(not(test))]
use super::cap::{DerivationParent, NewCap, insert_beneath};
#[cfg(not(test))]
use crate::cap::object::{KernelObjectHeader, MemoryObject};
#[cfg(not(test))]
use core::ptr::NonNull;
// The host-test stubs keep the arch frame type in their signatures.
#[cfg(test)]
use crate::arch::current::trap_frame::TrapFrame;
use crate::mm::PAGE_SIZE;
use syscall::SyscallError;

/// What `SYS_CAP_CREATE` builds: the object type its arguments name, with the
/// sizes checked for that type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NewObject
{
    Endpoint,
    Notification,
    EventQueue
    {
        capacity: u32,
        observers: u32,
    },
    WaitSet
    {
        capacity: u16,
    },
    /// Pages carved, at least [`ASPACE_RESERVED_PAGES`].
    AddressSpace
    {
        pages: u64,
    },
    /// Pages carved, at least [`CSPACE_RESERVED_PAGES`].
    CSpace
    {
        pages: u64,
    },
}

/// Pages of a new address space's slab ahead of its growth pool: the wrapper
/// page and the root page table.
const ASPACE_RESERVED_PAGES: u64 = 2;

/// Pages of a new `CSpace`'s slab ahead of its growth pool: the wrapper page.
const CSPACE_RESERVED_PAGES: u64 = 1;

impl NewObject
{
    /// Decode the arguments that say what to create. Every register is checked
    /// whole, before it is narrowed, so no high bit is dropped into range, and
    /// an argument the type does not use must be 0
    /// (core/kernel/docs/syscalls.md § `SYS_CAP_CREATE`).
    ///
    /// # Errors
    /// `InvalidArgument` for an `object_type` that names no creatable type, a
    /// size outside the type's range, or a non-zero argument the type does not
    /// use, an anchor for a type other than an endpoint or a notification among
    /// them.
    fn from_args(
        object_type: u64,
        anchor: u64,
        size: u64,
        observers: u64,
    ) -> Result<Self, SyscallError>
    {
        let object_type = u8::try_from(object_type).map_err(|_| SyscallError::InvalidArgument)?;
        let (new, anchored, observed) = match object_type
        {
            syscall::CAP_TAG_ENDPOINT => ((size == 0).then_some(Self::Endpoint), true, false),
            syscall::CAP_TAG_NOTIFICATION =>
            {
                ((size == 0).then_some(Self::Notification), true, false)
            }
            syscall::CAP_TAG_EVENT_QUEUE => (
                event_queue_capacity(size)
                    .zip(event_queue_observers(observers))
                    .map(|(capacity, observers)| Self::EventQueue {
                        capacity,
                        observers,
                    }),
                false,
                true,
            ),
            syscall::CAP_TAG_WAIT_SET => (
                wait_set_capacity(size).map(|capacity| Self::WaitSet { capacity }),
                false,
                false,
            ),
            syscall::CAP_TAG_ADDRESS_SPACE => (
                slab_bytes(size, ASPACE_RESERVED_PAGES).map(|_| Self::AddressSpace { pages: size }),
                false,
                false,
            ),
            syscall::CAP_TAG_CSPACE => (
                slab_bytes(size, CSPACE_RESERVED_PAGES).map(|_| Self::CSpace { pages: size }),
                false,
                false,
            ),
            _ => (None, false, false),
        };
        new.filter(|_| (anchored || anchor == 0) && (observed || observers == 0))
            .ok_or(SyscallError::InvalidArgument)
    }
}

/// The bytes of `pages` pages, or `None` when there are fewer than `min` or
/// their byte count overflows.
fn slab_bytes(pages: u64, min: u64) -> Option<u64>
{
    if pages < min
    {
        return None;
    }
    pages.checked_mul(PAGE_SIZE as u64)
}

/// The capacity of a new wait set as a `u16`, or `None` when the full 64-bit
/// register lies outside `1..=WAIT_SET_MAX_MEMBERS`.
fn wait_set_capacity(raw: u64) -> Option<u16>
{
    if raw == 0 || raw > u64::from(syscall::WAIT_SET_MAX_MEMBERS)
    {
        return None;
    }
    u16::try_from(raw).ok()
}

/// The observer-node count of a new event queue as a `u32`, or `None` when the
/// full 64-bit register exceeds `EVENT_QUEUE_MAX_CAPACITY`.
fn event_queue_observers(raw: u64) -> Option<u32>
{
    if raw > u64::from(syscall::EVENT_QUEUE_MAX_CAPACITY)
    {
        return None;
    }
    u32::try_from(raw).ok()
}

/// The ring capacity of a new event queue as a `u32`, or `None` when the full
/// 64-bit register lies outside `1..=EVENT_QUEUE_MAX_CAPACITY`.
fn event_queue_capacity(raw: u64) -> Option<u32>
{
    if raw == 0
    {
        return None;
    }
    event_queue_observers(raw)
}

/// A Memory capability resolved as the source of a retype, its object pinned
/// for as long as the value lives.
#[cfg(not(test))]
struct MemorySource
{
    header: NonNull<KernelObjectHeader>,
    _pin: super::PinnedCap,
}

#[cfg(not(test))]
impl MemorySource
{
    /// Resolve `handle` to a Memory capability carrying `RETYPE`.
    ///
    /// # Errors
    /// As for `super::lookup_cap`.
    ///
    /// # Safety
    /// As for `super::lookup_cap`.
    unsafe fn resolve(
        cspace: *mut crate::cap::cspace::CSpace,
        handle: u64,
    ) -> Result<Self, SyscallError>
    {
        // SAFETY: forwarded caller contract.
        let pin =
            unsafe { super::lookup_cap(cspace, handle, crate::cap::slot::MemRights::RETYPE) }?;
        let header = pin.object.ok_or(SyscallError::InvalidCapability)?;
        Ok(Self { header, _pin: pin })
    }

    fn memory(&self) -> &MemoryObject
    {
        // SAFETY: `resolve` confirmed the Memory tag, whose object holds its
        // header at offset 0, and the pin keeps it live while `self` lives.
        unsafe { self.header.cast::<MemoryObject>().as_ref() }
    }
}

/// Bytes carved from a Memory capability's region for one object or one
/// donation, with the lease on the Memory object their owner holds.
///
/// Whoever owns the bytes returns them and drops the lease at its teardown; a
/// call that fails first undoes both with [`give_back`](Self::give_back).
#[cfg(not(test))]
struct Carve<'a>
{
    memory: &'a MemoryObject,
    /// `memory`'s header, as a new object's `ancestor` names it.
    source: NonNull<KernelObjectHeader>,
    /// Offset of the bytes in `memory`'s region.
    offset: u64,
    raw_bytes: u64,
}

#[cfg(not(test))]
impl<'a> Carve<'a>
{
    /// Carve `raw_bytes` from the Memory object `source` pins, and take the
    /// lease.
    ///
    /// # Errors
    /// As `cap::retype::retype_allocate`.
    fn take(source: &'a MemorySource, raw_bytes: u64) -> Result<Self, SyscallError>
    {
        let memory = source.memory();
        let offset = crate::cap::retype::retype_allocate(memory, raw_bytes)?;
        memory.header.inc_ref();
        Ok(Self {
            memory,
            source: source.header,
            offset,
            raw_bytes,
        })
    }

    /// Direct-map address of the first byte.
    fn virt(&self) -> u64
    {
        // The bytes lie inside the region, so the sum never wraps.
        crate::mm::paging::phys_to_virt(self.memory.base.wrapping_add(self.offset))
    }

    /// Direct-map pointer to byte `at` of the carved bytes, which lie in the
    /// kernel direct map, so the sum never wraps.
    fn field<T>(&self, at: u64) -> *mut T
    {
        self.virt().wrapping_add(at) as *mut T
    }

    /// Return the bytes to the region and drop the lease.
    ///
    /// # Safety
    /// Nothing is constructed in the bytes, or what was is unreachable and
    /// needs no teardown, and no lock is held.
    unsafe fn give_back(self)
    {
        // SAFETY: this carve's own bytes, which nothing uses (contract).
        unsafe { crate::cap::retype::retype_free(self.memory, self.offset, self.raw_bytes) };
        // The caller's pin on the Memory object keeps this from being its last
        // reference.
        self.memory.header.dec_ref();
    }
}

#[cfg(not(test))]
impl NewObject
{
    /// Bytes the object is carved as, before size-class rounding.
    fn raw_bytes(self) -> Result<u64, SyscallError>
    {
        use crate::cap::object::ObjectType;
        use crate::cap::retype::{dispatch_for, event_queue_dispatch, wait_set_dispatch};

        let entry = match self
        {
            Self::Endpoint => dispatch_for(ObjectType::Endpoint, 0),
            Self::Notification => dispatch_for(ObjectType::Notification, 0),
            Self::EventQueue {
                capacity,
                observers,
            } => Some(event_queue_dispatch(
                u64::from(capacity),
                u64::from(observers),
            )),
            Self::WaitSet { capacity } => Some(wait_set_dispatch(u64::from(capacity))),
            Self::AddressSpace { pages } => dispatch_for(ObjectType::AddressSpace, pages),
            Self::CSpace { pages } => dispatch_for(ObjectType::CSpaceObj, pages),
        };
        entry
            .map(|entry| entry.raw_bytes)
            .ok_or(SyscallError::InvalidArgument)
    }

    /// The tag of the new capability and its creation rights, every right of
    /// the type.
    fn creation_cap(self) -> (crate::cap::slot::CapTag, crate::cap::slot::Rights)
    {
        use crate::cap::slot::{
            AsRights, CapKind, CapTag, CsRights, EpRights, EqRights, NtfRights, Rights,
            TypedRights, WsRights,
        };

        /// The tag comes from the rights' type, so no arm pairs a tag with
        /// another type's rights.
        fn typed<K: CapKind>(rights: TypedRights<K>) -> (CapTag, Rights)
        {
            (K::TAG, rights.erase())
        }

        match self
        {
            Self::Endpoint =>
            {
                typed(EpRights::SEND | EpRights::RECEIVE | EpRights::GRANT | EpRights::IDENTIFY)
            }
            Self::Notification => typed(NtfRights::NOTIFY | NtfRights::WAIT),
            Self::EventQueue { .. } => typed(EqRights::POST | EqRights::RECV),
            Self::WaitSet { .. } => typed(WsRights::MODIFY | WsRights::WAIT),
            Self::AddressSpace { .. } => typed(AsRights::MAP | AsRights::CONTROL | AsRights::HOLD),
            Self::CSpace { .. } => typed(CsRights::INSERT | CsRights::DELETE | CsRights::DERIVE),
        }
    }

    /// Construct the object in the carved bytes, complete and with a
    /// reference count of 1, the creator's: dropping that reference and tearing
    /// the object down (`cap::object::dealloc_object`) undoes it.
    ///
    /// # Errors
    /// `OutOfMemory` when a kernel table the object needs is full; nothing is
    /// then left constructed.
    ///
    /// # Safety
    /// `carve` is `self.raw_bytes()` bytes that nothing else uses, and no lock
    /// is held: a queue's construction opens interrupt windows.
    unsafe fn build(self, carve: &Carve) -> Result<NonNull<KernelObjectHeader>, SyscallError>
    {
        match self
        {
            // SAFETY: forwarded contract.
            Self::Endpoint => Ok(unsafe { build_endpoint(carve) }),
            // SAFETY: forwarded contract.
            Self::Notification => Ok(unsafe { build_notification(carve) }),
            Self::EventQueue {
                capacity,
                observers,
            } =>
            {
                // SAFETY: forwarded contract.
                Ok(unsafe { build_event_queue(carve, capacity, observers) })
            }
            // SAFETY: forwarded contract.
            Self::WaitSet { capacity } => Ok(unsafe { build_wait_set(carve, capacity) }),
            Self::AddressSpace { pages } =>
            {
                // SAFETY: forwarded contract.
                unsafe { build_address_space(carve, pages) }
            }
            Self::CSpace { pages } =>
            {
                // SAFETY: forwarded contract.
                unsafe { build_cspace(carve, pages) }
            }
        }
    }
}

/// `SYS_CAP_CREATE` (7): retype a Memory cap into one new object of the type
/// `arg1` names.
///
/// arg0 = Memory capability handle (generation-checked; must carry `RETYPE`).
/// arg1 = object type (`CAP_TAG_*`).
/// arg2 = anchor: 0, or for an endpoint or a notification an Endpoint
///        capability handle (generation-checked; no right required) the new
///        capability is linked under in the derivation tree, so a revoke of the
///        anchor or of any ancestor of it frees the new object.
/// arg3 = size, by type; arg4 = observer nodes (event queues).
///
/// Inserts a capability with every right of the type into the caller's
/// `CSpace` and returns its handle. Contract:
/// core/kernel/docs/syscalls.md § `SYS_CAP_CREATE`.
///
/// Everything that can be refused without the bytes is refused before the
/// carve. An insert that fails finds a complete object no slot names, whose
/// teardown returns what the call took.
#[cfg(not(test))]
pub fn sys_cap_create(tf: UserFrame) -> Result<u64, SyscallError>
{
    let anchor_handle = tf.arg(2);
    let new = NewObject::from_args(tf.arg(1), anchor_handle, tf.arg(3), tf.arg(4))?;

    let cspace = super::running_cspace()?;
    // SAFETY: cspace is the running thread's bound CSpace; no lock is held.
    let source = unsafe { MemorySource::resolve(cspace, tf.arg(0)) }?;
    // SAFETY: as above.
    let anchor = unsafe { resolve_anchor(cspace, anchor_handle) }?;

    let carve = Carve::take(&source, new.raw_bytes()?)?;
    // SAFETY: the carve is raw_bytes long and this call's alone; no lock is
    // held.
    let object = match unsafe { new.build(&carve) }
    {
        Ok(object) => object,
        Err(e) =>
        {
            // SAFETY: a failed build leaves nothing constructed; no lock is
            // held.
            unsafe { carve.give_back() };
            return Err(e);
        }
    };

    let (tag, rights) = new.creation_cap();
    let new_cap = NewCap {
        tag,
        rights,
        badge: 0,
        object,
    };
    let inserted = match &anchor
    {
        None =>
        {
            // SAFETY: cspace is the running thread's bound CSpace, no lock is
            // held, and object is the one built above, which nothing else has
            // observed.
            unsafe { insert_root(cspace, &new_cap) }
        }
        Some(anchor) =>
        {
            let parent = DerivationParent {
                cspace,
                handle: anchor_handle,
                object: anchor.object,
            };
            // SAFETY: as above; `anchor` pins the parent's object.
            unsafe { insert_beneath(&parent, cspace, &new_cap) }
        }
    };
    if inserted.is_err()
    {
        // The creator's reference, which no slot took over. It is dropped
        // before the teardown, since an object the teardown leaves to the
        // reaper must have none (`undo_create`).
        // SAFETY: the object built above, live by that reference.
        let left = unsafe { object.as_ref() }.dec_ref();
        debug_assert_eq!(left, 0, "a failed create's object is referenced");
        // Torn down here and not released with `release_ref`, which leaves a
        // large object to the reaper: the call then returns with the bytes back
        // in the region.
        // SAFETY: a complete object with no reference left; syscall context
        // with interrupts disabled and no lock held.
        unsafe { crate::cap::object::undo_create(object) };
    }
    inserted
}

/// The anchor of a create: the Endpoint object its capability names, and the
/// pin that keeps the object live for the call.
#[cfg(not(test))]
struct Anchor
{
    object: NonNull<KernelObjectHeader>,
    _pin: super::PinnedCap,
}

/// Resolve the anchor argument of `SYS_CAP_CREATE`: 0 names none, and the new
/// capability is a derivation root; any other value must name an Endpoint
/// capability in the caller's `CSpace`. The anchor needs no right, as a
/// `SYS_CAP_DERIVE` source needs none, and one that a derive would refuse as
/// its source is refused the same way, before any byte is carved. A capability
/// of any other type is refused too, so an anchored object never enters a
/// Memory or range lineage (core/kernel/docs/capability-internals.md
/// § Derivation Tree). The insert revalidates it under `DERIVATION_LOCK`.
///
/// # Errors
/// `InvalidCapability` for a null, stale, or empty slot, or another type.
///
/// # Safety
/// As for `super::lookup_cap`.
#[cfg(not(test))]
unsafe fn resolve_anchor(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
) -> Result<Option<Anchor>, SyscallError>
{
    if handle == 0
    {
        return Ok(None);
    }
    // SAFETY: forwarded caller contract.
    let pin = unsafe { super::lookup_cap(cspace, handle, crate::cap::slot::EpRights::NONE) }?;
    let object = pin.object.ok_or(SyscallError::InvalidCapability)?;
    Ok(Some(Anchor { object, _pin: pin }))
}

/// Insert the capability to a just-created object into `cspace` as a
/// derivation root, and return its handle.
///
/// # Errors
/// The insert's `OutOfMemory` and `QuotaExceeded`, with nothing inserted.
///
/// # Safety
/// `cspace` is the running thread's bound `CSpace`, no lock is held, and
/// `new.object` is an object of `new.tag`'s type that nothing else has observed.
#[cfg(not(test))]
unsafe fn insert_root(
    cspace: *mut crate::cap::cspace::CSpace,
    new: &NewCap,
) -> Result<u64, SyscallError>
{
    // SAFETY: cspace is the running thread's bound CSpace (contract), live for
    // the call.
    let permit = unsafe { &*cspace }.general_permit()?;
    Ok(permit
        .fill(
            new.tag,
            new.rights,
            new.badge,
            new.object,
            crate::cap::slot_header::Origin::Own,
        )
        .handle())
}

/// An endpoint: the wrapper, the state after it, then the zeroed slot hints to
/// the end of the bytes (`ipc::endpoint::retype_bytes`).
///
/// # Safety
/// As for [`NewObject::build`].
#[cfg(not(test))]
unsafe fn build_endpoint(carve: &Carve) -> NonNull<KernelObjectHeader>
{
    use crate::cap::object::{EndpointObject, ObjectType};
    use crate::ipc::endpoint::EndpointState;

    let state = carve.field::<EndpointState>(core::mem::size_of::<EndpointObject>() as u64);
    // SAFETY: state lies in the carved bytes, at an 8-byte offset of a slot
    // whose size class is at least 128-byte granular, and is the caller's
    // alone.
    unsafe { core::ptr::write(state, EndpointState::new()) };
    // A freed slot keeps an earlier object's bytes: no hint may name a slot
    // before the endpoint's first park.
    // SAFETY: the hints lie inside the carved bytes, which nothing else
    // references yet.
    for hint in unsafe { crate::ipc::endpoint::hints(state) }
    {
        hint.store(0, core::sync::atomic::Ordering::Relaxed);
    }
    // SAFETY: forwarded contract; EndpointObject holds its header first.
    unsafe {
        write_wrapper(
            carve,
            EndpointObject {
                header: KernelObjectHeader::with_ancestor(ObjectType::Endpoint, carve.source),
                state,
                deferred_next: core::ptr::null_mut(),
            },
        )
    }
}

/// Write `wrapper` at the start of the carved bytes and return its header.
///
/// # Safety
/// The bytes hold a `T` at their start, which nothing else uses, and `T` is
/// `repr(C)` with a `KernelObjectHeader` at offset 0.
#[cfg(not(test))]
unsafe fn write_wrapper<T>(carve: &Carve, wrapper: T) -> NonNull<KernelObjectHeader>
{
    let at = carve.field::<T>(0);
    // SAFETY: at is the start of a retype slot, aligned for any kernel object
    // and exclusively the caller's (contract).
    unsafe { core::ptr::write(at, wrapper) };
    // SAFETY: a direct-map address is never null; the header is at offset 0
    // (contract).
    unsafe { NonNull::new_unchecked(at.cast::<KernelObjectHeader>()) }
}

/// A notification: the wrapper, then its state.
///
/// # Safety
/// As for [`NewObject::build`].
#[cfg(not(test))]
unsafe fn build_notification(carve: &Carve) -> NonNull<KernelObjectHeader>
{
    use crate::cap::object::{NotificationObject, ObjectType};
    use crate::ipc::notification::NotificationState;

    let state = carve.field::<NotificationState>(core::mem::size_of::<NotificationObject>() as u64);
    // SAFETY: as for the endpoint's state.
    unsafe { core::ptr::write(state, NotificationState::new()) };
    // SAFETY: forwarded contract; NotificationObject holds its header first.
    unsafe {
        write_wrapper(
            carve,
            NotificationObject {
                header: KernelObjectHeader::with_ancestor(ObjectType::Notification, carve.source),
                state,
            },
        )
    }
}

/// Bytes of a new event queue's ring and observer pool that
/// [`build_event_queue`] writes between two interrupt windows: the stores of
/// one retype clear batch (`cap::retype::CLEAR_BATCH_PAGES`).
#[cfg(not(test))]
const EVENT_QUEUE_INIT_BATCH_BYTES: u64 =
    crate::cap::retype::CLEAR_BATCH_PAGES as u64 * PAGE_SIZE as u64;

/// Zero the `len` entries of a new event queue's ring at `ring`, taking this
/// CPU's pending interrupts between batches of
/// [`EVENT_QUEUE_INIT_BATCH_BYTES`], counted on `windows`, which the observer
/// pool's construction goes on counting.
///
/// # Safety
/// `ring` points at `len` writable entries of a retype slot that is the
/// caller's alone, and the caller holds no lock.
#[cfg(not(test))]
unsafe fn zero_event_queue_ring(
    ring: *mut crate::ipc::event_queue::EventEntry,
    len: usize,
    windows: &mut crate::cap::object::BatchWindows,
)
{
    const ENTRY_BYTES: usize = core::mem::size_of::<crate::ipc::event_queue::EventEntry>();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a 64 KiB constant, which a usize holds on every target"
    )]
    // A whole number of 16-byte entries.
    const BATCH_ENTRIES: usize = match (EVENT_QUEUE_INIT_BATCH_BYTES as usize)
        .checked_div(ENTRY_BYTES)
    {
        Some(entries) => entries,
        None => 1,
    };
    let mut zeroed = 0;
    while zeroed < len
    {
        let entries = len.saturating_sub(zeroed).min(BATCH_ENTRIES);
        if windows.step_weighted(entries.saturating_mul(ENTRY_BYTES) as u64)
        {
            crate::cap::object::interrupt_window();
        }
        // SAFETY: zeroed < len, so the offset stays inside the ring (contract).
        let at = unsafe { ring.add(zeroed) };
        // SAFETY: `[zeroed, zeroed + entries)` lies inside the ring, which is
        // the caller's alone (contract).
        unsafe { core::ptr::write_bytes(at, 0, entries) };
        zeroed = zeroed.saturating_add(entries);
    }
}

/// An event queue: the wrapper, the state, the ring of `capacity + 1` entries,
/// then the pool of `observers` nodes
/// (`cap::retype::event_queue_raw_bytes`).
///
/// The ring and the pool are as large as the caller asks, so they are written
/// in batches with an interrupt window between them, before the queue is
/// reachable.
///
/// # Safety
/// As for [`NewObject::build`], and `capacity` and `observers` are at most
/// `EVENT_QUEUE_MAX_CAPACITY`, which [`NewObject::from_args`] checks.
#[cfg(not(test))]
unsafe fn build_event_queue(
    carve: &Carve,
    capacity: u32,
    observers: u32,
) -> NonNull<KernelObjectHeader>
{
    use crate::cap::object::{BatchWindows, EventQueueObject, ObjectType, interrupt_window};
    use crate::cap::retype::{EVENT_QUEUE_RING_OFFSET, event_queue_observer_offset};
    use crate::ipc::event_queue::{EventEntry, EventQueueState, ObserverNode};

    let wrapper = carve.field::<EventQueueObject>(0);
    let state = carve.field::<EventQueueState>(core::mem::size_of::<EventQueueObject>() as u64);
    let ring = carve.field::<EventEntry>(EVENT_QUEUE_RING_OFFSET);
    // `capacity` is at most EVENT_QUEUE_MAX_CAPACITY (contract), so the sum is
    // exact.
    let ring_len = (capacity as usize).saturating_add(1);
    let nodes = carve.field::<ObserverNode>(event_queue_observer_offset(u64::from(capacity)));

    let mut windows = BatchWindows::new(EVENT_QUEUE_INIT_BATCH_BYTES);
    // Retype memory may hold an earlier object's bytes, so the ring is zeroed.
    // SAFETY: ring points at ring_len entries inside the carved bytes, the
    // caller's alone, and no lock is held.
    unsafe { zero_event_queue_ring(ring, ring_len, &mut windows) };
    // SAFETY: ring is 8-byte aligned and points at the `capacity + 1` entries
    // zeroed above, inside the bytes the state lives in.
    let initial = unsafe { EventQueueState::new(capacity, ring) };
    // SAFETY: state lies in the carved bytes, aligned and the caller's alone.
    unsafe { core::ptr::write(state, initial) };
    // SAFETY: written above, and no other path can reach it yet.
    let live = unsafe { &mut *state };
    // SAFETY: called once, before the queue is reachable by any other path;
    // nodes points at the `observers` nodes inside the carved bytes, and
    // wrapper is where the object that wraps this state is written below.
    unsafe {
        live.init_observer_pool(nodes, observers, wrapper, || {
            if windows.step_weighted(core::mem::size_of::<ObserverNode>() as u64)
            {
                // No lock is held, and the bytes are still the caller's alone.
                interrupt_window();
            }
        });
    }
    // SAFETY: forwarded contract; EventQueueObject holds its header first.
    unsafe {
        write_wrapper(
            carve,
            EventQueueObject {
                header: KernelObjectHeader::with_ancestor(ObjectType::EventQueue, carve.source),
                state,
            },
        )
    }
}

/// A wait set: the wrapper, the state, the `capacity` member slots, then the
/// `capacity + 1` entry ready ring (`cap::retype::wait_set_raw_bytes`).
///
/// # Safety
/// As for [`NewObject::build`].
#[cfg(not(test))]
unsafe fn build_wait_set(carve: &Carve, capacity: u16) -> NonNull<KernelObjectHeader>
{
    use crate::cap::object::{ObjectType, WaitSetObject};
    use crate::cap::retype::{WAIT_SET_MEMBERS_OFFSET, wait_set_ring_offset};
    use crate::ipc::wait_set::{WaitSetMember, WaitSetState};

    let state = carve.field::<WaitSetState>(core::mem::size_of::<WaitSetObject>() as u64);
    let members = carve.field::<WaitSetMember>(WAIT_SET_MEMBERS_OFFSET);
    let ring = carve.field::<u16>(wait_set_ring_offset(u64::from(capacity)));
    // SAFETY: capacity is in range (`wait_set_capacity`); members and ring lie
    // in the carved bytes, sized for them, unaliased, and living as long as the
    // state.
    let initial = unsafe { WaitSetState::new(capacity, members, ring) };
    // SAFETY: state lies in the carved bytes, aligned and the caller's alone.
    unsafe { core::ptr::write(state, initial) };
    // SAFETY: forwarded contract; WaitSetObject holds its header first.
    unsafe {
        write_wrapper(
            carve,
            WaitSetObject {
                header: KernelObjectHeader::with_ancestor(ObjectType::WaitSet, carve.source),
                state,
            },
        )
    }
}

/// An address space. Its slab:
///
/// - page 0, the wrapper page: [`AddressSpaceObject`] at offset 0, then the
///   [`AddressSpace`] it wraps and that space's active-CPU words
///   (`AddressSpace::attach_active_cpus`);
/// - page 1, the root page table, whose kernel half is copied from the active
///   root;
/// - the rest, the page-table growth pool, drawn on demand for intermediate
///   levels.
///
/// The slab is the pool's first donation, so the space's teardown returns all
/// of it.
///
/// [`AddressSpaceObject`]: crate::cap::object::AddressSpaceObject
/// [`AddressSpace`]: crate::mm::address_space::AddressSpace
///
/// # Errors
/// As for [`NewObject::build`].
///
/// # Safety
/// As for [`NewObject::build`]; `pages` is the slab's length, at least
/// [`ASPACE_RESERVED_PAGES`].
#[cfg(not(test))]
unsafe fn build_address_space(
    carve: &Carve,
    pages: u64,
) -> Result<NonNull<KernelObjectHeader>, SyscallError>
{
    use crate::cap::object::{AddressSpaceObject, ObjectType, PagePool};
    use crate::mm::address_space::AddressSpace;
    use core::sync::atomic::AtomicU64;

    const {
        assert!(
            core::mem::size_of::<AddressSpaceObject>()
                .is_multiple_of(core::mem::align_of::<AddressSpace>())
        );
        assert!(
            core::mem::size_of::<AddressSpaceObject>() + core::mem::size_of::<AddressSpace>()
                <= PAGE_SIZE
        );
    }
    let space = carve.field::<AddressSpace>(core::mem::size_of::<AddressSpaceObject>() as u64);
    // Page 1 of the slab, inside the region.
    let root_phys = carve
        .memory
        .base
        .wrapping_add(carve.offset)
        .wrapping_add(PAGE_SIZE as u64);
    // SAFETY: root_phys is a page of the slab, the caller's alone.
    let initial = unsafe { AddressSpace::new_user_with_root(root_phys) };
    // SAFETY: space lies in the wrapper page, aligned (asserted above) and the
    // caller's alone.
    unsafe { core::ptr::write(space, initial) };
    // SAFETY: the space just written is the last thing in the wrapper page,
    // which holds its active-CPU words (ACTIVE_CPU_WORDS_FIT); nothing else
    // references it and no CPU has it active.
    unsafe { AddressSpace::attach_active_cpus(space) };
    // SAFETY: forwarded contract; AddressSpaceObject holds its header first.
    let header = unsafe {
        write_wrapper(
            carve,
            AddressSpaceObject {
                header: KernelObjectHeader::with_ancestor(ObjectType::AddressSpace, carve.source),
                address_space: space,
                pt_growth_budget_bytes: AtomicU64::new(0),
                pt_pool: PagePool::new(),
                demote_head_phys: AtomicU64::new(0),
                deferred_next: core::ptr::null_mut(),
            },
        )
    };
    let pool_pages = pages.saturating_sub(ASPACE_RESERVED_PAGES);
    // SAFETY: the object just written, whose slab no donation records yet; the
    // carve's lease is the donation's; no lock is held.
    unsafe { PoolOwner::AddressSpace(header.cast()).add_donation(carve, pages, pool_pages) }?;
    Ok(header)
}

/// A `CSpace`. Its slab:
///
/// - page 0, the wrapper page: [`CSpaceKernelObject`] at offset 0, then the
///   [`CSpace`] directory it wraps;
/// - the rest, the slot-page pool, drawn on demand by `CSpace::grow`.
///
/// The slab is the pool's first donation, so the `CSpace`'s teardown returns
/// all of it.
///
/// [`CSpaceKernelObject`]: crate::cap::object::CSpaceKernelObject
/// [`CSpace`]: crate::cap::cspace::CSpace
///
/// # Errors
/// `OutOfMemory` when every id of the `CSpace` registry is live.
///
/// # Safety
/// As for [`NewObject::build`]; `pages` is the slab's length, at least
/// [`CSPACE_RESERVED_PAGES`].
#[cfg(not(test))]
unsafe fn build_cspace(
    carve: &Carve,
    pages: u64,
) -> Result<NonNull<KernelObjectHeader>, SyscallError>
{
    use crate::cap::cspace::CSpace;
    use crate::cap::object::{CSpaceKernelObject, ObjectType};

    const {
        assert!(
            core::mem::size_of::<CSpaceKernelObject>()
                .is_multiple_of(core::mem::align_of::<CSpace>())
        );
        assert!(
            core::mem::size_of::<CSpaceKernelObject>() + core::mem::size_of::<CSpace>()
                <= PAGE_SIZE
        );
    }
    let wrapper = carve.field::<CSpaceKernelObject>(0);
    let directory = carve.field::<CSpace>(core::mem::size_of::<CSpaceKernelObject>() as u64);

    // The registry arena backs one id per DRAM page, so ids do not run out
    // while the caller's pages still pay for this `CSpace`.
    let id = crate::cap::alloc_cspace_id().ok_or(SyscallError::OutOfMemory)?;
    // SAFETY: directory lies in the wrapper page, aligned (asserted above) and
    // the caller's alone.
    unsafe { CSpace::write_new(directory, id) };
    // SAFETY: forwarded contract; CSpaceKernelObject holds its header first.
    let header = unsafe {
        write_wrapper(
            carve,
            CSpaceKernelObject::new(
                KernelObjectHeader::with_ancestor(ObjectType::CSpaceObj, carve.source),
                directory,
            ),
        )
    };
    // The back-pointer through which `CSpace::grow` reaches the pool.
    // SAFETY: directory was just constructed.
    unsafe { (*directory).set_kobj(wrapper) };

    let pool_pages = pages.saturating_sub(CSPACE_RESERVED_PAGES);
    // SAFETY: the object just written, whose slab no donation records yet; the
    // carve's lease is the donation's; no lock is held.
    let donated =
        unsafe { PoolOwner::CSpace(header.cast()).add_donation(carve, pages, pool_pages) };
    // Registered last, so that every failure before it leaves nothing that
    // names the slab.
    let registered = donated.and_then(|()| {
        crate::cap::register_cspace(id, directory).map_err(|()| SyscallError::OutOfMemory)
    });
    if let Err(e) = registered
    {
        // An id drawn and never registered goes back, or the registry leaks
        // one per failed create.
        crate::cap::free_cspace_id(id);
        return Err(e);
    }
    Ok(header)
}

/// An object that owns a growth pool, as `SYS_POOL_DONATE` names it.
#[cfg(not(test))]
#[derive(Clone, Copy)]
enum PoolOwner
{
    AddressSpace(NonNull<crate::cap::object::AddressSpaceObject>),
    CSpace(NonNull<crate::cap::object::CSpaceKernelObject>),
}

#[cfg(not(test))]
impl PoolOwner
{
    /// The pool owner `target` names: an address space through `MAP`, a
    /// `CSpace` through `INSERT`.
    ///
    /// # Errors
    /// `InvalidCapability` for any other type, `InsufficientRights` without
    /// the right.
    fn of(target: &super::PinnedCap) -> Result<Self, SyscallError>
    {
        use crate::cap::slot::{AsRights, CapTag, CsRights};

        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "only these two types own a growth pool; every other tag is refused the same \
                      way, a new one included"
        )]
        match target.tag
        {
            CapTag::AddressSpace => Ok(Self::AddressSpace(
                target.object_with(AsRights::MAP)?.cast(),
            )),
            CapTag::CSpace => Ok(Self::CSpace(target.object_with(CsRights::INSERT)?.cast())),
            _ => Err(SyscallError::InvalidCapability),
        }
    }

    /// Record `carve`, `total_pages` long, as a donation to the pool and seed
    /// its last `pool_pages` pages.
    ///
    /// # Errors
    /// `OutOfMemory` when there is no record space and the donation cannot
    /// supply it (`PagePool::add_donation`); nothing is then recorded.
    ///
    /// # Safety
    /// The owner is live, no other donation records these bytes, and no lock is
    /// held. On success the pool owns the bytes and the carve's lease.
    unsafe fn add_donation(
        self,
        carve: &Carve,
        total_pages: u64,
        pool_pages: u64,
    ) -> Result<(), SyscallError>
    {
        let (source, base, offset) = (carve.source, carve.memory.base, carve.offset);
        match self
        {
            Self::AddressSpace(owner) =>
            {
                // SAFETY: the owner is live (contract).
                let owner = unsafe { owner.as_ref() };
                // SAFETY: the carve is a successful retype from `source`, whose
                // lease it holds, and no lock is held (contract).
                unsafe { owner.add_donation(source, base, offset, total_pages, pool_pages) }
            }
            Self::CSpace(owner) =>
            {
                // SAFETY: as above.
                let owner = unsafe { owner.as_ref() };
                // SAFETY: as above.
                unsafe { owner.add_donation(source, base, offset, total_pages, pool_pages) }
            }
        }
        .map_err(|()| SyscallError::OutOfMemory)
    }
}

/// `SYS_POOL_DONATE` (8): give pages of a Memory cap to the growth pool of an
/// address space or a `CSpace`.
///
/// arg0 = Memory capability handle (generation-checked; must carry `RETYPE`).
/// arg1 = `AddressSpace` (`MAP`) or `CSpace` (`INSERT`) capability handle
///        (generation-checked).
/// arg2 = pages to carve, at least 1.
///
/// Returns 0. Contract: core/kernel/docs/syscalls.md § `SYS_POOL_DONATE`;
/// record-page bookkeeping: core/kernel/docs/capability-internals.md
/// § Donation Records.
#[cfg(not(test))]
pub fn sys_pool_donate(tf: UserFrame) -> Result<u64, SyscallError>
{
    let pages = tf.arg(2);
    let raw_bytes = slab_bytes(pages, 1).ok_or(SyscallError::InvalidArgument)?;

    let cspace = super::running_cspace()?;
    // SAFETY: cspace is the running thread's bound CSpace; no lock is held.
    let source = unsafe { MemorySource::resolve(cspace, tf.arg(0)) }?;
    // SAFETY: as above.
    let target = unsafe { super::pin_slot(cspace, tf.arg(1)) }?;
    let owner = PoolOwner::of(&target)?;

    let carve = Carve::take(&source, raw_bytes)?;
    // SAFETY: `target` pins the owner for the call; the carve is this call's
    // alone; no lock is held.
    if let Err(e) = unsafe { owner.add_donation(&carve, pages, pages) }
    {
        // SAFETY: nothing recorded the bytes; no lock is held.
        unsafe { carve.give_back() };
        return Err(e);
    }
    Ok(0)
}

// ── Test stubs ─────────────────────────────────────────────────────────────────
// Host test builds call no handler; the stubs keep the module's signatures.

#[cfg(test)]
pub fn sys_cap_create(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_pool_donate(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
mod tests
{
    use super::{ASPACE_RESERVED_PAGES, CSPACE_RESERVED_PAGES, NewObject, PAGE_SIZE};
    use syscall::{EVENT_QUEUE_MAX_CAPACITY, SyscallError, WAIT_SET_MAX_MEMBERS};

    // The type argument as its register carries it.
    const ENDPOINT: u64 = syscall::CAP_TAG_ENDPOINT as u64;
    const NOTIFICATION: u64 = syscall::CAP_TAG_NOTIFICATION as u64;
    const EVENT_QUEUE: u64 = syscall::CAP_TAG_EVENT_QUEUE as u64;
    const WAIT_SET: u64 = syscall::CAP_TAG_WAIT_SET as u64;
    const ADDRESS_SPACE: u64 = syscall::CAP_TAG_ADDRESS_SPACE as u64;
    const CSPACE: u64 = syscall::CAP_TAG_CSPACE as u64;

    /// A type's tag, a size in its range, and what that size decodes to.
    const CREATABLE: [(u64, u64, NewObject); 6] = [
        (ENDPOINT, 0, NewObject::Endpoint),
        (NOTIFICATION, 0, NewObject::Notification),
        (
            EVENT_QUEUE,
            8,
            NewObject::EventQueue {
                capacity: 8,
                observers: 0,
            },
        ),
        (WAIT_SET, 4, NewObject::WaitSet { capacity: 4 }),
        (
            ADDRESS_SPACE,
            ASPACE_RESERVED_PAGES,
            NewObject::AddressSpace {
                pages: ASPACE_RESERVED_PAGES,
            },
        ),
        (
            CSPACE,
            CSPACE_RESERVED_PAGES,
            NewObject::CSpace {
                pages: CSPACE_RESERVED_PAGES,
            },
        ),
    ];

    fn refused(object_type: u64, anchor: u64, size: u64, observers: u64) -> bool
    {
        NewObject::from_args(object_type, anchor, size, observers)
            == Err(SyscallError::InvalidArgument)
    }

    // Defect guarded: a type tag that builds another type's object, or a type
    // userspace cannot retype through this call accepted by it.
    #[test]
    fn every_creatable_type_decodes_to_its_own_object_and_no_other_type_decodes()
    {
        for (tag, size, object) in CREATABLE
        {
            assert_eq!(NewObject::from_args(tag, 0, size, 0), Ok(object));
        }
        for tag in [
            0,
            u64::from(syscall::CAP_TAG_MEMORY),
            8,
            0x1_0000_0003,
            u64::MAX,
        ]
        {
            assert!(refused(tag, 0, 0, 0), "type {tag:#x}");
            assert!(refused(tag, 0, 2, 0), "type {tag:#x}");
        }
    }

    // Defect guarded: an anchor accepted for a type whose teardown the creator
    // sizes, which would put that teardown in the anchor owner's revoke; or
    // refused for the two types that take one.
    #[test]
    fn only_an_endpoint_and_a_notification_take_an_anchor()
    {
        for (tag, size, object) in CREATABLE
        {
            let anchored = NewObject::from_args(tag, 7, size, 0);
            if matches!(object, NewObject::Endpoint | NewObject::Notification)
            {
                assert_eq!(anchored, Ok(object));
            }
            else
            {
                assert_eq!(anchored, Err(SyscallError::InvalidArgument), "type {tag}");
            }
        }
    }

    // Defect guarded: an argument the type does not use silently ignored, so a
    // caller that swaps two arguments gets an object it did not describe.
    #[test]
    fn an_argument_the_type_does_not_use_must_be_zero()
    {
        for (tag, size, object) in CREATABLE
        {
            if !matches!(object, NewObject::EventQueue { .. })
            {
                assert!(refused(tag, 0, size, 1), "observers for type {tag}");
            }
        }
        assert!(refused(ENDPOINT, 0, 1, 0));
        assert!(refused(NOTIFICATION, 0, 1, 0));
    }

    // Defect guarded: a register narrowed before its range check, which passes
    // a 64-bit size whose low bits are in range, or a size outside the type's
    // range accepted.
    #[test]
    fn a_size_outside_the_range_of_its_type_is_refused_on_the_whole_register()
    {
        let max = u64::from(EVENT_QUEUE_MAX_CAPACITY);
        assert_eq!(
            NewObject::from_args(EVENT_QUEUE, 0, max, max),
            Ok(NewObject::EventQueue {
                capacity: EVENT_QUEUE_MAX_CAPACITY,
                observers: EVENT_QUEUE_MAX_CAPACITY,
            })
        );
        for size in [0, max + 1, 0x1_0000_0001, u64::MAX]
        {
            assert!(refused(EVENT_QUEUE, 0, size, 0), "ring {size:#x}");
        }
        for observers in [max + 1, 0x1_0000_0000, u64::MAX]
        {
            assert!(
                refused(EVENT_QUEUE, 0, 8, observers),
                "observers {observers:#x}"
            );
        }

        assert_eq!(
            NewObject::from_args(WAIT_SET, 0, u64::from(WAIT_SET_MAX_MEMBERS), 0),
            Ok(NewObject::WaitSet { capacity: 1024 })
        );
        for size in [0, u64::from(WAIT_SET_MAX_MEMBERS) + 1, 0x1_0000_0001]
        {
            assert!(refused(WAIT_SET, 0, size, 0), "members {size:#x}");
        }

        // The first page count whose bytes do not fit a u64.
        let overflow = u64::MAX / PAGE_SIZE as u64 + 1;
        for (tag, least) in [
            (ADDRESS_SPACE, ASPACE_RESERVED_PAGES),
            (CSPACE, CSPACE_RESERVED_PAGES),
        ]
        {
            for size in [least - 1, overflow, u64::MAX]
            {
                assert!(refused(tag, 0, size, 0), "type {tag}, pages {size:#x}");
            }
        }
    }
}
