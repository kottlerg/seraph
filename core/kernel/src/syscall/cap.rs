// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/cap.rs

//! Capability syscall handlers: derive, move, delete, revoke, inspect, and the
//! creation of a thread. The other objects are created by `syscall::create`.

#![cfg_attr(
    not(test),
    expect(
        clippy::cast_possible_truncation,
        reason = "the u64→usize cast of the Thread save-area byte count (`sys_cap_create_thread`) \
                  is lossless: usize is 64 bits on every target; the casts are in the \
                  cfg(not(test)) handlers, so the lint fires outside the host test build alone"
    )
)]

#[cfg(not(test))]
use super::UserFrame;
// The host-test stubs keep the arch frame type in their signatures.
#[cfg(test)]
use crate::arch::current::trap_frame::TrapFrame;
use syscall::SyscallError;

#[cfg(not(test))]
use super::current_tcb;

/// Resolve the source handle of a derive: verify that the slot is non-null
/// and that the handle's generation matches the slot's, rejecting a stale
/// handle to a recycled slot (#349), and pin the object the slot names
/// (`super::pin_slot`). The caller holds the pin across the reference it takes
/// for the new slot, so that increment never lands on a freed object, and
/// revalidates the slot under `DERIVATION_LOCK` before it links the new slot
/// ([`insert_beneath`]).
///
/// # Errors
/// `InvalidCapability` for a null, stale, or object-less slot.
///
/// # Safety
/// As for `super::pin_slot`: `cspace` is the running thread's bound `CSpace`,
/// and no lock is held.
#[cfg(not(test))]
unsafe fn resolve_src_cap(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
) -> Result<super::PinnedCap, SyscallError>
{
    // SAFETY: forwarded caller contract.
    let pin = unsafe { super::pin_slot(cspace, handle) }?;
    if pin.object.is_none()
    {
        return Err(SyscallError::InvalidCapability);
    }
    Ok(pin)
}

/// Revalidate `handle`'s slot under `DERIVATION_LOCK` before its object is
/// touched or the tree is edited around it: same tag-bearing occupancy, same
/// generation, same `object`, no pin in flight
/// (`core/kernel/docs/capability-internals.md` § Global Derivation Lock).
///
/// # Errors
///
/// `InvalidCapability` when the slot no longer holds the resolved cap;
/// `InvalidState` when the slot is pinned by an in-flight revoke, move, or IPC
/// capability transfer (transient — retry after that operation completes).
///
/// # Safety
///
/// `cspace` must be a valid `CSpace` pointer; the caller must hold
/// `DERIVATION_LOCK` (write).
#[cfg(not(test))]
pub(super) unsafe fn revalidate_src_under_lock(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
    object: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
) -> Result<(), SyscallError>
{
    // SAFETY: caller contract.
    let slot = unsafe { (*cspace).slot(syscall::cap_handle_index(handle)) }
        .ok_or(SyscallError::InvalidCapability)?;
    if slot.tag() == crate::cap::slot::CapTag::Null
        || slot.generation() != syscall::cap_handle_gen(handle)
        || slot.object() != Some(object)
    {
        return Err(SyscallError::InvalidCapability);
    }
    if slot.pinned()
    {
        return Err(SyscallError::InvalidState);
    }
    Ok(())
}

/// The capability a new one is linked beneath: its handle in `cspace`, and the
/// object that handle named when the caller resolved it.
#[cfg(not(test))]
pub(super) struct DerivationParent
{
    pub cspace: *mut crate::cap::cspace::CSpace,
    pub handle: u64,
    pub object: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
}

/// What a new capability slot holds.
#[cfg(not(test))]
pub(super) struct NewCap
{
    pub tag: crate::cap::slot::CapTag,
    pub rights: crate::cap::slot::Rights,
    pub badge: u64,
    pub object: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
}

/// Insert `new` into `dest`, linked beneath `parent` in the derivation tree,
/// and return its handle in `dest`.
///
/// The parent is revalidated, and the slot inserted and linked, in one
/// `DERIVATION_LOCK` hold (`dest`'s lock nested per the documented order). The
/// parent was resolved unlocked: a delete, move, or revoke batch may have
/// freed its slot meanwhile, and a link under a freed parent is dropped, which
/// would leave the new capability a derivation root outside every ancestor's
/// revoke reach. A capability reachable through `dest` but not yet linked could
/// be moved out by a sibling, and a move carries whatever derivation position
/// it finds, so the capability would leave the parent's revoke reach for good.
/// Every occupied-to-free transition holds the lock, so neither can interleave
/// once the parent revalidates. The new slot is fresh and childless, so the
/// link cannot close a cycle.
///
/// On an error nothing was inserted, and the caller still owns the reference
/// `new.object` carries.
///
/// # Errors
/// As for [`revalidate_src_under_lock`], and the insert's `OutOfMemory` and
/// `QuotaExceeded`.
///
/// # Safety
/// `parent.cspace` is the running thread's bound `CSpace`; `dest` is that
/// `CSpace`, or one the caller pins; `new.object` is a live object of
/// `new.tag`'s type, with a reference for the slot; no lock is held.
#[cfg(not(test))]
pub(super) unsafe fn insert_beneath(
    parent: &DerivationParent,
    dest: *mut crate::cap::cspace::CSpace,
    new: &NewCap,
) -> Result<u64, SyscallError>
{
    use crate::cap::slot::SlotId;

    let parent_index = core::num::NonZeroU32::new(syscall::cap_handle_index(parent.handle))
        .ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: live for the call (contract).
    let parent_cspace_id = unsafe { (*parent.cspace).id() };
    // SAFETY: live for the call (contract); its slots are shared through its
    // lock.
    let dest = unsafe { &*dest };

    crate::cap::DERIVATION_LOCK.write_lock();
    // SAFETY: parent.cspace is live (contract); DERIVATION_LOCK is held.
    let parent_holds =
        unsafe { revalidate_src_under_lock(parent.cspace, parent.handle, parent.object) };
    let inserted = parent_holds.and_then(|()| {
        // SAFETY: lock_raw pairs with the unlock_raw below.
        let saved = unsafe { dest.lock.lock_raw() };
        // The handle is read in the insert's hold: a later read could carry the
        // generation of a sibling's refill of the slot.
        let inserted = dest
            .insert_cap(new.tag, new.rights, new.badge, new.object)
            .map(|index| (index, dest.cap_handle(index)));
        // SAFETY: paired with the lock_raw above.
        unsafe { dest.lock.unlock_raw(saved) };
        inserted.map_err(SyscallError::from)
    });
    if let Ok((index, _)) = inserted
    {
        let above = SlotId::current(parent_cspace_id, parent_index);
        let below = SlotId::current(dest.id(), index);
        // SAFETY: DERIVATION_LOCK held; the parent revalidated and the child
        // was inserted under this hold, so both ends resolve.
        let linked = unsafe { crate::cap::derivation::link_child(above, below) };
        debug_assert!(linked, "derivation link dropped under DERIVATION_LOCK");
    }
    crate::cap::DERIVATION_LOCK.write_unlock();
    inserted.map(|(_, handle)| handle)
}

/// The `CSpace` a capability names as the receiver of another, and the pin
/// that keeps it live for the call.
#[cfg(not(test))]
struct Receiver
{
    cspace: *mut crate::cap::cspace::CSpace,
    _pin: super::PinnedCap,
}

/// Resolve the destination argument of a derive or a move: a `CSpace`
/// capability with `INSERT`.
///
/// # Errors
/// As for `super::lookup_cap`.
///
/// # Safety
/// As for `super::lookup_cap`.
#[cfg(not(test))]
unsafe fn resolve_receiver(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
) -> Result<Receiver, SyscallError>
{
    use crate::cap::object::CSpaceKernelObject;
    use crate::cap::slot::CsRights;

    // SAFETY: forwarded caller contract.
    let pin = unsafe { super::lookup_cap(cspace, handle, CsRights::INSERT) }?;
    let object = pin.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: the tag is CSpace, whose object holds its header at offset 0; the
    // pin keeps it live, so its teardown has not begun and `cspace` is set.
    let receiver = unsafe { object.cast::<CSpaceKernelObject>().as_ref() }.cspace;
    Ok(Receiver {
        cspace: receiver,
        _pin: pin,
    })
}

/// Physical address of byte `offset` of `memory`'s region.
///
/// `offset` lies inside the region (a `retype_allocate` return, or a window
/// `mappings_window` checked against `memory.size`), and a Memory object's
/// region lies inside the physical address space, so the sum never wraps.
#[cfg(not(test))]
fn region_phys(memory: &crate::cap::object::MemoryObject, offset: u64) -> u64
{
    memory.base.wrapping_add(offset)
}

/// Pointer to byte `offset` of the retype slot whose direct-map address is
/// `block_virt`.
///
/// `offset` lies inside the slot, which lies in the kernel direct map, so the
/// sum never wraps.
#[cfg(not(test))]
fn slot_field<T>(block_virt: u64, offset: u64) -> *mut T
{
    block_virt.wrapping_add(offset) as *mut T
}

/// `SYS_CAP_CREATE_THREAD` (10): create a new Thread object.
///
/// arg0 = Memory capability handle (generation-checked; must have RETYPE);
///        supplies the Thread slot (`sched::thread_slot::thread_slot_bytes`,
///        `SystemInfoType::ThreadRetypeBytes`).
/// arg1 = `AddressSpace` capability handle (generation-checked; must have MAP).
/// arg2 = `CSpace` capability handle (generation-checked; must have INSERT).
/// arg3 = `SchedControl` capability handle (generation-checked), or 0.
/// arg4 = the thread's priority, or 0.
/// arg5 = the thread's IPC buffer page (page-aligned user address), or 0.
///
/// Creation priority rules (floor without a `SchedControl` cap, band-checked
/// with one): `core/kernel/docs/syscalls.md` § `SYS_CAP_CREATE_THREAD`.
///
/// Allocates a kernel stack and a TCB in `Created` state, bound to the
/// provided address space and `CSpace`. Inserts a cap with
/// `CONTROL | OBSERVE | UPCALL` rights into the caller's `CSpace`. Returns the
/// Thread cap handle.
#[cfg(not(test))]
#[expect(
    clippy::too_many_lines,
    reason = "the TCB is constructed field by field in place, and the registration, revalidation, \
              and rollback must stay in one sequence"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the `ThreadControlBlock` value (over 1 KiB, a 576 B `Message` in it) written into the \
              new thread's slot, with its `Message::default()`; on the 16 KiB kernel stack of \
              the calling thread"
)]
pub fn sys_cap_create_thread(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::arch::current::trap_frame::TrapFrame as ArchTF;
    use crate::cap::object::{
        KernelObjectHeader, MemoryObject, ObjectType, SchedControlObject, ThreadObject,
    };
    use crate::cap::retype::{dispatch_for, retype_allocate, retype_free};
    use crate::cap::slot::{AsRights, CsRights, MemRights, SchedRights, ThreadRights};
    use crate::ipc::fault::InheritedBindings;
    use crate::ipc::message::Message;
    use crate::mm::PAGE_SIZE;
    use crate::mm::paging::phys_to_virt;
    use crate::sched::alloc_thread_id;
    use crate::sched::thread::{IpcThreadState, ThreadControlBlock, ThreadState};
    use crate::sched::thread_slot::{EXTENDED_OFFSET, STACK_OFFSET, WRAPPER_OFFSET};
    use crate::sched::{AFFINITY_ANY, KERNEL_STACK_PAGES, quantum_ticks};
    use core::ptr::NonNull;
    use syscall::{PRIORITY_MAX, PRIORITY_MIN};

    // TRAMPOLINE_FRAME_SIZE: reserved gap between trampoline's starting RSP and the
    // TrapFrame base. 512 bytes is sufficient for the minimal C frame.
    const TRAMPOLINE_FRAME_SIZE: u64 = 512;

    let memory_idx = tf.arg(0);
    let as_idx = tf.arg(1);
    let cs_idx = tf.arg(2);
    let sched_idx = tf.arg(3);
    // Kept as u64 until range-checked: an `as u8` here would wrap 256 to 0
    // and silently select the band floor.
    let priority_arg = tf.arg(4);
    // The page is checked here, once: the IPC paths copy parts of it with no
    // further check.
    let ipc_buffer = match tf.arg(5)
    {
        0 => None,
        virt => Some(crate::mm::user_span::UserPage::new(virt)?),
    };

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // Resolve the source Memory cap; consumes the Thread slot (1 guard page +
    // 4 kstack pages + 1 wrapper/TCB page + the FPU/SIMD/V save-area pages,
    // `sched::thread_slot::thread_slot_bytes`).
    // SAFETY: caller_cspace validated non-null above.
    let memory_slot_ref =
        unsafe { super::lookup_cap(caller_cspace, memory_idx, MemRights::RETYPE)? };
    let memory_obj_nn = memory_slot_ref
        .object
        .ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: lookup_cap returned a live Memory slot.
    let memory = unsafe { &*memory_obj_nn.as_ptr().cast::<MemoryObject>() };

    // Resolve AddressSpace cap.
    // SAFETY: caller_cspace validated non-null above.
    let as_slot = unsafe { super::lookup_cap(caller_cspace, as_idx, AsRights::MAP) }?;
    // The pinned object pointer: what the TCB binds below and what the
    // post-registration revalidation compares against (`as_slot` is the
    // snapshot `lookup_cap` read in the slot's read section, or under the
    // CSpace lock on its fallback; the slot itself may change).
    let as_object = as_slot.object;
    let as_ptr = {
        use crate::cap::object::AddressSpaceObject;
        let obj = as_object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: cap tag confirmed AddressSpace; object pointer is valid.
        let as_obj = unsafe { &*(obj.as_ptr().cast::<AddressSpaceObject>()) };
        as_obj.address_space
    };

    // Resolve CSpace cap.
    // SAFETY: caller_cspace validated non-null above.
    let cs_slot = unsafe { super::lookup_cap(caller_cspace, cs_idx, CsRights::INSERT) }?;
    let cs_object = cs_slot.object;
    let new_cs_ptr = {
        use crate::cap::object::CSpaceKernelObject;
        let obj = cs_object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: cap tag confirmed CSpace; object pointer is valid.
        let cs_obj = unsafe { &*(obj.as_ptr().cast::<CSpaceKernelObject>()) };
        cs_obj.cspace
    };
    // The registry identity stamped into the TCB. Two unsynchronised reads;
    // the post-registration lookup below (`bound`) proves the object never
    // reached refcount 0 between here and the bind, so it was neither
    // unregistered nor re-epoched and the pair still names it.
    // SAFETY: new_cs_ptr is the live CSpace of the object resolved above.
    let new_cs_id = unsafe { (*new_cs_ptr).id() };
    let new_cs_epoch = crate::cap::registry_epoch(new_cs_id);

    // Resolve the creation priority (validated before any allocation).
    let creation_priority = if sched_idx == 0
    {
        if priority_arg != 0
        {
            return Err(SyscallError::InvalidArgument);
        }
        PRIORITY_MIN
    }
    else
    {
        // Presence-only cap — no rights bit to check.
        // SAFETY: caller_cspace validated non-null above.
        let sched_slot = unsafe { super::lookup_cap(caller_cspace, sched_idx, SchedRights::NONE) }?;
        let sched_obj = sched_slot.object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: tag confirmed SchedControl; pointer is a valid SchedControlObject.
        let sched = unsafe { &*(sched_obj.as_ptr().cast::<SchedControlObject>()) };
        if priority_arg == 0
        {
            sched.min
        }
        else
        {
            if priority_arg > u64::from(PRIORITY_MAX)
            {
                return Err(SyscallError::InvalidArgument);
            }
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded by PRIORITY_MAX above"
            )]
            let priority = priority_arg as u8;
            if priority < sched.min || priority > sched.max
            {
                return Err(SyscallError::InsufficientRights);
            }
            priority
        }
    };

    // A thread created in its creator's own address space starts with the
    // creator's fault handlers, which serve the space it runs in; one created
    // in another space with none (core/kernel/docs/syscalls.md
    // § `SYS_CAP_CREATE_THREAD`). Every return below before the TCB owns them
    // drops the references.
    // SAFETY: tcb is the running thread; its address space binding is set at
    // creation and never changes.
    let bindings = if core::ptr::eq(unsafe { (*tcb).address_space }, as_ptr)
    {
        // SAFETY: tcb is the running thread's live TCB; no lock is held.
        unsafe { InheritedBindings::of(tcb) }?
    }
    else
    {
        InheritedBindings::NONE
    };

    // Reserve the slot from the source Memory cap
    // (`sched::thread_slot::thread_slot_bytes`). Layout (`sched::thread_slot`):
    //   page 0              — the guard, unmapped from the direct map below
    //   pages 1..4 (16 KiB) — kstack
    //   page 5              — ThreadObject followed by TCB (at size_of::<ThreadObject>())
    //   pages 6..           — per-thread FPU/SIMD/V save area, one page or more
    //   last page           — with shadow stacks on, the shadow stack
    let entry = dispatch_for(ObjectType::Thread, 0).ok_or(SyscallError::InvalidArgument)?;
    let extended_bytes = crate::sched::thread_slot::extended_area_bytes();
    debug_assert_eq!(
        entry.raw_bytes,
        crate::sched::thread_slot::thread_slot_bytes()
    );
    let offset = retype_allocate(memory, entry.raw_bytes)?;
    let block_phys = region_phys(memory, offset);
    let block_virt = phys_to_virt(block_phys);

    // The thread's shadow stack, laid out while the page is ordinary memory,
    // to enter at the trampoline its first switch-in jumps to.
    let shadow_phys = crate::sched::thread_slot::shadow_page(block_phys);
    let shadow_stack = shadow_phys.map(|phys| {
        // SAFETY: the page is this call's fresh slot's last, owned here and
        // writable through the direct map until the hole below.
        unsafe {
            crate::arch::current::shadow_stack::init_stack(
                phys_to_virt(phys),
                crate::sched::user_thread_trampoline as *const () as u64,
            )
        }
    });

    // Unmap the guard page below the stack from the direct map, so an
    // overflow faults instead of writing below the slot, and make the shadow
    // stack's page one.
    // SAFETY: after SMP bringup, with no lock held; the guard is this call's
    // fresh slot page, which nothing reaches until the reclaim closes it, and
    // the shadow page another, which nothing but the thread's shadow stack
    // writes until then; the returned epoch is stamped in the new TCB's
    // guard_epoch below, before the thread can be enqueued.
    let Ok(guard_epoch) = (unsafe { crate::mm::stack_guard::hole(block_phys, shadow_phys) })
    else
    {
        // SAFETY: this call's own `retype_allocate` return, holding no object.
        unsafe { retype_free(memory, offset, entry.raw_bytes) };
        return Err(SyscallError::OutOfMemory);
    };

    // Offsets inside the slot, which lies in the kernel direct map.
    let kstack_virt = block_virt.wrapping_add(STACK_OFFSET);
    let kstack_top = block_virt.wrapping_add(WRAPPER_OFFSET);
    // Paint the kernel stack for the depth report (crate::stack_depth): a full
    // overwrite of the stack pages, so their previous content never reaches
    // the thread.
    // SAFETY: the retype slot's KERNEL_STACK_PAGES pages above the guard are
    // this new thread's stack, exclusively owned here; no thread runs on them
    // yet.
    unsafe { crate::stack_depth::paint(kstack_virt, KERNEL_STACK_PAGES * PAGE_SIZE) };
    let thread_obj_ptr = kstack_top as *mut ThreadObject;
    let tcb_offset = core::mem::size_of::<ThreadObject>() as u64;
    // Inside the wrapper page, so inside the slot.
    let tcb_ptr = kstack_top.wrapping_add(tcb_offset) as *mut ThreadControlBlock;
    // Per-thread FPU/SIMD/V save area: its pages directly after the wrapper
    // page, holding the initial extended state the thread's first FP/SIMD/V
    // use restores. The area's lifecycle is the Thread retype slot's;
    // `retype_free` reclaims it wholesale, so no separate free path is
    // needed.
    let extended_area = slot_field::<u8>(block_virt, EXTENDED_OFFSET);
    // SAFETY: extended_area points at the freshly-retyped save-area pages,
    // `extended_bytes` of them (the boot CPU's save-area size)
    // below the shadow-stack page or at the end of the slot, exclusively
    // owned by this TCB construction.
    unsafe {
        crate::arch::current::fpu::init_save_area(extended_area, extended_bytes as usize);
    }

    // Build the initial SavedState. The "entry point" is the user_thread_trampoline
    // so that when schedule() first switches to this thread, switch() jumps to
    // the trampoline instead of address 0. The trampoline calls return_to_user
    // with the TrapFrame SYS_THREAD_WRITE_REGS writes.
    //
    // The TrapFrame will be placed at kstack_top - sizeof(TrapFrame) by
    // SYS_THREAD_WRITE_REGS. Set the trampoline's initial RSP BELOW the TrapFrame
    // so the trampoline's C stack frame cannot overwrite TrapFrame fields.
    let tf_size = core::mem::size_of::<ArchTF>() as u64;
    // Below the kernel-half `kstack_top` by less than the stack's size.
    let trampoline_rsp = kstack_top
        .wrapping_sub(tf_size)
        .wrapping_sub(TRAMPOLINE_FRAME_SIZE);
    let mut saved = crate::arch::current::context::new_state(
        crate::sched::user_thread_trampoline as *const () as u64,
        trampoline_rsp,
        0,
        crate::arch::ThreadKind::User,
    );
    crate::arch::current::context::set_stack_floor(&mut saved, kstack_virt);
    if let Some(stack) = shadow_stack
    {
        crate::arch::current::context::set_shadow_stack(&mut saved, stack);
    }

    let ancestor = memory_obj_nn;

    // SAFETY: tcb_ptr is inside the freshly-allocated retype slot, exclusively
    // owned here. The wrapper and the TCB land on page 5 of the slot, so they
    // are 8-byte aligned. The kstack pages are painted above
    // (`stack_depth::paint`), and `kstack_top` excludes the wrapper page.
    unsafe {
        core::ptr::write(
            tcb_ptr,
            ThreadControlBlock {
                state: ThreadState::Created,
                priority: core::sync::atomic::AtomicU8::new(creation_priority),
                slice_remaining: quantum_ticks(creation_priority),
                lent_turn: core::sync::atomic::AtomicU64::new(0),
                cpu_affinity: AFFINITY_ANY,
                resident_cpu: 0,
                dispatched: core::sync::atomic::AtomicBool::new(false),
                placement: crate::sched::thread::PlacementCounts::new(),
                serves_reply_recv: core::sync::atomic::AtomicBool::new(false),
                run_queue_next: None,
                fair: crate::sched::run_queue::FairLink::OUT,
                queued_on: core::sync::atomic::AtomicI16::new(-1),
                #[cfg(debug_assertions)]
                last_enqueue: None,
                sched_lock: crate::sync::Spinlock::new(),
                wake_pending: false,
                park_started_clock: 0,
                park_seq: core::sync::atomic::AtomicU32::new(0),
                start_seq: 0,
                hold: crate::sched::hold::HoldMark::None,
                ipc_state: IpcThreadState::None,
                ipc_msg: Message::default(),
                reply_tcb: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                park_disposition: core::sync::atomic::AtomicU8::new(
                    crate::sched::thread::PARK_DISPOSITION_NONE,
                ),
                #[cfg(debug_assertions)]
                park_episode: core::sync::atomic::AtomicU32::new(0),
                #[cfg(debug_assertions)]
                deposit_episode: core::sync::atomic::AtomicU32::new(0),
                ipc_wait_next: None,
                ipc_wait_prev: core::ptr::null_mut(),
                ipc_wait_queue: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                recv_park_slot: core::ptr::null(),
                fault_handlers: bindings.handlers(),
                fault_badges: bindings.badges(),
                fault_outcome: core::sync::atomic::AtomicU8::new(0),
                fault_redirect: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                in_fault_delivery: false,
                fault_delivery_class: 0,
                fault_rebound: false,
                upcall_pending: core::sync::atomic::AtomicBool::new(false),
                upcall_cookie: core::sync::atomic::AtomicU64::new(0),
                upcall_any_instruction: core::sync::atomic::AtomicBool::new(false),
                run_limit: core::sync::atomic::AtomicU32::new(0),
                run_count: core::sync::atomic::AtomicU32::new(0),
                run_limit_pending: core::sync::atomic::AtomicBool::new(false),
                pmu_reader: core::sync::atomic::AtomicBool::new(false),
                is_user: true,
                saved_state: saved,
                kernel_stack_top: kstack_top,
                guard_epoch,
                trap_frame: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                syscall_nr: core::sync::atomic::AtomicU64::new(u64::MAX),
                address_space: as_ptr,
                cspace: new_cs_ptr,
                cspace_id: new_cs_id,
                cspace_epoch: new_cs_epoch,
                ipc_buffer,
                wakeup_value: 0,
                wakeup_tag: 0,
                iopb: core::ptr::null_mut(),
                blocked_on_object: core::ptr::null_mut(),
                thread_id: alloc_thread_id(),
                context_saved: core::sync::atomic::AtomicU32::new(1),
                wake_in_flight: core::sync::atomic::AtomicU32::new(0),
                death_observers: crate::sched::thread::DeathObserverChain::new(),
                exit_reason: 0,
                sleep_cpu: core::sync::atomic::AtomicU32::new(crate::sched::thread::NO_SLEEP_CPU),
                sleep_deadline: core::sync::atomic::AtomicU64::new(0),
                sleep_node: crate::sched::deadline_heap::DeadlineNode::new(),
                expiry_pins: core::sync::atomic::AtomicU32::new(0),
                expiry_carry: crate::sched::thread::ExpiryCarry::new(),
                extended: crate::sched::thread::ExtendedState::from_raw(extended_area),
                registry_cpu: crate::arch::current::cpu::current_cpu(),
                registry: crate::sched::registry_list::RegistryLinks::new(),
                idle_halts_mark_cpu: core::sync::atomic::AtomicU32::new(
                    crate::sched::thread::NO_IDLE_HALTS_MARK,
                ),
                idle_halts_mark: core::sync::atomic::AtomicU64::new(0),
                fair_ticks_mark_cpu: core::sync::atomic::AtomicU32::new(
                    crate::sched::thread::NO_FAIR_TICKS_MARK,
                ),
                fair_ticks_mark: core::sync::atomic::AtomicU64::new(0),
                late_ticks: crate::sched::late_tick::LateTickCursor::new(),
                magic: crate::sched::thread::TCB_MAGIC,
            },
        );
    }
    // SAFETY: thread_obj_ptr is the start of the slot's wrapper page (page 5),
    // page-aligned, inside the freshly-allocated retype slot and exclusively
    // owned here.
    unsafe {
        core::ptr::write(
            thread_obj_ptr,
            ThreadObject {
                header: KernelObjectHeader::with_ancestor(ObjectType::Thread, ancestor),
                tcb: tcb_ptr,
                deferred_next: core::ptr::null_mut(),
            },
        );
    }
    // Register before the cap becomes visible: the TCB already names its
    // CSpace and AddressSpace, and the teardown of either must find it
    // (`sched::stop_threads_bound_to`). The rollback arm unregisters.
    // SAFETY: tcb_ptr holds the TCB just constructed above, which is not yet
    // on the registry.
    unsafe { crate::sched::thread_registry::register(tcb_ptr) };

    // SAFETY: ancestor is the MemoryObject's header at offset 0; this lease
    // bump is undone on rollback below or when the Thread cap is dealloc'd.
    unsafe { ancestor.as_ref().inc_ref() };

    // SAFETY: thread_obj_ptr is in-place; header at offset 0.
    let nonnull = unsafe { NonNull::new_unchecked(thread_obj_ptr.cast::<KernelObjectHeader>()) };

    // Revalidate both bindings now that the registry can find this TCB. The
    // lookups above pin both objects, so neither teardown can run before
    // `register`; but if the last capability to either went meanwhile, its
    // teardown runs when this syscall drops the pin, after the registration.
    // A lookup that still resolves to the object snapshotted above (the
    // pointer bound into the TCB, not the slot, which could have been recycled
    // through a full generation cycle) proves a capability to it outlived the
    // registration, so the thread is not created bound to an object nothing
    // names any more; any teardown starting now finds this thread in the walk
    // (docs/capability-model.md § "Kill process" pattern;
    // core/kernel/docs/scheduling-internals.md § Thread Registry).
    // SAFETY: caller_cspace is the running thread's bound CSpace, validated
    // non-null above; no lock is held.
    let as_bound = unsafe { super::lookup_cap(caller_cspace, as_idx, AsRights::MAP) }
        .is_ok_and(|s| s.object == as_object);
    let bound = as_bound && {
        // SAFETY: as for the lookup above.
        let cs_pin = unsafe { super::lookup_cap(caller_cspace, cs_idx, CsRights::INSERT) };
        cs_pin.is_ok_and(|s| s.object == cs_object)
    };
    let idx_res: Result<u64, SyscallError> = if bound
    {
        // SAFETY: caller_cspace is the running thread's bound CSpace,
        // validated non-null above.
        let lock = unsafe { &(*caller_cspace).lock };
        // SAFETY: lock_raw pairs with the unlock_raw below.
        let saved = unsafe { lock.lock_raw() };
        // SAFETY: caller_cspace is live (as above), and its held lock
        // serialises the insert.
        let r = unsafe {
            (*caller_cspace).insert_cap_handle_typed(
                ThreadRights::CONTROL | ThreadRights::OBSERVE | ThreadRights::UPCALL,
                nonnull,
            )
        };
        // SAFETY: caller_cspace is live (as above).
        let lock = unsafe { &(*caller_cspace).lock };
        // SAFETY: paired with the lock_raw above.
        unsafe { lock.unlock_raw(saved) };
        r.map_err(SyscallError::from)
    }
    else
    {
        Err(SyscallError::InvalidCapability)
    };

    match idx_res
    {
        Ok(idx) =>
        {
            // The TCB's bindings own the references; its teardown releases
            // them.
            bindings.keep();
            Ok(idx)
        }
        Err(e) =>
        {
            // The cap never reached visibility, so no scheduler queue can hold
            // this TCB and no IPC object has a back-pointer to it. Unlink it
            // from the registry (an object teardown walking it meanwhile saw
            // a `Created` thread and marked it `Exited`, which is harmless
            // here), drop both in-place objects (the references of its bindings go
            // with `bindings`, at the return), return the slot bytes (the
            // whole slot, entry.raw_bytes) to the ancestor cap, and undo the
            // lease bump.
            // SAFETY: tcb_ptr holds the TCB constructed in place above, which
            // nothing frees concurrently: the registry is the only structure
            // that has observed it.
            unsafe { crate::sched::thread_registry::unregister(tcb_ptr) };
            // SAFETY: the TCB was constructed in place above and, unlinked
            // from the registry, is observed by nothing.
            unsafe { core::ptr::drop_in_place(tcb_ptr) };
            // SAFETY: the wrapper was constructed in place above and is
            // observed by nothing; its raw `tcb` pointer field does not drop
            // the TCB again.
            unsafe { core::ptr::drop_in_place(thread_obj_ptr) };
            // SAFETY: no lock is held; the guard was holed and the shadow
            // stack made above, the thread never ran, and neither page is
            // passed to `hole` again before this returns.
            unsafe { crate::mm::stack_guard::close(block_phys, shadow_phys) };
            // SAFETY: this call's own `retype_allocate` return, holding no live
            // object (dropped above) and no longer reachable: its registry
            // entry is removed above.
            unsafe { retype_free(memory, offset, entry.raw_bytes) };
            // SAFETY: matches the inc_ref above.
            unsafe { ancestor.as_ref().dec_ref() };
            Err(e)
        }
    }
}

/// `SYS_CAP_DERIVE` (14): make a child of a capability, with equal or fewer
/// rights, over an equal or smaller range, in the caller's `CSpace` or another.
///
/// arg0 = source capability handle (caller's `CSpace`; generation-checked).
/// arg1 = rights mask (intersected with the source rights; bits the source
///        lacks are dropped).
/// arg2 = destination `CSpace` capability handle (generation-checked; must
///        have INSERT), or 0 for the caller's own `CSpace`.
/// arg3 = badge, or 0 to inherit the source's; refused on a badged source.
/// arg4 = offset, arg5 = length of the child's range within the source's, or
///        length 0 for the whole ([`SubRange`](crate::cap::sub_range::SubRange)).
///
/// Returns the child's handle in the `CSpace` that received it. Contract:
/// core/kernel/docs/syscalls.md § `SYS_CAP_DERIVE`.
#[cfg(not(test))]
pub fn sys_cap_derive(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::{object_for_new_slot, release_ref};
    use crate::cap::slot::Rights;
    use crate::cap::sub_range::SubRange;

    let source_handle = tf.arg(0);
    let mask = Rights::from_mask(tf.arg(1));
    let receiver_handle = tf.arg(2);
    let badge = tf.arg(3);
    let range = SubRange::from_args(tf.arg(4), tf.arg(5))?;

    let cspace = super::running_cspace()?;
    // SAFETY: cspace is the running thread's bound CSpace; no lock is held.
    let source = unsafe { resolve_src_cap(cspace, source_handle) }?;
    let source_object = source.object.ok_or(SyscallError::InvalidCapability)?;
    // A badge names the holder a server gave it to, so it is never replaced.
    let badge = match (badge, source.badge)
    {
        (0, inherited) => inherited,
        (badge, 0) => badge,
        _ => return Err(SyscallError::InvalidArgument),
    };
    let named = match receiver_handle
    {
        0 => None,
        // SAFETY: as above.
        handle => Some(unsafe { resolve_receiver(cspace, handle) }?),
    };
    let receiver = named.as_ref().map_or(cspace, |named| named.cspace);

    // The reference the new slot holds: on the source's object, or on a fresh
    // one the receiver funds.
    // SAFETY: `source` pins source_object, of its tag, whose hidden copy it
    // supplies; the receiver is the running thread's CSpace or pinned by
    // `named`.
    let object = unsafe {
        object_for_new_slot(
            source.tag,
            source.hidden_tag(),
            source_object,
            range,
            receiver,
        )
    }?;
    let parent = DerivationParent {
        cspace,
        handle: source_handle,
        object: source_object,
    };
    let child = NewCap {
        tag: source.tag,
        rights: mask & source.rights,
        badge,
        object,
    };
    // SAFETY: cspace is the running thread's bound CSpace, `receiver` lives for
    // the call as above, object is of the source's type and carries the slot's
    // reference, and no lock is held.
    let inserted = unsafe { insert_beneath(&parent, receiver, &child) };
    if inserted.is_err()
    {
        // SAFETY: the reference taken above, which no slot took; syscall
        // context with no lock held.
        unsafe { release_ref(object) };
    }
    inserted
}

/// One-shot guard for [`log_self_cap_delete_refused`].
#[cfg(not(test))]
static SELF_CAP_DELETE_REFUSED_LOGGED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// One-shot diagnostic (#341): the first time a thread is refused deletion of
/// its own running Thread cap, log its tid, the cap slot, and the userspace rip
/// so the triggering call site can be symbolised from a burn-in log.
#[cfg(not(test))]
fn log_self_cap_delete_refused(tcb: *mut crate::sched::thread::ThreadControlBlock, slot: u32)
{
    use core::sync::atomic::Ordering;
    if SELF_CAP_DELETE_REFUSED_LOGGED
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    // SAFETY: tcb is the live caller's TCB.
    let tid = unsafe { (*tcb).thread_id };
    // SAFETY: tcb is the live caller's TCB; trap_frame is its in-flight
    // syscall frame.
    let tf = unsafe {
        (*tcb)
            .trap_frame
            .load(core::sync::atomic::Ordering::Relaxed)
    };
    if tf.is_null()
    {
        crate::kprintln!(
            warn: "cap: self thread-cap delete refused, tid={tid} slot={slot} trap_frame=none"
        );
        return;
    }
    // SAFETY: tf non-null; it is the caller's saved userspace frame.
    let rip = unsafe { (*tf).instruction_pointer() };
    crate::kprintln!(
        warn: "cap: self thread-cap delete refused, tid={tid} slot={slot} user_rip={rip:#x}"
    );
}

/// Resolve `SYS_CAP_DELETE`'s target under `DERIVATION_LOCK`: the slot's
/// object and derivation parent, or the syscall's early result — `Ok(0)` for
/// an idempotent Null slot (or, after the first batch, a slot a concurrent
/// delete finished), else the rejecting error. `expected` is the object the
/// first batch resolved (`None` on the first batch): a later batch that finds
/// the generation current but a different object is looking at a recycled
/// slot whose generation wrapped while the lock was released, and reports
/// success like the finished-delete case.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` write lock; `caller_cspace` must be
/// valid and non-null.
#[cfg(not(test))]
unsafe fn resolve_delete_target(
    caller_cspace: *mut crate::cap::cspace::CSpace,
    slot_idx: u32,
    slot_handle: u64,
    expected: Option<core::ptr::NonNull<crate::cap::object::KernelObjectHeader>>,
) -> Result<
    (
        core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
        Option<crate::cap::slot::SlotId>,
    ),
    Result<u64, SyscallError>,
>
{
    // SAFETY: caller contract.
    match unsafe { (*caller_cspace).slot(slot_idx) }
    {
        Some(slot) if slot.tag() != crate::cap::slot::CapTag::Null =>
        {
            // Reject a stale handle to a recycled slot (#349). Must not fall to
            // the idempotent Null arm below — that would silently succeed
            // against the unrelated live cap now occupying the index. After
            // the first batch a recycled index means a concurrent delete
            // finished this slot: report success like the Null arm. The
            // object comparison catches a generation that wrapped across the
            // released-lock windows.
            if slot.generation() != syscall::cap_handle_gen(slot_handle)
            {
                return Err(
                    if expected.is_none()
                    {
                        Err(SyscallError::InvalidCapability)
                    }
                    else
                    {
                        Ok(0)
                    },
                );
            }
            if let Some(expected) = expected
                && slot.object() != Some(expected)
            {
                return Err(Ok(0));
            }
            // A revoke, move, or IPC capability transfer is mid-flight on this
            // slot (`CapabilitySlot::pinned`;
            // `core/kernel/docs/capability-internals.md` § Revocation Algorithm).
            // Transient — retry after the operation completes.
            if slot.pinned()
            {
                return Err(Err(SyscallError::InvalidState));
            }
            let Some(obj) = slot.object()
            else
            {
                return Err(Err(SyscallError::InvalidCapability));
            };
            Ok((obj, slot.deriv_parent.get()))
        }
        // Slot was Null on entry, or was cleared by a concurrent
        // revoke_subtree_batch / delete before we acquired the lock. Idempotent.
        Some(_) => Err(Ok(0)),
        None => Err(Err(SyscallError::InvalidCapability)),
    }
}

/// `SYS_CAP_DELETE` (31): delete a capability slot.
///
/// arg0 = capability handle in the caller's `CSpace` (generation-checked).
///
/// Reparents any children to the deleted slot's parent (preserving revocability
/// from the grandparent), unlinks the slot from the derivation tree, clears it,
/// and `dec_refs` the kernel object. If refcount reaches 0, frees the object.
///
/// The reparenting runs in `MAX_REPARENT_EDITS` batches bounded by
/// `MAX_REPARENT_BATCHES`; the concurrency contract and the refusals are
/// specified in `core/kernel/docs/syscalls.md` § `SYS_CAP_DELETE`.
///
/// Idempotent: deleting a Null slot returns success.
#[cfg(not(test))]
pub fn sys_cap_delete(tf: UserFrame) -> Result<u64, SyscallError>
{
    let slot_handle = tf.arg(0);
    let slot_idx = syscall::cap_handle_index(slot_handle);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_cspace validated non-null above.
    let cspace_id = unsafe { (*caller_cspace).id() };

    let slot_idx_nz =
        core::num::NonZeroU32::new(slot_idx).ok_or(SyscallError::InvalidCapability)?;
    let node = crate::cap::slot::SlotId::current(cspace_id, slot_idx_nz);

    // Resolve the slot, unlink, and clear under DERIVATION_LOCK so a concurrent
    // revoke_subtree_batch on a parent cap cannot race-clear this slot between the
    // tag-check and the dec_ref. Both paths must dec_ref the object exactly
    // once between them. The loop re-enters once per reparent batch; the
    // final batch's hold performs the unlink and the free.
    let mut batches: u32 = 0;
    let mut expected = None;
    let obj_ptr = loop
    {
        crate::cap::DERIVATION_LOCK.write_lock();

        // SAFETY: caller_cspace validated non-null above; DERIVATION_LOCK held.
        let (obj_ptr, parent) =
            match unsafe { resolve_delete_target(caller_cspace, slot_idx, slot_handle, expected) }
            {
                Ok(target) => target,
                Err(early) =>
                {
                    crate::cap::DERIVATION_LOCK.write_unlock();
                    return early;
                }
            };
        expected = Some(obj_ptr);

        // #341: refuse to delete any capability to the running thread's own Thread
        // object (core/kernel/docs/syscalls.md § SYS_CAP_DELETE): a last-cap delete
        // would tear the running thread down mid-syscall. Refuse here, before the
        // dec-ref/dealloc; the cap stays and is reclaimed normally when a different
        // thread later releases it. Logged once so the userspace site is symbolisable.
        // SAFETY: obj_ptr is a live KernelObjectHeader (slot confirmed live above).
        let obj_type = unsafe { (*obj_ptr.as_ptr()).obj_type };
        if obj_type == crate::cap::object::ObjectType::Thread && {
            // SAFETY: obj_ptr is live (as above) and its type is Thread, so it
            // heads a ThreadObject.
            let obj_tcb =
                unsafe { (*obj_ptr.as_ptr().cast::<crate::cap::object::ThreadObject>()).tcb };
            core::ptr::eq(obj_tcb, tcb)
        }
        {
            log_self_cap_delete_refused(tcb, slot_idx);
            crate::cap::DERIVATION_LOCK.write_unlock();
            return Err(SyscallError::InvalidState);
        }

        // SAFETY: DERIVATION_LOCK held; node and parent are valid SlotIds.
        let done = unsafe {
            crate::cap::derivation::reparent_children(
                node,
                parent,
                crate::cap::derivation::MAX_REPARENT_EDITS,
            )
        };
        // At most MAX_REPARENT_BATCHES: the loop returns on reaching it.
        batches = batches.saturating_add(1);
        if !done
        {
            if batches >= crate::cap::derivation::MAX_REPARENT_BATCHES
            {
                crate::cap::DERIVATION_LOCK.write_unlock();
                return Err(SyscallError::Interrupted);
            }
            // Children remain: release the lock and take this CPU's pending
            // interrupts before the next batch, which re-resolves the slot.
            crate::cap::DERIVATION_LOCK.write_unlock_between_batches();
            continue;
        }

        // SAFETY: DERIVATION_LOCK held; node is a valid SlotId.
        unsafe { crate::cap::derivation::unlink_node(node) };

        // Take the cspace lock strictly inside DERIVATION_LOCK so the freelist
        // mutation cannot tear against a concurrent SYS_CAP_CREATE_* on the
        // same cspace. Lock order per
        // `core/kernel/docs/scheduling-internals.md` § Lock Hierarchy.
        // SAFETY: caller_cspace is the running thread's bound CSpace, validated
        // non-null above.
        let lock = unsafe { &(*caller_cspace).lock };
        // SAFETY: lock_raw pairs with the unlock_raw below.
        let saved = unsafe { lock.lock_raw() };
        // SAFETY: caller_cspace is live (as above); its held lock serialises
        // the freelist mutation, and the slot was confirmed live above.
        unsafe { (*caller_cspace).free_slot(slot_idx) };
        // SAFETY: caller_cspace is live (as above).
        let lock = unsafe { &(*caller_cspace).lock };
        // SAFETY: paired with the lock_raw above.
        unsafe { lock.unlock_raw(saved) };

        crate::cap::DERIVATION_LOCK.write_unlock();
        break obj_ptr;
    };

    // An endpoint the free left with no receiver has its waiters released
    // before the slot's reference goes.
    // SAFETY: the freed slot's reference is still held; no lock is held.
    unsafe { crate::ipc::endpoint::release_if_unreceivable(obj_ptr) };

    // Dec-ref outside the lock — dealloc_object may take other locks.
    // SAFETY: obj_ptr captured under DERIVATION_LOCK while the slot was live;
    // unlink_node + free_slot above ensure no other CSpace path can re-dec_ref
    // this slot's object.
    let remaining = unsafe { (*obj_ptr.as_ptr()).dec_ref() };
    if remaining == 0
    {
        // SAFETY: refcount reached 0, so no capability slot or pin references
        // the object (a `CSpace` wrapper's arena pages' `owner` aside, which
        // `dealloc_object` allows).
        unsafe {
            crate::cap::object::dealloc_object(obj_ptr);
        }
    }

    Ok(0)
}

/// `SYS_CAP_REVOKE` (15): revoke all capabilities derived from a slot.
///
/// arg0 = capability handle in the caller's `CSpace` (generation-checked).
///
/// Walks and clears the entire descendant subtree of the target slot. The
/// target slot itself is preserved. For each revoked capability, the kernel
/// object's refcount is decremented; objects with zero refcount are freed.
///
/// # Errors
///
/// - `InvalidCapability` — the handle names no live slot, or its generation
///   is stale.
/// - `InvalidState` — another revoke, a move, or an IPC capability transfer is
///   already in flight on this slot; or a corrupted derivation link was found
///   (the dangling chain was truncated and the revoke is incomplete).
/// - `Interrupted` — the liveness backstop tripped after `MAX_REVOKE_BATCHES`
///   batches: the subtree was larger than they cover, or concurrent
///   derivation kept extending it. Everything revoked so far stays revoked;
///   retry to continue.
#[cfg(not(test))]
pub fn sys_cap_revoke(tf: UserFrame) -> Result<u64, SyscallError>
{
    let slot_handle = tf.arg(0);
    let slot_idx = syscall::cap_handle_index(slot_handle);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_cspace validated non-null above.
    let cspace_id = unsafe { (*caller_cspace).id() };

    let slot_idx_nz =
        core::num::NonZeroU32::new(slot_idx).ok_or(SyscallError::InvalidCapability)?;
    let root = crate::cap::slot::SlotId::current(cspace_id, slot_idx_nz);

    // Revoke the subtree in batches of up to MAX_REVOKE_EDITS constant-time
    // tree edits (`core/kernel/docs/capability-internals.md` § Revocation Algorithm).
    // Per batch: revalidate the root and run one batch under the lock, then
    // snapshot the dealloc list to this CPU's syscall scratch buffer
    // (`syscall::scratch`) so the lock is released before calling
    // `dealloc_object` (which may acquire the frame allocator and other inner
    // locks — see the safety doc on `dealloc_object`).
    //
    // The root is pinned (`CapabilitySlot::pinned`) for the whole multi-batch
    // operation and unpinned under the lock on every exit path
    // (`core/kernel/docs/capability-internals.md` § Revocation Algorithm).
    // SAFETY: a syscall handler, which holds `snapshot` only until it returns
    // and neither parks nor yields meanwhile: the window between batches and
    // `dealloc_object` open interrupt windows with preemption disabled at
    // most, no interrupt handler touches the scratch buffer, and a revoke that
    // ends its own thread is switched away from by the syscall epilogue,
    // after this returns.
    let snapshot = unsafe { super::scratch::revoke_snapshot() };
    let mut first_batch = true;
    let mut batches: u32 = 0;
    loop
    {
        crate::cap::DERIVATION_LOCK.write_lock();

        // Validate the root slot is non-null and the handle's generation is
        // current — on entry (stale handles to recycled slots, #349), and
        // again before every later batch: the root may be deleted or its
        // slot recycled while the lock is dropped between batches, in which
        // case the remaining subtree now belongs to whatever reparenting the
        // concurrent operation performed, and this revoke must stop.
        let root_live = {
            // SAFETY: caller_cspace validated non-null above. Free paths
            // (delete/revoke) run under DERIVATION_LOCK, so a freed root is
            // observed stably here; re-population of a recycled index runs
            // under cspace.lock only and can race this read, but the
            // generation bump on free makes a raced read fail closed (the
            // handle's generation no longer matches).
            let cs = unsafe { &*caller_cspace };
            cs.slot(slot_idx).is_some_and(|slot| {
                slot.tag() != crate::cap::slot::CapTag::Null
                    && slot.generation() == syscall::cap_handle_gen(slot_handle)
            })
        };
        if !root_live
        {
            crate::cap::DERIVATION_LOCK.write_unlock();
            return if first_batch
            {
                Err(SyscallError::InvalidCapability)
            }
            else
            {
                Ok(0)
            };
        }

        if first_batch
        {
            // A pin already set means another thread's revoke, move, or IPC
            // capability transfer is in flight on this slot; refuse rather
            // than interleave two pin lifetimes on one slot.
            // SAFETY: caller_cspace validated; marker accessed only under
            // DERIVATION_LOCK.
            let already = unsafe {
                (*caller_cspace)
                    .slot(slot_idx)
                    .is_none_or(crate::cap::slot::CapabilitySlot::pinned)
            };
            if already
            {
                crate::cap::DERIVATION_LOCK.write_unlock();
                return Err(SyscallError::InvalidState);
            }
            // SAFETY: as above.
            unsafe { pin_slot(caller_cspace, slot_idx) };
        }

        // SAFETY: DERIVATION_LOCK held; root is a valid SlotId.
        let (objects, status) = unsafe { crate::cap::derivation::revoke_subtree_batch(root) };
        // `objects` is a prefix of derivation's MAX_REVOKE_EDITS-entry output
        // buffer, so it fits the snapshot whole.
        debug_assert!(objects.len() <= crate::cap::derivation::MAX_REVOKE_EDITS);
        for (dst, &obj) in snapshot.iter_mut().zip(objects)
        {
            *dst = obj;
        }
        let snapshot_count = objects.len().min(snapshot.len());

        // Liveness backstop: MoreWork batches beyond this bound mean a
        // concurrent deriver is extending the subtree at least as fast as
        // revocation reclaims it. Give the CPU back instead of looping
        // in-kernel forever; everything revoked so far stays revoked and a
        // retry continues from the surviving subtree.
        // At most MAX_REVOKE_BATCHES: the backstop returns on reaching it.
        batches = batches.saturating_add(1);
        let backstop = batches >= MAX_REVOKE_BATCHES
            && status == crate::cap::derivation::BatchStatus::MoreWork;

        if status != crate::cap::derivation::BatchStatus::MoreWork || backstop
        {
            // Final batch (or backstop): release the root before dropping
            // the lock.
            // SAFETY: caller_cspace validated; marker accessed only under
            // DERIVATION_LOCK.
            unsafe { unpin_slot(caller_cspace, slot_idx) };
            crate::cap::DERIVATION_LOCK.write_unlock();
        }
        else
        {
            // Another batch follows: take this CPU's pending interrupts
            // between the two, with the root still pinned.
            crate::cap::DERIVATION_LOCK.write_unlock_between_batches();
        }

        dealloc_revoked(snapshot.get(..snapshot_count).unwrap_or(&[]));

        if backstop
        {
            return Err(SyscallError::Interrupted);
        }
        match status
        {
            crate::cap::derivation::BatchStatus::Cleared => return Ok(0),
            crate::cap::derivation::BatchStatus::DeadLink =>
            {
                return Err(SyscallError::InvalidState);
            }
            crate::cap::derivation::BatchStatus::MoreWork =>
            {}
        }
        first_batch = false;
    }
}

/// Liveness backstop for `sys_cap_revoke`: the maximum number of batches one
/// syscall runs before returning `Interrupted`. At `MAX_REVOKE_EDITS` edits
/// per batch this covers about 10^6 edits (at least half as many revoked nodes),
/// about 0.2 s at an assumed 200 ns an edit, so a caller under a run limit
/// (core/kernel/docs/scheduler.md § Run Limit), whose count this syscall does
/// not reset, gets back to user space to yield long before a limit of seconds.
/// A subtree can exceed the bound, which loses no work: every node a batch
/// revokes stays revoked, so a caller that retries after `Interrupted` resumes
/// on the remaining subtree, and a fixed subtree of any size is revoked by
/// finitely many retries. Only sustained concurrent re-derivation can keep a
/// retry from finishing.
#[cfg(not(test))]
const MAX_REVOKE_BATCHES: u32 = 1 << 12;

/// Pin `slot_idx` of `cspace` for the duration of a multi-batch revoke
/// (see `CapabilitySlot::pinned`).
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` (the marker's synchronisation domain)
/// and `cspace` must be a valid `CSpace` pointer.
#[cfg(not(test))]
unsafe fn pin_slot(cspace: *mut crate::cap::cspace::CSpace, slot_idx: u32)
{
    // SAFETY: caller contract.
    if let Some(slot) = unsafe { (*cspace).slot(slot_idx) }
    {
        slot.pin();
    }
}

/// Clear the pin set by [`pin_slot`].
///
/// # Safety
///
/// As for [`pin_slot`].
#[cfg(not(test))]
unsafe fn unpin_slot(cspace: *mut crate::cap::cspace::CSpace, slot_idx: u32)
{
    // SAFETY: caller contract.
    if let Some(slot) = unsafe { (*cspace).slot(slot_idx) }
    {
        slot.unpin();
    }
}

/// Dec-ref each collected object and deallocate those that reach refcount
/// zero, first releasing the waiters of an endpoint the revoke left with no
/// receiver. Must run outside `DERIVATION_LOCK` — `dealloc_object` may
/// acquire the frame allocator and other inner locks, and the endpoint drain
/// takes `ep.lock`.
#[cfg(not(test))]
fn dealloc_revoked(snapshot: &[Option<core::ptr::NonNull<crate::cap::object::KernelObjectHeader>>])
{
    for entry in snapshot
    {
        let Some(obj_ptr) = *entry
        else
        {
            continue;
        };
        // SAFETY: the freed slot's reference, collected by
        // revoke_subtree_batch, is still held; no lock is held.
        unsafe { crate::ipc::endpoint::release_if_unreceivable(obj_ptr) };
        // SAFETY: obj_ptr from revoke_subtree_batch; was a live capability object.
        let remaining = unsafe { (*obj_ptr.as_ptr()).dec_ref() };
        if remaining == 0
        {
            // SAFETY: refcount reached 0, so no capability slot or pin
            // references the object (a `CSpace` wrapper's arena pages'
            // `owner` aside, which `dealloc_object` allows).
            unsafe {
                crate::cap::object::dealloc_object(obj_ptr);
            }
        }
    }
}

/// `SYS_CAP_MOVE` (25): move a capability to another `CSpace`.
///
/// arg0 = source cap handle (caller's `CSpace`).
/// arg1 = destination `CSpace` capability handle (generation-checked; must have
///        INSERT right).
///
/// The source slot is cleared and the capability (with its full derivation
/// tree position) is relocated to the destination. The object refcount is
/// unchanged. The child migration runs in `MAX_REPARENT_EDITS` batches
/// with the derivation lock released in between (`cap::transfer`); both
/// slots are pinned meanwhile.
///
/// Returns the destination cap handle.
#[cfg(not(test))]
pub fn sys_cap_move(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::transfer::{
        DestRef, MoveStep, Placement, move_cap_begin, move_cap_drive, release_moved_object,
    };

    let src_handle = tf.arg(0);
    let src_idx = syscall::cap_handle_index(src_handle);

    let caller_cspace = super::running_cspace()?;
    // SAFETY: caller_cspace is the running thread's bound CSpace; no lock is
    // held.
    let receiver = unsafe { resolve_receiver(caller_cspace, tf.arg(1)) }?;
    let dest_cs_ptr = receiver.cspace;

    // Unlocked fast reject of the source handle (stale handles to recycled
    // slots, #349); the authoritative check runs under the locks in
    // `move_cap_begin`.
    {
        // SAFETY: caller_cspace validated non-null above.
        let cs = unsafe { &*caller_cspace };
        let slot = cs.slot(src_idx).ok_or(SyscallError::InvalidCapability)?;
        if slot.tag() == crate::cap::slot::CapTag::Null
            || slot.generation() != syscall::cap_handle_gen(src_handle)
        {
            return Err(SyscallError::InvalidCapability);
        }
    }

    // Lock order per `core/kernel/docs/scheduling-internals.md` § Lock Hierarchy
    // (the CSpace pair via `lock_cspace_pair`). Both CSpace locks are held so
    // the freelist mutations of the insert and the single-batch free cannot
    // tear against a concurrent create or derive.
    crate::cap::DERIVATION_LOCK.write_lock();
    // SAFETY: both CSpace pointers validated above; released via
    // unlock_cspace_pair with the same argument order.
    let (saved1, saved2) = unsafe { crate::cap::lock_cspace_pair(caller_cspace, dest_cs_ptr) };
    // SAFETY: both CSpace pointers valid; DERIVATION_LOCK and both cspace locks held.
    let begun = unsafe {
        move_cap_begin(
            caller_cspace,
            src_handle,
            dest_cs_ptr,
            Placement::Any,
            DestRef::Checked,
        )
    };
    // SAFETY: saved1 and saved2 came from the lock_cspace_pair call above.
    unsafe {
        crate::cap::unlock_cspace_pair(caller_cspace, dest_cs_ptr, saved1, saved2);
    }
    crate::cap::DERIVATION_LOCK.write_unlock();

    // Every lock is released here, as `move_cap_drive` requires.
    let step = match begun?
    {
        MoveStep::Pending(mv) => move_cap_drive(mv),
        step @ (MoveStep::Done { .. } | MoveStep::Lost(_) | MoveStep::Abandoned { .. }) => step,
    };
    match step
    {
        MoveStep::Done { handle, release } =>
        {
            if let Some(obj) = release
            {
                // SAFETY: the freed source slot's reference; syscall context
                // with no lock held (`DERIVATION_LOCK` and both `CSpace` locks
                // were released above).
                unsafe { release_moved_object(obj) };
            }
            Ok(handle)
        }
        MoveStep::Lost(e) => Err(e),
        MoveStep::Abandoned { .. } => Err(SyscallError::Interrupted),
        MoveStep::Pending(_) =>
        {
            // move_cap_drive never returns Pending.
            debug_assert!(false, "sys_cap_move: drive returned Pending");
            Err(SyscallError::InvalidState)
        }
    }
}

/// One past the highest `syscall::CAP_INFO_*` selector `sys_cap_info`
/// answers; raise it when a new selector is at or above it. A selector at or
/// past it is refused before the dispatch.
const CAP_INFO_FIELD_BOUND: u64 = syscall::CAP_INFO_PMU_COUNTERS + 1;

/// `SYS_CAP_INFO` (36): read-only inspection of a capability slot's runtime state.
///
/// arg0 = capability handle in the caller's `CSpace` (generation-checked).
/// arg1 = field selector (one of `syscall::CAP_INFO_*`).
///
/// Returns a single `u64`. Userspace assembles the full picture of a cap
/// by issuing repeated calls with different selectors. The shape mirrors
/// `SYS_SYSTEM_INFO`.
///
/// # Field selectors
/// The selectors are the `syscall::CAP_INFO_*` constants; each constant's
/// rustdoc in `abi/syscall` gives its tag requirement and packing, and
/// `core/kernel/docs/syscalls.md` § `SYS_CAP_INFO` gives the call's contract
/// and errors.
///
/// Holding the slot is sufficient to inspect its state, except for
/// `CAP_INFO_MEMORY_PHYS_BASE`, which answers only a holder of
/// `MemRights::PHYS` (the queried cap's, or a credential cap's named in
/// arg2), and `CAP_INFO_PMU_COUNTERS`, which needs `PmuRights::CONFIGURE` on
/// the queried cap. The message address `CAP_INFO_IRQ_MSG_ADDRESS` gives is an interrupt
/// controller's (the local APIC's message window on `x86_64`, a hart's IMSIC
/// file on RISC-V), never RAM, so holding the message-signaled cap answers
/// it. No mutation occurs.
#[expect(
    clippy::too_many_lines,
    reason = "a single flat dispatch on the field selector is the clearest shape for this \
              read-only inquiry handler. Splitting it adds only indirection"
)]
#[cfg(not(test))]
pub fn sys_cap_info(tf: UserFrame) -> Result<u64, SyscallError>
{
    use core::sync::atomic::Ordering;

    use syscall::{
        CAP_INFO_ASPACE_END, CAP_INFO_ASPACE_PT_BUDGET, CAP_INFO_CSPACE_BUDGET,
        CAP_INFO_CSPACE_CAPACITY, CAP_INFO_CSPACE_USED, CAP_INFO_IRQ_MSG_ADDRESS,
        CAP_INFO_IRQ_MSG_DATA, CAP_INFO_IRQ_REMAP_ENTRY, CAP_INFO_IRQ_REMAP_HANDLES,
        CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_HAS_RETYPE, CAP_INFO_MEMORY_MAPPINGS,
        CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES, CAP_INFO_MEMORY_NODE, CAP_INFO_MEMORY_PHYS_BASE,
        CAP_INFO_MEMORY_SIZE, CAP_INFO_PMU_COUNTERS, CAP_INFO_SOLE_REFERENCE, CAP_INFO_TAG_RIGHTS,
        CAP_INFO_THREAD_PLACEMENT, CAP_INFO_THREAD_STATE, CAP_INFO_THREAD_UPCALL,
        CAP_INFO_TLB_ELIDED, CAP_INFO_TLB_PERFORMED, MEMORY_NODE_NONE, THREAD_STATE_ALIVE,
        THREAD_STATE_CREATED, THREAD_STATE_EXITED,
    };

    use crate::cap::object::{
        AddressSpaceObject, CSpaceKernelObject, InterruptObject, MemoryObject, ThreadObject,
    };
    use crate::cap::slot::{CapTag, MemRights, PmuRights};
    use crate::sched::thread::ThreadState;

    let slot_handle = tf.arg(0);
    let field = tf.arg(1);

    // Resolve the caller's CSpace via its TCB.
    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above; cspace field set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // Snapshot the slot's tag, rights, and object pointer, and pin the object
    // for the inquiry (a stale handle to a recycled slot is refused, #349).
    // cap_info is a read-only inquiry: holding the slot is sufficient for
    // every selector but the physical base and the counter description, which
    // check their right below.
    // SAFETY: caller_cspace is the running thread's bound CSpace; no lock held.
    let slot = unsafe { super::pin_slot(caller_cspace, slot_handle) }?;
    let tag = slot.tag;
    let rights = slot.rights;
    if slot.object.is_none()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // Each typed arm below casts `slot.object_of(<its tag>)`, the object
    // selected as data by the tag hidden at resolution, so an arm a
    // mispredicted tag test reaches casts null, never an object of another
    // type. Architecturally the arm's tag check has passed, so `object_of`
    // returns the pinned object, which the arms' SAFETY comments rely on.

    // A selector at or past the bound is refused here, after the handle (so a
    // bad handle still reports `InvalidCapability`), and the dispatch reads
    // the selector clamped as data: a mispredicted refusal selects arm 0,
    // never a jump-table entry past the table.
    if field >= CAP_INFO_FIELD_BOUND
    {
        return Err(SyscallError::InvalidArgument);
    }
    let field = crate::arch::nospec::mask_index_u64(field, CAP_INFO_FIELD_BOUND);

    match field
    {
        CAP_INFO_TAG_RIGHTS =>
        {
            // Pack the discriminant and bitmask. CapTag is repr(u8), so the
            // u8 cast is total; widening to u64 then shifting left 32 keeps
            // the rights bitmask in the low 32 bits with no overlap.
            let packed = (u64::from(tag as u8) << 32) | u64::from(rights.0);
            Ok(packed)
        }
        CAP_INFO_SOLE_REFERENCE =>
        {
            // The object's count holds one reference for the queried slot and
            // one for this inquiry's pin (`pin_slot` above); any further
            // reference is another slot or a kernel-internal owner
            // (core/kernel/docs/capability-internals.md § Kernel Object
            // Reference Counting). The count is read under the `CSpace` lock
            // with the slot re-checked: every path that frees an occupied slot
            // clears it under that lock before releasing its reference, so a
            // slot still holding the object here still holds its reference,
            // and a concurrent delete or revoke cannot leave the pin and
            // another holder's reference counted as "slot plus pin".
            let header = slot.object.ok_or(SyscallError::InvalidCapability)?;
            let index = syscall::cap_handle_index(slot_handle);
            let generation = syscall::cap_handle_gen(slot_handle);
            // SAFETY: caller_cspace is the running thread's bound CSpace, live
            // for the call.
            let lock = unsafe { &(*caller_cspace).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below, and nothing
            // between them takes another lock.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: caller_cspace is live (as above), and its held lock
            // serialises the slot read.
            let held = unsafe { (*caller_cspace).slot(index) }.is_some_and(|s| {
                s.tag() != CapTag::Null
                    && s.generation() == generation
                    && s.object() == Some(header)
            });
            let count = held.then(|| {
                // SAFETY: `header` is the object the pin holds live.
                unsafe { header.as_ref() }.ref_count.load(Ordering::Acquire)
            });
            // SAFETY: caller_cspace is live (as above).
            let lock = unsafe { &(*caller_cspace).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            let count = count.ok_or(SyscallError::InvalidCapability)?;
            // The count without a sole-reference observer's flag.
            Ok(u64::from(crate::cap::object::references_in(count) == 2))
        }
        CAP_INFO_TLB_ELIDED =>
        {
            // System-wide tagged-TLB diagnostic; independent of the slot.
            Ok(crate::percpu::ctxsw_flush_totals().0)
        }
        CAP_INFO_TLB_PERFORMED => Ok(crate::percpu::ctxsw_flush_totals().1),
        CAP_INFO_MEMORY_SIZE =>
        {
            if tag != CapTag::Memory
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Memory; header is at offset 0 of MemoryObject.
            let memory = unsafe { &*(slot.object_of(CapTag::Memory).cast::<MemoryObject>()) };
            Ok(memory.size)
        }
        CAP_INFO_MEMORY_NODE =>
        {
            if tag != CapTag::Memory
            {
                return Err(SyscallError::InvalidArgument);
            }
            // The node of the region's span (`numa::range_node`): a few bits
            // of placement, not the address, so holding the slot suffices
            // (core/kernel/docs/cross-boundary-disclosure.md).
            // SAFETY: tag confirmed Memory.
            let memory = unsafe { &*(slot.object_of(CapTag::Memory).cast::<MemoryObject>()) };
            Ok(crate::numa::range_node(memory.base, memory.size)
                .map_or(MEMORY_NODE_NONE, u64::from))
        }
        CAP_INFO_MEMORY_AVAILABLE =>
        {
            if tag != CapTag::Memory
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Memory.
            let memory = unsafe { &*(slot.object_of(CapTag::Memory).cast::<MemoryObject>()) };
            Ok(memory.available_bytes.load(Ordering::Acquire))
        }
        CAP_INFO_MEMORY_HAS_RETYPE =>
        {
            if tag != CapTag::Memory
            {
                return Err(SyscallError::InvalidArgument);
            }
            Ok(u64::from(rights.contains(MemRights::RETYPE.erase())))
        }
        CAP_INFO_MEMORY_PHYS_BASE =>
        {
            if tag != CapTag::Memory
            {
                return Err(SyscallError::InvalidArgument);
            }
            // The physical base answers only a holder of `MemRights::PHYS`:
            // the queried cap carries it, or the caller names in `arg2` a
            // Memory cap of its own that does (core/kernel/docs/syscalls.md
            // § `SYS_CAP_INFO`). The credential is pinned only for the check.
            // Whichever holds it is folded into the object read below as data:
            // the queried cap's `PHYS` through the rights hidden at resolution,
            // the credential's through the object its lookup folds `PHYS`
            // into. A path past a mispredicted refusal reads a null object
            // (core/kernel/docs/capability-internals.md § Speculative-Execution
            // Hardening).
            let mut phys_held = slot.rights_mask(MemRights::PHYS.erase());
            if !rights.contains(MemRights::PHYS.erase())
            {
                let credential = tf.arg(2);
                if credential == 0
                {
                    return Err(SyscallError::InsufficientRights);
                }
                // SAFETY: caller_cspace is the running thread's bound CSpace;
                // no lock held.
                let held =
                    unsafe { super::lookup_cap(caller_cspace, credential, MemRights::PHYS) }?;
                // The mask reads the folded object's address itself, not a
                // test of it, so no branch the lookup took on the object lets
                // the compiler fold it: all-ones when the address is non-null.
                let credential_object = held.object.map_or(0, |object| object.as_ptr().addr());
                phys_held |= crate::arch::nospec::index_mask(0, credential_object);
                drop(held);
            }
            let memory = crate::arch::nospec::select_ptr(
                phys_held,
                slot.object_of(CapTag::Memory),
                core::ptr::null_mut(),
            );
            // SAFETY: tag confirmed Memory, and the caller holds `PHYS` (checked
            // above), so `memory` is the MemoryObject `slot` pins.
            let memory = unsafe { &*memory.cast::<MemoryObject>() };
            Ok(memory.base)
        }
        CAP_INFO_MEMORY_MAPPINGS =>
        {
            if tag != CapTag::Memory
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Memory.
            let memory = unsafe { &*(slot.object_of(CapTag::Memory).cast::<MemoryObject>()) };
            // Read-lock the region so a concurrent split cannot shrink it
            // between the window check and the walk.
            let _guard = crate::cap::object::MemoryReadGuard::acquire(memory);
            let (offset, len) = mappings_window(
                tf.arg(2),
                tf.arg(3),
                memory.size,
                CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES,
            )
            .ok_or(SyscallError::InvalidArgument)?;
            // Order the caller's earlier revokes before the count reads, the
            // issuer's side of the revocation/map boundary that
            // `sys_mem_map`'s second handle lookup closes
            // (core/kernel/docs/memory-internals.md § Frame Map Table).
            core::sync::atomic::fence(Ordering::SeqCst);
            Ok(crate::mm::frame_map::mappings_in(
                region_phys(memory, offset),
                len,
            ))
        }
        CAP_INFO_PMU_COUNTERS =>
        {
            if tag != CapTag::PmuControl
            {
                return Err(SyscallError::InvalidArgument);
            }
            // The description names the CPU's hardware, not an object's state,
            // so it answers only the authority to program it.
            slot.object_with(PmuRights::CONFIGURE)?;
            // SAFETY: syscall context on a CPU whose per-CPU pointer is
            // installed.
            let info = unsafe { crate::perfmon::info() };
            if !info.present()
            {
                return Err(SyscallError::NotSupported);
            }
            Ok(info.pack())
        }
        CAP_INFO_THREAD_STATE =>
        {
            if tag != CapTag::Thread
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Thread; header at offset 0 of ThreadObject.
            let thr_obj = unsafe { &*(slot.object_of(CapTag::Thread).cast::<ThreadObject>()) };
            let target_tcb = thr_obj.tcb;
            if target_tcb.is_null()
            {
                return Err(SyscallError::InvalidCapability);
            }
            // Read under the target's `sched_lock`, which every writer of
            // `state` and `exit_reason` holds (the thread's own exit commit,
            // `exit_current`, holds it and only its own CPU's scheduler
            // lock), so the (`exit_reason`, `state`) pair written in one
            // `Exited` commit is read coherently.
            // SAFETY: target_tcb is the TCB of the Thread object `slot` pins
            // for the call, so a sibling's concurrent delete of the last Thread
            // cap cannot free it before these reads.
            let tcb_lock = unsafe { &(*target_tcb).sched_lock };
            // SAFETY: no lock is held; lock_raw / unlock_raw paired below.
            let saved = unsafe { tcb_lock.lock_raw() };
            // SAFETY: target_tcb is live (as above); state is read under its
            // held sched_lock.
            let state = unsafe { (*target_tcb).state };
            // SAFETY: target_tcb is live (as above); exit_reason is read under
            // its held sched_lock.
            let exit_reason = unsafe { (*target_tcb).exit_reason };
            // SAFETY: paired with lock_raw above.
            unsafe { tcb_lock.unlock_raw(saved) };
            let state_code = match state
            {
                ThreadState::Created => THREAD_STATE_CREATED,
                ThreadState::Exited => THREAD_STATE_EXITED,
                ThreadState::Ready
                | ThreadState::Running
                | ThreadState::Blocked
                | ThreadState::Stopped => THREAD_STATE_ALIVE,
            };
            let reason_low = exit_reason & 0xFFFF_FFFF;
            Ok((u64::from(state_code) << 32) | reason_low)
        }
        CAP_INFO_THREAD_UPCALL =>
        {
            if tag != CapTag::Thread
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Thread; header at offset 0 of ThreadObject.
            let thr_obj = unsafe { &*(slot.object_of(CapTag::Thread).cast::<ThreadObject>()) };
            let target_tcb = thr_obj.tcb;
            if target_tcb.is_null()
            {
                return Err(SyscallError::InvalidCapability);
            }
            // SAFETY: target_tcb is the TCB of the Thread object `slot` pins
            // for the call; no lock is held.
            Ok(unsafe { crate::ipc::upcall::info(target_tcb) })
        }
        CAP_INFO_THREAD_PLACEMENT =>
        {
            if tag != CapTag::Thread
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Thread; header at offset 0 of ThreadObject.
            let thr_obj = unsafe { &*(slot.object_of(CapTag::Thread).cast::<ThreadObject>()) };
            let target_tcb = thr_obj.tcb;
            if target_tcb.is_null()
            {
                return Err(SyscallError::InvalidCapability);
            }
            // SAFETY: target_tcb is the TCB of the Thread object `slot` pins
            // for the call; no lock is held.
            unsafe { crate::sched::placement_view(target_tcb, tf.arg(2)) }
                .ok_or(SyscallError::InvalidArgument)
        }
        CAP_INFO_ASPACE_PT_BUDGET =>
        {
            if tag != CapTag::AddressSpace
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed AddressSpace.
            let as_obj = unsafe {
                &*(slot
                    .object_of(CapTag::AddressSpace)
                    .cast::<AddressSpaceObject>())
            };
            Ok(as_obj.pt_growth_budget_bytes.load(Ordering::Acquire))
        }
        CAP_INFO_IRQ_MSG_ADDRESS | CAP_INFO_IRQ_MSG_DATA =>
        {
            if tag != CapTag::Interrupt
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed Interrupt.
            let io = unsafe { &*(slot.object_of(CapTag::Interrupt).cast::<InterruptObject>()) };
            if io.count != 1
            {
                return Err(SyscallError::InvalidArgument);
            }
            // A wired line's id names no message target, so it answers None.
            let (address, data) =
                crate::irq::message(io.start).ok_or(SyscallError::InvalidArgument)?;
            if field == CAP_INFO_IRQ_MSG_ADDRESS
            {
                Ok(address)
            }
            else
            {
                Ok(u64::from(data))
            }
        }
        CAP_INFO_IRQ_REMAP_ENTRY | CAP_INFO_IRQ_REMAP_HANDLES =>
        {
            if tag != CapTag::Interrupt
            {
                return Err(SyscallError::InvalidArgument);
            }
            let remap_error = |e| match e
            {
                crate::irq::RemapError::NotSupported => SyscallError::NotSupported,
                crate::irq::RemapError::State => SyscallError::InvalidState,
            };
            if field == CAP_INFO_IRQ_REMAP_HANDLES
            {
                return crate::arch::current::interrupts::remap_handles().map_err(remap_error);
            }
            // SAFETY: tag confirmed Interrupt.
            let io = unsafe { &*(slot.object_of(CapTag::Interrupt).cast::<InterruptObject>()) };
            if io.count != 1
            {
                return Err(SyscallError::InvalidArgument);
            }
            crate::irq::remap_entry(io.start).map_err(remap_error)
        }
        CAP_INFO_ASPACE_END =>
        {
            if tag != CapTag::AddressSpace
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed AddressSpace.
            let as_obj = unsafe {
                &*(slot
                    .object_of(CapTag::AddressSpace)
                    .cast::<AddressSpaceObject>())
            };
            let as_ptr = as_obj.address_space;
            if as_ptr.is_null()
            {
                return Err(SyscallError::InvalidCapability);
            }
            // SAFETY: as_ptr is the AddressSpace the pinned wrapper holds, live
            // while the pin holds the wrapper; no lock is held.
            let retained = unsafe { crate::mm::address_space::AddressSpace::retained_end(as_ptr) };
            // The flag tells an end with reason 0 (a clean exit) from no end.
            Ok(retained.map_or(0, |reason| syscall::ASPACE_ENDED | reason))
        }
        CAP_INFO_CSPACE_CAPACITY =>
        {
            const PAGE: u64 = crate::mm::PAGE_SIZE as u64;
            const LEAF_SLOTS: u64 = crate::cap::cspace::L2_SIZE as u64;
            const REACHABLE: u64 = crate::cap::cspace::MAX_SLOTS_STRUCTURAL as u64 - 1;
            if tag != CapTag::CSpace
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed CSpace; header at offset 0 of CSpaceKernelObject.
            let cs_obj = unsafe { &*(slot.object_of(CapTag::CSpace).cast::<CSpaceKernelObject>()) };
            let target = cs_obj.cspace;
            if target.is_null()
            {
                return Err(SyscallError::InvalidCapability);
            }
            // Currently-backed capacity: slots already threaded onto pages
            // plus what the remaining growth-budget pages would add, clamped
            // to the highest reachable count (the structural ceiling minus
            // the permanently-reserved slot 0). A mild over-estimate: page 0
            // is counted before it exists (reserved slot 0), and past the
            // direct region roughly one budget page per DIR_FANOUT leaves
            // is spent on a directory page that backs no slots. Headroom
            // triggers tolerate both. The budget read is outside the CSpace
            // lock, so grows landing between the two reads skew the sum;
            // the value is advisory and the same triggers tolerate the
            // skew.
            // SAFETY: cs_obj.cspace validated non-null; the pinned wrapper
            // keeps the CSpace live.
            let lock = unsafe { &(*target).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: target is live (as above); allocated_slots is mutated
            // only under the CSpace lock, held here.
            let allocated = unsafe { (*target).allocated_slots() };
            // SAFETY: target is live (as above).
            let lock = unsafe { &(*target).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            let allocated = allocated as u64;
            let budget = cs_obj.cspace_growth_budget_bytes.load(Ordering::Acquire);
            // Saturating, as the clamp to REACHABLE below makes exact.
            let backed = (budget / PAGE)
                .saturating_mul(LEAF_SLOTS)
                .saturating_add(allocated);
            Ok(backed.min(REACHABLE))
        }
        CAP_INFO_CSPACE_USED =>
        {
            if tag != CapTag::CSpace
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed CSpace.
            let cs_obj = unsafe { &*(slot.object_of(CapTag::CSpace).cast::<CSpaceKernelObject>()) };
            let target = cs_obj.cspace;
            if target.is_null()
            {
                return Err(SyscallError::InvalidCapability);
            }
            // SAFETY: cs_obj.cspace validated non-null; the pinned wrapper
            // keeps the CSpace live.
            let lock = unsafe { &(*target).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: target is live (as above); the two usize fields
            // populated_count derives from are mutated only under the CSpace
            // lock, held here.
            let used = unsafe { (*target).populated_count() };
            // SAFETY: target is live (as above).
            let lock = unsafe { &(*target).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            Ok(used as u64)
        }
        CAP_INFO_CSPACE_BUDGET =>
        {
            if tag != CapTag::CSpace
            {
                return Err(SyscallError::InvalidArgument);
            }
            // SAFETY: tag confirmed CSpace.
            let cs_obj = unsafe { &*(slot.object_of(CapTag::CSpace).cast::<CSpaceKernelObject>()) };
            Ok(cs_obj.cspace_growth_budget_bytes.load(Ordering::Acquire))
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

/// `SYS_ENDPOINT_BADGE` (69): read the badge of an Endpoint capability the
/// caller holds, proving with a Receive capability on the same endpoint that
/// it serves that endpoint.
///
/// arg0 = Endpoint cap handle carrying `RECEIVE` (the proof).
/// arg1 = Endpoint cap handle whose badge is read (any rights).
///
/// Returns `0`, with the badge of arg1's slot in the secondary return
/// register (`0` for an un-badged cap). A server mints every badge on its
/// endpoint, or trusts the minters it gave an un-badged source, so the read
/// discloses nothing its receive path would not; the same-object test is what
/// makes the badge a server's to read rather than any holder's
/// (`docs/capability-model.md` § Badges). No capability is created and no
/// kernel address crosses: the badge is the derivation badge of a cap the
/// caller holds (`core/kernel/docs/cross-boundary-disclosure.md`).
///
/// # Errors
/// `InvalidCapability` for either handle when it is null, stale, empty, or
/// not an Endpoint; `InsufficientRights` when arg0 lacks `RECEIVE`;
/// `InvalidArgument` when the two caps name different endpoints.
#[cfg(not(test))]
pub fn sys_endpoint_badge(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::slot::EpRights;

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above; cspace field set at thread creation.
    let cspace = unsafe { (*tcb).cspace };
    // SAFETY: cspace is the running thread's bound CSpace (or null, refused
    // there); no lock is held.
    let proof = unsafe { super::lookup_cap(cspace, tf.arg(0), EpRights::RECEIVE) }?;
    // SAFETY: as above.
    let named = unsafe { super::lookup_cap(cspace, tf.arg(1), EpRights::NONE) }?;
    // Both pins hold their objects, so neither endpoint can be freed and its
    // memory reused for another between the lookups and this comparison.
    // A refused lookup leaves its object `None`, so with both refusals
    // mispredicted only the `is_some` test keeps `None == None` from passing.
    #[expect(
        clippy::needless_bitwise_bool,
        reason = "the tests combine with `&`, not `&&`, so each is evaluated as a value with no \
                  branch a misprediction could take past it"
    )]
    let same = proof.object.is_some() & (proof.object == named.object);
    // The mask is taken ahead of the branch it backs, so it depends on the
    // comparison and not on the branch: the badge leaves selected as data, and
    // a path a mispredicted refusal reaches returns 0, never another
    // endpoint's badge.
    let mask = crate::arch::nospec::mask_if(same) as u64;
    if !same
    {
        return Err(SyscallError::InvalidArgument);
    }
    tf.set_ipc_return(0, named.badge & mask);
    Ok(0)
}

/// `SYS_CAP_BIND_SOLE_REFERENCE` (74): post `(0, correlator)` to an event
/// queue once, the first time the kernel finds the object a capability names
/// at one reference after the bind, or at the object's death.
///
/// arg0 = cap handle of any type, naming the observed object.
/// arg1 = `EventQueue` cap handle carrying `POST`.
/// arg2 = correlator, the tag word of the post.
///
/// The binding takes one observer node from the queue's pool and a reference
/// on the queue, both until it posts, and binds the object, not the slot
/// (core/kernel/docs/capability-internals.md § Sole-Reference Observers). The
/// bind's own pin counts as a reference until the call returns; when no other
/// holder than the slot remains, its release is the fall to one reference,
/// which the next drain posts, as for any release.
///
/// # Errors
/// `InvalidCapability` for arg0 when it is null, stale, or empty, and for
/// arg1 when it is null, stale, empty, or not an `EventQueue`;
/// `InsufficientRights` when arg1 lacks `POST`; `OutOfMemory` when the
/// queue has no free observer node; `QuotaExceeded` when the queue's
/// reference count is at `REF_COUNT_LIMIT`.
#[cfg(not(test))]
pub fn sys_cap_bind_sole_reference(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::EventQueueObject;
    use crate::cap::slot::EqRights;

    let cap_handle = tf.arg(0);
    let eq_handle = tf.arg(1);
    let correlator = tf.arg(2);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above; cspace field set at thread creation.
    let cspace = unsafe { (*tcb).cspace };
    if cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // The observed object, pinned for the call: the pin is a reference, so
    // the object is live and its count at two or more while the bind links.
    // Dropping `slot` at the return releases the pin through `dec_ref`.
    // SAFETY: cspace is the running thread's bound CSpace; no lock held.
    let slot = unsafe { super::pin_slot(cspace, cap_handle) }?;
    let object = slot.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: as above.
    let eq_slot = unsafe { super::lookup_cap(cspace, eq_handle, EqRights::POST) }?;
    let eq = eq_slot
        .object
        .ok_or(SyscallError::InvalidCapability)?
        .as_ptr()
        .cast::<EventQueueObject>();

    // SAFETY: eq is the EventQueueObject `eq_slot` pins for the call.
    let eq_state = unsafe { (*eq).state };
    // SAFETY: eq_state is the state of the queue `eq_slot` pins for the call;
    // no lock is held.
    let node = unsafe { crate::ipc::event_queue::event_queue_take_observer(eq_state) };
    if node.is_null()
    {
        return Err(SyscallError::OutOfMemory);
    }
    // The binding's reference is checked against REF_COUNT_LIMIT: the number
    // of bindings on one queue grows with the nodes its creator funds.
    // SAFETY: eq is pinned by `eq_slot`; header at offset 0.
    if let Err(e) = unsafe { (*eq).header.try_inc_ref() }
    {
        // SAFETY: the node was never linked and eq is pinned by `eq_slot`.
        unsafe { crate::ipc::event_queue::event_queue_return_observer(eq_state, node) };
        return Err(e);
    }
    // SAFETY: node is this queue's and on no list, so only this thread reaches
    // it.
    unsafe { (*node).correlator = correlator };
    // SAFETY: `slot` pins the object for the call.
    let object = unsafe { object.as_ref() };
    // SAFETY: node is a pool node on no list, with its queue and correlator
    // set, living in the queue that the reference just taken keeps live until
    // the drain returns the node; `slot` holds a reference on the object
    // across the call; no lock is held.
    unsafe {
        crate::cap::sole_reference::TABLE
            .link(node.cast::<crate::ipc::event_queue::ObserverNode>(), object);
    }
    Ok(0)
}

/// `SYS_ENDPOINT_IDENTIFY` (73): answer whether a capability the caller holds
/// names the endpoint of an Endpoint capability carrying `IDENTIFY`.
///
/// arg0 = Endpoint cap handle carrying `IDENTIFY` (the key).
/// arg1 = cap handle of any type, the one asked about.
///
/// Returns `1` when arg1's slot names the Endpoint object arg0's slot names,
/// else `0`: a cap on another endpoint and a cap of another type answer
/// alike. Nothing else crosses: no badge, rights word, or kernel address
/// (`core/kernel/docs/cross-boundary-disclosure.md`). The endpoint's creator
/// alone receives `IDENTIFY` at creation, and a derive or copy only narrows,
/// so a holder recognizes the endpoint only where its owner consented
/// (`docs/capability-model.md` § IPC Endpoint).
///
/// # Errors
/// `InvalidCapability` for arg0 when it is null, stale, empty, or not an
/// Endpoint, and for arg1 when it is null, stale, or empty;
/// `InsufficientRights` when arg0 lacks `IDENTIFY`.
#[cfg(not(test))]
pub fn sys_endpoint_identify(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::slot::EpRights;

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above; cspace field set at thread creation.
    let cspace = unsafe { (*tcb).cspace };
    // SAFETY: cspace is the running thread's bound CSpace (or null, refused
    // there); no lock is held.
    let key = unsafe { super::lookup_cap(cspace, tf.arg(0), EpRights::IDENTIFY) }?;
    // SAFETY: as above.
    let asked = unsafe { super::pin_slot(cspace, tf.arg(1)) }?;
    // Both pins hold their objects, so neither can be freed and its memory
    // reused for another object between the lookups and this comparison. A
    // refused lookup leaves its object `None`, so with both refusals
    // mispredicted only the `is_some` test keeps `None == None` from
    // answering `1`.
    #[expect(
        clippy::needless_bitwise_bool,
        reason = "the tests combine with `&`, not `&&`, so each is evaluated as a value with no \
                  branch a misprediction could take past it"
    )]
    let same = key.object.is_some() & (key.object == asked.object);
    Ok(u64::from(same))
}

// ── Test stubs ─────────────────────────────────────────────────────────────────
// These stubs satisfy the type checker for host test builds. Syscall handlers
// are never called in host tests; the stubs exist only so the module compiles.

#[cfg(test)]
pub fn sys_cap_create_thread(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_cap_derive(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_cap_delete(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_cap_revoke(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_cap_move(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

/// The byte window `(offset, len)` of a `CAP_INFO_MEMORY_MAPPINGS` query: pages
/// `first_page .. first_page + pages` of a region of `region_bytes`, or `None`
/// when `pages` is 0 or above `max_pages`, or the window runs past the region.
/// Every product and sum is checked, so no register value wraps into range.
/// The window returned is clamped to the region as data
/// (`nospec::mask_span_u64`), so the frame-map walk of a path past a
/// mispredicted check reads no count outside the region
/// (core/kernel/docs/capability-internals.md § Speculative-Execution
/// Hardening).
fn mappings_window(
    first_page: u64,
    pages: u64,
    region_bytes: u64,
    max_pages: u64,
) -> Option<(u64, u64)>
{
    if pages == 0 || pages > max_pages
    {
        return None;
    }
    let page = crate::mm::PAGE_SIZE as u64;
    let offset = first_page.checked_mul(page)?;
    let len = pages.checked_mul(page)?;
    if offset.checked_add(len)? > region_bytes
    {
        return None;
    }
    Some(crate::arch::nospec::mask_span_u64(
        offset,
        len,
        region_bytes,
    ))
}

#[cfg(test)]
mod tests
{
    use super::{CAP_INFO_FIELD_BOUND, mappings_window};

    // Defect guarded: a selector added at or past the dispatch bound without
    // raising it would be refused, and a bound left above the selectors would
    // let a mispredicted refusal index past the dispatch's jump table.
    #[test]
    fn cap_info_field_bound_is_one_past_the_highest_selector()
    {
        let selectors = [
            syscall::CAP_INFO_TAG_RIGHTS,
            syscall::CAP_INFO_MEMORY_SIZE,
            syscall::CAP_INFO_MEMORY_AVAILABLE,
            syscall::CAP_INFO_MEMORY_HAS_RETYPE,
            syscall::CAP_INFO_ASPACE_PT_BUDGET,
            syscall::CAP_INFO_CSPACE_CAPACITY,
            syscall::CAP_INFO_CSPACE_USED,
            syscall::CAP_INFO_CSPACE_BUDGET,
            syscall::CAP_INFO_MEMORY_PHYS_BASE,
            syscall::CAP_INFO_THREAD_STATE,
            syscall::CAP_INFO_TLB_ELIDED,
            syscall::CAP_INFO_TLB_PERFORMED,
            syscall::CAP_INFO_MEMORY_MAPPINGS,
            syscall::CAP_INFO_SOLE_REFERENCE,
            syscall::CAP_INFO_ASPACE_END,
            syscall::CAP_INFO_IRQ_MSG_ADDRESS,
            syscall::CAP_INFO_IRQ_MSG_DATA,
            syscall::CAP_INFO_IRQ_REMAP_ENTRY,
            syscall::CAP_INFO_IRQ_REMAP_HANDLES,
            syscall::CAP_INFO_THREAD_UPCALL,
            syscall::CAP_INFO_THREAD_PLACEMENT,
            syscall::CAP_INFO_MEMORY_NODE,
            syscall::CAP_INFO_PMU_COUNTERS,
        ];
        assert!(selectors.iter().all(|&s| s < CAP_INFO_FIELD_BOUND));
        assert_eq!(
            selectors.iter().max().map(|m| m + 1),
            Some(CAP_INFO_FIELD_BOUND)
        );
    }

    // Defect guarded: a window check that wrapped, accepted an empty or
    // over-long window, or let a window run past the region would count
    // frames outside the caller's Memory cap or walk unboundedly.
    #[test]
    fn mappings_window_accepts_windows_inside_the_region_and_refuses_the_rest()
    {
        let page = crate::mm::PAGE_SIZE as u64;
        let region = 1024 * page;
        assert_eq!(mappings_window(0, 512, region, 512), Some((0, 512 * page)));
        assert_eq!(
            mappings_window(512, 512, region, 512),
            Some((512 * page, 512 * page))
        );
        assert_eq!(
            mappings_window(1023, 1, region, 512),
            Some((1023 * page, page))
        );
        assert_eq!(mappings_window(0, 0, region, 512), None);
        assert_eq!(mappings_window(0, 513, region, 512), None);
        assert_eq!(mappings_window(513, 512, region, 512), None);
        assert_eq!(mappings_window(1024, 1, region, 512), None);
        assert_eq!(mappings_window(u64::MAX / page + 1, 1, region, 512), None);
        assert_eq!(mappings_window(u64::MAX / page, 1, u64::MAX, 512), None);
    }
}
