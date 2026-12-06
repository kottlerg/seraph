// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/transfer.rs

//! Capability move — `SYS_CAP_MOVE` and IPC capability transfer.
//!
//! Relocates an occupied slot to a fresh slot in the same or another
//! `CSpace`. The destination takes the source's exact position in the
//! derivation tree: parent, siblings, and every child are repointed onto
//! it, and the source slot is freed. A slot can have arbitrarily many
//! children, so the child migration runs in [`MAX_REPARENT_EDITS`] batches
//! with `DERIVATION_LOCK` released in between; the tree is consistent and
//! every node stays inside every ancestor's revoke reach at each release.
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md)
//! § Move.

use core::num::NonZeroU32;
use core::ptr::NonNull;

use syscall::SyscallError;

use super::cspace::CSpace;
use super::derivation::{
    MAX_REPARENT_EDITS, link_child, reparent_children, resolve_slot, unlink_node,
};
use super::object::KernelObjectHeader;
use super::slot::{CapTag, SlotId};

/// A move whose child migration has not finished: both slots are live and
/// pinned, the destination hangs under the source as its derivation child
/// (so every ancestor's revoke still reaches it and the children already
/// migrated beneath it), and the source keeps the children not yet moved.
#[derive(Clone, Copy, Debug)]
pub struct CapMove
{
    src: SlotId,
    src_gen: u32,
    dst: SlotId,
    dst_gen: u32,
    /// Destination handle (generation + index), minted at insert.
    handle: u64,
    object: NonNull<KernelObjectHeader>,
}

impl CapMove
{
    /// The destination handle the move will return.
    pub fn handle(&self) -> u64
    {
        self.handle
    }
}

/// Outcome of one move step.
#[derive(Debug)]
pub enum MoveStep
{
    /// The move completed. `release` is the object reference the freed
    /// source slot held; the caller drops it with
    /// [`release_moved_object`] after releasing every lock (`None` when a
    /// concurrent operation consumed the source and its reference).
    Done
    {
        handle: u64,
        release: Option<NonNull<KernelObjectHeader>>,
    },
    /// Children remain. Release `DERIVATION_LOCK` and continue with
    /// [`move_cap_drive`].
    Pending(CapMove),
    /// The move cannot complete. `InvalidCapability`: both slots are gone (an
    /// ancestor's revoke freed them, or their `CSpace`s are being torn down).
    /// `InvalidState`: the destination is gone (an ancestor's revoke reached
    /// it after hoisting it, or its `CSpace` is being torn down) while the
    /// source is still live — the source keeps the capability, the children
    /// that remained under it, and, once the destination's drain re-links
    /// them, the children already migrated.
    Lost(SyscallError),
    /// The liveness backstop tripped (`MAX_REPARENT_BATCHES`): the source's
    /// child list kept growing (deriving from the pinned source is refused, but
    /// deleting one of its children promotes that child's children to it; see
    /// capability-internals.md § Move). Both slots stay live and unpinned, the
    /// destination a derived child of the source — the shape `SYS_CAP_COPY`
    /// produces — so a revoke on the source reclaims it.
    Abandoned
    {
        handle: u64
    },
}

/// Where [`move_cap_begin`] places the destination slot.
#[derive(Clone, Copy, Debug)]
pub enum Placement
{
    /// Any free slot, leaving the destination's IPC receive reserve free
    /// (`SYS_CAP_MOVE` without an explicit index).
    Any,
    /// Any free slot, the IPC receive reserve included (IPC capability
    /// transfer; core/kernel/docs/capability-internals.md § IPC Receive
    /// Reserve).
    IpcTransfer,
    /// This index (`insert_cap_at`, whose leaves the syscall path pre-grows).
    At(NonZeroU32),
}

/// Who holds the source `CSpace` lock when a batch frees the source slot.
#[derive(Clone, Copy)]
enum SourceLock
{
    /// The caller holds it (`move_cap_begin`, under the lock pair).
    Held,
    /// Nobody; the batch takes it for the free (`move_cap_drive`).
    Take,
}

/// How a move's destination takes its object reference.
#[derive(Clone, Copy)]
pub enum DestRef
{
    /// Checked against `REF_COUNT_LIMIT` here; the move refuses
    /// `QuotaExceeded` at the ceiling (`SYS_CAP_MOVE`).
    Checked,
    /// Taken unchecked: the caller checked the ceiling for every cap of the
    /// operation under the same lock hold, before its first move
    /// ([`check_transfer_ref_limits`]; an IPC transfer, which must not refuse
    /// one cap after another has moved).
    Prechecked,
}

/// Refuse a set of transfer handles one of which names an object at
/// [`REF_COUNT_LIMIT`](super::object::REF_COUNT_LIMIT), so a message's moves
/// can take their destinations' references unchecked
/// ([`DestRef::Prechecked`]) and none refuses one cap after earlier ones
/// moved. A handle whose slot is empty or out of range passes: the slot
/// validation that accompanies this check refuses it.
///
/// # Errors
///
/// `QuotaExceeded` when any handle's object is at the ceiling.
///
/// # Safety
///
/// The caller holds `cs`'s lock, so every occupied slot's object is live for
/// the call.
pub unsafe fn check_transfer_ref_limits(cs: &CSpace, handles: &[u64]) -> Result<(), SyscallError>
{
    for &handle in handles
    {
        let at_limit = cs
            .slot(syscall::cap_handle_index(handle))
            .and_then(super::slot::CapabilitySlot::object)
            // SAFETY: caller contract: an occupied slot's object is live
            // while the CSpace lock is held.
            .is_some_and(|o| unsafe { o.as_ref() }.at_ref_limit());
        if at_limit
        {
            return Err(SyscallError::QuotaExceeded);
        }
    }
    Ok(())
}

/// Begin a move: take the destination's object reference (as `dst_ref`
/// says), insert the destination, pin both slots, and migrate the first
/// batch of children. Completes inside this hold when the source has at most
/// [`MAX_REPARENT_EDITS`] children.
///
/// `src_handle` carries the caller's generation and is validated here,
/// under the locks, against the slot it names (#349). `placement` picks the
/// destination slot ([`Placement`]).
///
/// On error both slots and the object's reference count are as they were;
/// an explicit-index insert may have materialised leaves in the destination,
/// which stay as free capacity.
///
/// # Contract
///
/// - **Caller must hold `DERIVATION_LOCK`** for writing.
/// - **Caller must hold both `CSpace` locks** (or the single lock when the
///   pointers are equal), acquired via `lock_cspace_pair`.
///
/// # Safety
///
/// `src_cspace` and `dst_cspace` must be valid, live `CSpace` pointers.
pub unsafe fn move_cap_begin(
    src_cspace: *mut CSpace,
    src_handle: u64,
    dst_cspace: *mut CSpace,
    placement: Placement,
    dst_ref: DestRef,
) -> Result<MoveStep, SyscallError>
{
    // SAFETY: caller contract.
    let mv = unsafe { stage_move(src_cspace, src_handle, dst_cspace, placement, dst_ref)? };
    // SAFETY: DERIVATION_LOCK held (caller contract); both slots live and
    // pinned; the source lock is held by the caller.
    Ok(unsafe { move_cap_step(&mv, SourceLock::Held) })
}

/// Validate the source, take the destination's object reference (refusing
/// `QuotaExceeded` at the ceiling when `dst_ref` is [`DestRef::Checked`]),
/// insert the destination (releasing that reference if the insert fails), and
/// pin both slots.
///
/// # Safety
///
/// As for [`move_cap_begin`].
unsafe fn stage_move(
    src_cspace: *mut CSpace,
    src_handle: u64,
    dst_cspace: *mut CSpace,
    placement: Placement,
    dst_ref: DestRef,
) -> Result<CapMove, SyscallError>
{
    let src_idx = syscall::cap_handle_index(src_handle);
    let src_idx_nz = NonZeroU32::new(src_idx).ok_or(SyscallError::InvalidCapability)?;

    let (tag, rights, object, badge, src_gen) = {
        // SAFETY: caller contract.
        let cs = unsafe { &*src_cspace };
        let slot = cs.slot(src_idx).ok_or(SyscallError::InvalidCapability)?;
        if slot.tag() == CapTag::Null || slot.generation() != syscall::cap_handle_gen(src_handle)
        {
            return Err(SyscallError::InvalidCapability);
        }
        // A multi-batch revoke, move, IPC capability transfer, or range split already in
        // flight on this slot (see `CapabilitySlot::pinned`). Transient —
        // retry once it ends.
        if slot.pinned()
        {
            return Err(SyscallError::InvalidState);
        }
        let word = slot.word();
        (
            word.tag(),
            word.rights(),
            slot.object().ok_or(SyscallError::InvalidCapability)?,
            slot.badge(),
            word.generation(),
        )
    };

    // The destination takes its own object reference while both slots name
    // the object (capability-internals.md § Move). It is checked like any new
    // slot's (`REF_COUNT_LIMIT`): a move the liveness backstop abandons leaves
    // the destination a live second slot. An IPC transfer checked every cap of
    // its message before its first move, so its moves cannot refuse one cap
    // after another has moved.
    match dst_ref
    {
        DestRef::Checked =>
        {
            // SAFETY: object is the live header the source slot holds.
            unsafe { object.as_ref().try_inc_ref() }?;
        }
        DestRef::Prechecked =>
        {
            // SAFETY: object is the live header the source slot holds.
            unsafe { object.as_ref().inc_ref() };
        }
    }

    let inserted = match placement
    {
        Placement::Any =>
        {
            // SAFETY: caller contract; the destination lock is held.
            unsafe { (*dst_cspace).insert_cap(tag, rights, badge, object) }
        }
        Placement::IpcTransfer =>
        {
            // SAFETY: caller contract; the destination lock is held.
            unsafe { (*dst_cspace).insert_cap_transfer(tag, rights, badge, object) }
        }
        Placement::At(idx) =>
        {
            // SAFETY: caller contract; the destination lock is held.
            unsafe { (*dst_cspace).insert_cap_at(idx.get(), tag, rights, badge, object) }
                .map(|()| idx)
        }
    };
    let dst_idx_nz = match inserted
    {
        Ok(idx) => idx,
        Err(e) =>
        {
            // SAFETY: undoes the increment above; the source slot's own
            // reference keeps the count above zero.
            unsafe { object.as_ref().dec_ref() };
            return Err(SyscallError::from(e));
        }
    };

    // SAFETY: caller contract; the destination lock is held.
    let (dst_gen, handle) = unsafe {
        let cs = &*dst_cspace;
        if let Some(slot) = cs.slot(dst_idx_nz.get())
        {
            slot.pin();
        }
        (
            cs.slot(dst_idx_nz.get())
                .map_or(0, super::slot::CapabilitySlot::generation),
            cs.cap_handle(dst_idx_nz),
        )
    };
    // SAFETY: caller contract; the source lock is held.
    unsafe {
        if let Some(slot) = (*src_cspace).slot(src_idx)
        {
            slot.pin();
        }
    }

    // SAFETY: caller contract.
    let src_id = unsafe { (*src_cspace).id() };
    // SAFETY: caller contract.
    let dst_id = unsafe { (*dst_cspace).id() };
    Ok(CapMove {
        src: SlotId::current(src_id, src_idx_nz),
        src_gen,
        dst: SlotId::current(dst_id, dst_idx_nz),
        dst_gen,
        handle,
        object,
    })
}

/// Drive a pending move to completion, one [`MAX_REPARENT_EDITS`] batch
/// per `DERIVATION_LOCK` hold, revalidating both slots before each and taking
/// this CPU's pending interrupts between two holds. Never
/// returns [`MoveStep::Pending`]; the source's object reference is
/// released here.
///
/// Must be called from syscall context with interrupts disabled and no lock
/// held (`DERIVATION_LOCK`, a `CSpace` lock, an IPC source lock, a per-TCB
/// `sched_lock`, a per-CPU scheduler lock, or the sleep-list lock): it takes
/// `DERIVATION_LOCK` per batch and the source `CSpace` lock for the final
/// free, and drops the freed source's reference through
/// [`release_moved_object`], whose contract excludes the rest.
pub fn move_cap_drive(mv: CapMove) -> MoveStep
{
    use super::derivation::{DERIVATION_LOCK, MAX_REPARENT_BATCHES};

    // The first batch ran in `move_cap_begin`.
    let mut batches: u32 = 1;
    let mut mv = mv;
    loop
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held.
        let step = unsafe { drive_batch(&mv, &mut batches, MAX_REPARENT_BATCHES) };
        if let MoveStep::Pending(_) = step
        {
            // Another batch follows: take this CPU's pending interrupts
            // between the two (no lock is held, per this function's
            // contract); the next hold revalidates both slots.
            DERIVATION_LOCK.write_unlock_between_batches();
        }
        else
        {
            DERIVATION_LOCK.write_unlock();
        }

        match step
        {
            MoveStep::Pending(next) => mv = next,
            MoveStep::Done { handle, release } =>
            {
                if let Some(obj) = release
                {
                    // SAFETY: the freed source slot's reference;
                    // `DERIVATION_LOCK` is released, and this function's
                    // precondition (syscall context, interrupts disabled, no
                    // lock held) covers `release_moved_object`'s contract.
                    unsafe { release_moved_object(obj) };
                }
                return MoveStep::Done {
                    handle,
                    release: None,
                };
            }
            settled @ (MoveStep::Lost(_) | MoveStep::Abandoned { .. }) => return settled,
        }
    }
}

/// One `move_cap_drive` hold: revalidate both slots, then run a batch or
/// settle the move according to which of them survived. `backstop` is the
/// batch count at which a still-pending move is abandoned
/// (`MAX_REPARENT_BATCHES`; the host tests lower it to reach that arm).
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` for writing.
unsafe fn drive_batch(mv: &CapMove, batches: &mut u32, backstop: u32) -> MoveStep
{
    // SAFETY: caller contract; `live` resolves through the registry.
    let src_live = unsafe { live(mv.src, mv.src_gen, mv.object) };
    // SAFETY: caller contract; `live` resolves through the registry.
    let dst_live = unsafe { live(mv.dst, mv.dst_gen, mv.object) };
    match (src_live, dst_live)
    {
        (false, false) => MoveStep::Lost(SyscallError::InvalidCapability),
        (false, true) =>
        {
            // Whoever took the source — an ancestor's revoke (after hoisting the
            // destination out from under it), or the teardown of the source's
            // `CSpace` (whose drain re-links the destination and the source's
            // remaining children under the source's parent) — releases the
            // reference it holds; the destination is the capability now.
            // SAFETY: caller contract; dst resolved live.
            unsafe { unpin(mv.dst) };
            MoveStep::Done {
                handle: mv.handle,
                release: None,
            }
        }
        (true, false) =>
        {
            // SAFETY: caller contract; src resolved live.
            unsafe { unpin(mv.src) };
            MoveStep::Lost(SyscallError::InvalidState)
        }
        (true, true) =>
        {
            // The backstop below ends the move once the count reaches it.
            *batches = batches.saturating_add(1);
            // SAFETY: caller contract; both slots live and pinned; no
            // CSpace lock is held.
            let step = unsafe { move_cap_step(mv, SourceLock::Take) };
            if let MoveStep::Pending(_) = step
                && *batches >= backstop
            {
                // Liveness backstop: leave the destination where the step
                // re-linked it, as a derived child of the source.
                // SAFETY: caller contract; source slot live.
                unsafe { unpin(mv.src) };
                // SAFETY: caller contract; destination slot live.
                unsafe { unpin(mv.dst) };
                return MoveStep::Abandoned { handle: mv.handle };
            }
            step
        }
    }
}

/// Drop the object reference a freed source slot held; frees the object if
/// that was the last reference, through
/// [`release_ref`](super::object::release_ref), which states where each type
/// is freed. The source slot's object may be bound to the running thread
/// (see core/kernel/docs/capability-internals.md § Move), which is why the
/// `Thread`, `CSpace`, and `AddressSpace` frees are deferred there.
///
/// # Safety
///
/// - `obj` must carry an outstanding reference the caller owns — the one the
///   freed source slot held, as reported by [`MoveStep::Done`].
/// - The remaining preconditions are `release_ref`'s: syscall context with
///   interrupts disabled, and no `DERIVATION_LOCK`, IPC source, per-TCB
///   `sched_lock`, per-CPU scheduler, or sleep-list lock held.
#[cfg(not(test))]
pub unsafe fn release_moved_object(obj: NonNull<KernelObjectHeader>)
{
    // The source slot's free can leave an endpoint with no receiver, when a
    // revoke took the destination meanwhile.
    // SAFETY: the freed source slot's reference is still held; the lock
    // preconditions are the caller's.
    unsafe { crate::ipc::endpoint::release_if_unreceivable(obj) };
    // SAFETY: forwarded caller contract; the freed source slot's reference
    // is the one released.
    unsafe { super::object::release_ref(obj) };
}

/// Host-test variant: the harness leaks its objects, so only the count is
/// kept.
///
/// # Safety
///
/// As for the kernel variant.
#[cfg(test)]
pub unsafe fn release_moved_object(obj: NonNull<KernelObjectHeader>)
{
    // SAFETY: a leaked test header.
    unsafe { obj.as_ref().dec_ref() };
}

/// One migration batch: detach the destination from wherever it hangs (a
/// clean root fresh from insert, the source's child list between batches,
/// or a revoke root's list after a hoist), move up to [`MAX_REPARENT_EDITS`]
/// of the source's children under it, then either finish the move — the
/// destination takes the source's position, the source is freed — or
/// re-link the destination under the source for the next batch.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` for writing; both slots must have
/// been resolved live under this hold.
unsafe fn move_cap_step(mv: &CapMove, src_lock: SourceLock) -> MoveStep
{
    // SAFETY: caller contract.
    unsafe { unlink_node(mv.dst) };
    // SAFETY: caller contract.
    let done = unsafe { reparent_children(mv.src, Some(mv.dst), MAX_REPARENT_EDITS) };
    if !done
    {
        // SAFETY: caller contract; both slots live under this hold, so the
        // link cannot be dropped — a destination left a root between
        // batches would sit outside every ancestor's revoke reach.
        let linked = unsafe { link_child(mv.src, mv.dst) };
        debug_assert!(
            linked,
            "move: destination re-link dropped under DERIVATION_LOCK"
        );
        return MoveStep::Pending(*mv);
    }
    // SAFETY: caller contract.
    unsafe { take_source_position(mv) };
    // SAFETY: caller contract.
    let freed = unsafe { free_source(mv, src_lock) };
    // Guard: a source whose `CSpace` no longer resolves in the registry
    // keeps its slot for that teardown's cascade to release, and `Done` then
    // reports no reference. IPC transfer and the later batches (`live`)
    // resolved the source through the registry under this hold;
    // `SYS_CAP_MOVE`'s first hold validated it through the caller's `CSpace`
    // pointer.
    MoveStep::Done {
        handle: mv.handle,
        release: freed.then_some(mv.object),
    }
}

/// Give the destination the source's links and repoint every neighbour
/// that points at the source; clear the destination's pin.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` for writing; the destination must be
/// a clean root (unlinked) under this hold.
unsafe fn take_source_position(mv: &CapMove)
{
    // SAFETY: caller contract; short-lived borrows, one slot at a time.
    let (parent, prev, next) = match unsafe { resolve_slot(mv.src) }
    {
        Some(s) => (
            s.deriv_parent.get(),
            s.deriv_prev_sibling.get(),
            s.deriv_next_sibling.get(),
        ),
        None => (None, None, None),
    };
    // SAFETY: as above.
    if let Some(d) = unsafe { resolve_slot(mv.dst) }
    {
        d.deriv_parent.set(parent);
        d.deriv_prev_sibling.set(prev);
        d.deriv_next_sibling.set(next);
        d.unpin();
    }
    if let Some(p) = parent
        // SAFETY: as above.
        && let Some(ps) = unsafe { resolve_slot(p) }
        && ps.deriv_first_child.get() == Some(mv.src)
    {
        ps.deriv_first_child.set(Some(mv.dst));
    }
    if let Some(p) = prev
        // SAFETY: as above.
        && let Some(ps) = unsafe { resolve_slot(p) }
        && ps.deriv_next_sibling.get() == Some(mv.src)
    {
        ps.deriv_next_sibling.set(Some(mv.dst));
    }
    if let Some(n) = next
        // SAFETY: as above.
        && let Some(ns) = unsafe { resolve_slot(n) }
        && ns.deriv_prev_sibling.get() == Some(mv.src)
    {
        ns.deriv_prev_sibling.set(Some(mv.dst));
    }
}

/// Free the source slot; the free path resets its links, pin, and
/// generation. Takes the source `CSpace` lock under `DERIVATION_LOCK`
/// (scheduling-internals.md § Lock Hierarchy) unless the caller holds it.
/// Returns whether the slot was freed — `false` when its `CSpace` no longer
/// resolves, in which case the slot and the reference it holds belong to
/// that `CSpace`'s teardown.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` for writing, and the source `CSpace`
/// lock when `src_lock` is [`SourceLock::Held`].
unsafe fn free_source(mv: &CapMove, src_lock: SourceLock) -> bool
{
    let Some(cs) = super::lookup_cspace(mv.src.cspace_id, mv.src.epoch)
    else
    {
        return false;
    };
    match src_lock
    {
        SourceLock::Held =>
        {
            // SAFETY: registry-resolved live CSpace; the caller holds its lock.
            unsafe { (*cs).free_slot(mv.src.index.get()) };
        }
        SourceLock::Take =>
        {
            // SAFETY: registry-resolved live CSpace.
            let lock = unsafe { &(*cs).lock };
            // SAFETY: `saved` is passed verbatim to the `unlock_raw` below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: registry-resolved live CSpace; its lock, taken above, is
            // held.
            unsafe { (*cs).free_slot(mv.src.index.get()) };
            // SAFETY: registry-resolved live CSpace; the lock is borrowed again
            // after `free_slot`'s exclusive borrow of the whole `CSpace`.
            let lock = unsafe { &(*cs).lock };
            // SAFETY: `saved` is the value the `lock_raw` above returned.
            unsafe { lock.unlock_raw(saved) };
        }
    }
    true
}

/// Whether `id` still holds the capability the move is relocating: occupied,
/// same generation, same object, and its `CSpace` not draining. A slot of a
/// `CSpace` whose teardown drain has begun counts as gone, so the move takes
/// no capability into or out of it (core/kernel/docs/capability-internals.md
/// § Move).
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK`.
unsafe fn live(id: SlotId, generation: u32, object: NonNull<KernelObjectHeader>) -> bool
{
    // SAFETY: a registry-resolved `CSpace` stays allocated while
    // DERIVATION_LOCK is held (caller contract); the flag is atomic.
    let draining = super::lookup_cspace(id.cspace_id, id.epoch)
        .is_none_or(|cs| unsafe { (*cs).is_draining() });
    if draining
    {
        return false;
    }
    // SAFETY: caller contract.
    unsafe { resolve_slot(id) }.is_some_and(|s| {
        s.tag() != CapTag::Null && s.generation() == generation && s.object() == Some(object)
    })
}

/// Clear the in-flight pin on `id` if it resolves.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK`.
unsafe fn unpin(id: SlotId)
{
    // SAFETY: caller contract.
    if let Some(s) = unsafe { resolve_slot(id) }
    {
        s.unpin();
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::cap::derivation::harness::*;
    use crate::cap::derivation::{DERIVATION_LOCK, MAX_REPARENT_EDITS};
    use crate::cap::object::ObjectType;
    use crate::cap::slot::CSpaceId;
    use core::sync::atomic::Ordering;

    /// A real header for the moved capability: the move takes and releases
    /// object references, which the harness's dangling object pointers
    /// cannot carry. Refcount starts at 1, standing in for the source slot.
    fn mk_object() -> NonNull<KernelObjectHeader>
    {
        NonNull::from(Box::leak(Box::new(KernelObjectHeader::new(
            ObjectType::Notification,
        ))))
    }

    fn refcount(obj: NonNull<KernelObjectHeader>) -> u32
    {
        // SAFETY: leaked header, valid for the process lifetime.
        unsafe { obj.as_ref() }.ref_count.load(Ordering::Relaxed)
    }

    /// A tree under `root` in `cs`: `src` (holding `obj`) with `kids`
    /// children, and a sibling `sib` after it in `root`'s list. Returns
    /// `(root, src, sib, kids, src_handle)`; the links are wired under the
    /// lock and asserted after release.
    fn mk_tree(
        cs: *mut CSpace,
        id: CSpaceId,
        kids: usize,
        obj: NonNull<KernelObjectHeader>,
    ) -> (SlotId, SlotId, SlotId, Vec<SlotId>, u64)
    {
        let root = occupy(cs, id);
        let src = occupy(cs, id);
        let sib = occupy(cs, id);
        let kids = occupy_many(cs, id, kids);
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        unsafe {
            (*cs)
                .slot(src.index.get())
                .expect("src slot")
                .set_object(obj);
        };
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let src_handle = unsafe { (*cs).cap_handle(src.index) };
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        // SAFETY: DERIVATION_LOCK held; all slots live.
        linked &= unsafe { link_child(root, sib) };
        // SAFETY: DERIVATION_LOCK held; all slots live.
        linked &= unsafe { link_child(root, src) };
        for k in &kids
        {
            // SAFETY: DERIVATION_LOCK held; all slots live.
            linked &= unsafe { link_child(src, *k) };
        }
        DERIVATION_LOCK.write_unlock();
        assert!(linked, "setup links must land");
        (root, src, sib, kids, src_handle)
    }

    /// Snapshot of one slot's derivation links and pin, read under the lock.
    #[derive(Debug, PartialEq, Eq)]
    struct Snap
    {
        parent: Option<SlotId>,
        first_child: Option<SlotId>,
        prev: Option<SlotId>,
        next: Option<SlotId>,
        pinned: bool,
        object: Option<NonNull<KernelObjectHeader>>,
    }

    /// `None` when the slot is Null or its `CSpace` is gone.
    fn snap(id: SlotId) -> Option<Snap>
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held.
        let s = unsafe { resolve_slot(id) }.map(|s| Snap {
            parent: s.deriv_parent.get(),
            first_child: s.deriv_first_child.get(),
            prev: s.deriv_prev_sibling.get(),
            next: s.deriv_next_sibling.get(),
            pinned: s.pinned(),
            object: s.object(),
        });
        DERIVATION_LOCK.write_unlock();
        s
    }

    fn parents_under(kids: &[SlotId], parent: SlotId) -> usize
    {
        kids.iter()
            .filter(|k| snap(**k).is_some_and(|s| s.parent == Some(parent)))
            .count()
    }

    fn dst_of(cs_id: CSpaceId, handle: u64) -> SlotId
    {
        SlotId::current(
            cs_id,
            NonZeroU32::new(syscall::cap_handle_index(handle)).expect("non-zero"),
        )
    }

    /// Run `move_cap_begin` under the lock (the harness holds no `CSpace`
    /// locks; the test `CSpaces` are single-threaded).
    fn begin(
        src_cs: *mut CSpace,
        src_handle: u64,
        dst_cs: *mut CSpace,
        placement: Placement,
    ) -> Result<MoveStep, SyscallError>
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; test CSpaces are live and unshared.
        let r = unsafe { move_cap_begin(src_cs, src_handle, dst_cs, placement, DestRef::Checked) };
        DERIVATION_LOCK.write_unlock();
        r
    }

    /// Assert the completed shape: `dst` sits where `src` was under `root`
    /// (before `sib`), every kid hangs under it, `src` is Null, no pins.
    fn assert_moved(
        root: SlotId,
        src: SlotId,
        sib: SlotId,
        kids: &[SlotId],
        dst: SlotId,
        obj: NonNull<KernelObjectHeader>,
    )
    {
        let d = snap(dst).expect("destination live");
        assert_eq!(d.parent, Some(root));
        assert_eq!(d.prev, None);
        assert_eq!(d.next, Some(sib));
        assert!(!d.pinned, "destination unpinned once moved");
        assert_eq!(d.object, Some(obj));
        assert_eq!(snap(root).expect("root").first_child, Some(dst));
        assert_eq!(snap(sib).expect("sib").prev, Some(dst));
        assert_eq!(
            parents_under(kids, dst),
            kids.len(),
            "every child under dst"
        );
        assert!(snap(src).is_none(), "source slot freed");
    }

    #[test]
    fn single_batch_move_takes_source_position()
    {
        const ID_A: CSpaceId = 3201;
        const ID_B: CSpaceId = 3202;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, sib, kids, handle) = mk_tree(a, ID_A, 3, obj);

        let step = begin(a, handle, b, Placement::Any).expect("begin");
        let MoveStep::Done { handle, release } = step
        else
        {
            panic!("three children complete in one batch: {step:?}");
        };
        assert_eq!(
            release,
            Some(obj),
            "the freed source's reference is handed back"
        );
        assert_eq!(
            refcount(obj),
            2,
            "destination reference taken, source's outstanding"
        );
        // SAFETY: the reference handed back above.
        unsafe { release_moved_object(obj) };
        assert_eq!(refcount(obj), 1);

        let dst = dst_of(ID_B, handle);
        assert_moved(root, src, sib, &kids, dst, obj);
        assert_eq!(count_populated(a), 5, "root, sib, three kids");
        assert_eq!(count_populated(b), 1);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn multi_batch_move_keeps_destination_under_source_between_batches()
    {
        const ID_A: CSpaceId = 3203;
        const ID_B: CSpaceId = 3204;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let kids_n = MAX_REPARENT_EDITS + 44;
        let (root, src, sib, kids, handle) = mk_tree(a, ID_A, kids_n, obj);

        let step = begin(a, handle, b, Placement::Any).expect("begin");
        let MoveStep::Pending(mv) = step
        else
        {
            panic!("more children than one batch must leave work: {step:?}");
        };
        let dst = dst_of(ID_B, mv.handle());

        // Between batches: dst is src's child, both pinned, src still in
        // root's list, one batch of children already under dst.
        let d = snap(dst).expect("destination live");
        assert_eq!(d.parent, Some(src));
        assert!(d.pinned);
        let s = snap(src).expect("source live");
        assert!(s.pinned);
        assert_eq!(s.parent, Some(root));
        assert_eq!(s.next, Some(sib));
        assert_eq!(
            s.first_child,
            Some(dst),
            "dst re-linked at the head of src's list"
        );
        assert_eq!(snap(root).expect("root").first_child, Some(src));
        assert_eq!(parents_under(&kids, dst), MAX_REPARENT_EDITS);
        assert_eq!(parents_under(&kids, src), 44);
        assert_eq!(refcount(obj), 2);

        let step = move_cap_drive(mv);
        let MoveStep::Done { handle, release } = step
        else
        {
            panic!("the second batch completes: {step:?}");
        };
        assert_eq!(handle, mv.handle());
        assert_eq!(
            release, None,
            "drive releases the source's reference itself"
        );
        assert_eq!(refcount(obj), 1);
        assert_moved(root, src, sib, &kids, dst, obj);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn explicit_destination_index()
    {
        const ID_A: CSpaceId = 3205;
        const ID_B: CSpaceId = 3206;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, sib, kids, handle) = mk_tree(a, ID_A, 2, obj);
        let want = NonZeroU32::new(40).expect("non-zero");

        let step = begin(a, handle, b, Placement::At(want)).expect("begin");
        let MoveStep::Done { handle, release } = step
        else
        {
            panic!("two children complete in one batch: {step:?}");
        };
        assert_eq!(syscall::cap_handle_index(handle), want.get());
        // SAFETY: the reference handed back above.
        unsafe { release_moved_object(release.expect("release")) };
        assert_moved(root, src, sib, &kids, SlotId::current(ID_B, want), obj);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn pinned_or_stale_source_is_refused_untouched()
    {
        const ID_A: CSpaceId = 3207;
        const ID_B: CSpaceId = 3208;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (_root, src, _sib, _kids, handle) = mk_tree(a, ID_A, 1, obj);

        let stale = syscall::cap_handle_encode(
            src.index.get(),
            syscall::cap_handle_gen(handle).wrapping_add(1),
        );
        assert!(matches!(
            begin(a, stale, b, Placement::Any),
            Err(SyscallError::InvalidCapability)
        ));

        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; src live.
        unsafe { resolve_slot(src) }.expect("src").pin();
        DERIVATION_LOCK.write_unlock();
        assert!(matches!(
            begin(a, handle, b, Placement::Any),
            Err(SyscallError::InvalidState)
        ));

        assert_eq!(count_populated(b), 0, "nothing inserted");
        assert_eq!(refcount(obj), 1, "no reference taken");
        assert!(snap(src).is_some_and(|s| s.pinned), "source untouched");
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    /// Simulate an ancestor's revoke reaching a pending move: hoist `dst`
    /// under `root`, hoist `src`'s remaining children there too, then
    /// free `src` (dropping the reference its slot held).
    fn revoke_takes_source(cs: *mut CSpace, root: SlotId, src: SlotId, dst: SlotId)
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; all slots live.
        unsafe { unlink_node(dst) };
        // SAFETY: DERIVATION_LOCK held; all slots live.
        assert!(unsafe { link_child(root, dst) });
        // SAFETY: DERIVATION_LOCK held; all slots live.
        assert!(unsafe { reparent_children(src, Some(root), usize::MAX) });
        // SAFETY: DERIVATION_LOCK held; all slots live.
        unsafe { unlink_node(src) };
        // SAFETY: single-threaded test ownership of the leaked CSpace; all slots live.
        let obj = unsafe {
            (*cs)
                .slot(src.index.get())
                .and_then(crate::cap::slot::CapabilitySlot::object)
        };
        // SAFETY: single-threaded test ownership of the leaked CSpace; all slots live.
        unsafe { (*cs).free_slot(src.index.get()) };
        let obj = obj.expect("object");
        // SAFETY: `obj` is the live object the source slot referenced; the leaked test object.
        unsafe { obj.as_ref().dec_ref() };
        DERIVATION_LOCK.write_unlock();
    }

    #[test]
    fn backstop_abandons_destination_as_derived_child_of_source()
    {
        const ID_A: CSpaceId = 3215;
        const ID_B: CSpaceId = 3216;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        // Three batches' worth, so the second batch is still pending when
        // a backstop of two trips.
        let (root, src, sib, kids, handle) = mk_tree(a, ID_A, 2 * MAX_REPARENT_EDITS + 8, obj);
        let MoveStep::Pending(mv) = begin(a, handle, b, Placement::Any).expect("begin")
        else
        {
            panic!("expected a pending move");
        };
        let dst = dst_of(ID_B, mv.handle());

        let mut batches: u32 = 1;
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; both slots live.
        let step = unsafe { drive_batch(&mv, &mut batches, 2) };
        DERIVATION_LOCK.write_unlock();

        let MoveStep::Abandoned { handle } = step
        else
        {
            panic!("a pending second batch at the backstop is abandoned: {step:?}");
        };
        assert_eq!(handle, mv.handle());
        let d = snap(dst).expect("destination live");
        let s = snap(src).expect("source live");
        assert!(!d.pinned && !s.pinned, "both pins cleared");
        assert_eq!(
            d.parent,
            Some(src),
            "destination left a derived child of the source"
        );
        assert_eq!(s.parent, Some(root));
        assert_eq!(s.next, Some(sib), "source keeps its position");
        assert_eq!(parents_under(&kids, dst), 2 * MAX_REPARENT_EDITS);
        assert_eq!(parents_under(&kids, src), 8);
        assert_eq!(refcount(obj), 2, "both slots keep their references");
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn source_consumed_between_batches_completes_without_release()
    {
        const ID_A: CSpaceId = 3209;
        const ID_B: CSpaceId = 3210;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, _sib, _kids, handle) = mk_tree(a, ID_A, MAX_REPARENT_EDITS + 1, obj);
        let MoveStep::Pending(mv) = begin(a, handle, b, Placement::Any).expect("begin")
        else
        {
            panic!("expected a pending move");
        };
        let dst = dst_of(ID_B, mv.handle());
        revoke_takes_source(a, root, src, dst);
        assert_eq!(refcount(obj), 1, "only the destination's reference remains");

        let step = move_cap_drive(mv);
        assert!(
            matches!(step, MoveStep::Done { release: None, .. }),
            "destination is the capability now: {step:?}"
        );
        assert_eq!(refcount(obj), 1, "nothing further released");
        let d = snap(dst).expect("destination live");
        assert!(!d.pinned);
        assert_eq!(d.parent, Some(root), "left where the revoke hoisted it");
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn both_slots_gone_is_lost_invalid_capability()
    {
        const ID_A: CSpaceId = 3211;
        const ID_B: CSpaceId = 3212;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, _sib, _kids, handle) = mk_tree(a, ID_A, MAX_REPARENT_EDITS + 1, obj);
        let MoveStep::Pending(mv) = begin(a, handle, b, Placement::Any).expect("begin")
        else
        {
            panic!("expected a pending move");
        };
        let dst = dst_of(ID_B, mv.handle());
        revoke_takes_source(a, root, src, dst);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; dst live.
        assert!(unsafe { reparent_children(dst, Some(root), usize::MAX) });
        // SAFETY: DERIVATION_LOCK held; dst live.
        unsafe { unlink_node(dst) };
        // SAFETY: single-threaded test ownership of the leaked CSpace; dst live.
        unsafe { (*b).free_slot(dst.index.get()) };
        // SAFETY: `obj` is the live leaked test object.
        unsafe { obj.as_ref().dec_ref() };
        DERIVATION_LOCK.write_unlock();

        assert!(matches!(
            move_cap_drive(mv),
            MoveStep::Lost(SyscallError::InvalidCapability)
        ));
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn destination_gone_is_lost_invalid_state_and_unpins_source()
    {
        const ID_A: CSpaceId = 3213;
        const ID_B: CSpaceId = 3214;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, _sib, kids, handle) = mk_tree(a, ID_A, MAX_REPARENT_EDITS + 1, obj);
        let MoveStep::Pending(mv) = begin(a, handle, b, Placement::Any).expect("begin")
        else
        {
            panic!("expected a pending move");
        };
        let dst = dst_of(ID_B, mv.handle());
        // An ancestor's revoke takes the destination: it hoists dst's
        // children under its root and frees dst.
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; dst live.
        assert!(unsafe { reparent_children(dst, Some(root), usize::MAX) });
        // SAFETY: DERIVATION_LOCK held; dst live.
        unsafe { unlink_node(dst) };
        // SAFETY: single-threaded test ownership of the leaked CSpace; dst live.
        unsafe { (*b).free_slot(dst.index.get()) };
        // SAFETY: `obj` is the live leaked test object.
        unsafe { obj.as_ref().dec_ref() };
        DERIVATION_LOCK.write_unlock();

        assert!(matches!(
            move_cap_drive(mv),
            MoveStep::Lost(SyscallError::InvalidState)
        ));
        let s = snap(src).expect("source keeps the capability");
        assert!(!s.pinned);
        assert_eq!(s.parent, Some(root));
        assert_eq!(
            parents_under(&kids, src),
            1,
            "the unmigrated child stays under src"
        );
        assert_eq!(refcount(obj), 1);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    /// Drain `id`'s `CSpace` to completion as its teardown does, leaving it
    /// registered so its slots can be read.
    fn drain(cs: *mut CSpace, id: CSpaceId)
    {
        use crate::cap::drain::{DrainState, drain_dying_cspace_batch};
        let epoch = crate::cap::registry_epoch(id);
        let mut st = DrainState::new();
        let mut done = false;
        let mut calls = 0;
        while !done && calls < 10_000
        {
            DERIVATION_LOCK.write_lock();
            // SAFETY: DERIVATION_LOCK held; the test CSpace is registered and
            // unshared.
            done = unsafe { drain_dying_cspace_batch(cs, id, epoch, &mut st) };
            DERIVATION_LOCK.write_unlock();
            calls += 1;
        }
        assert!(done, "the drain must finish");
    }

    // Defect guarded: a move that keeps migrating out of a source whose
    // CSpace is being torn down, or a teardown that leaves the destination
    // and the source's remaining children outside the source's ancestors.
    #[test]
    fn a_draining_source_completes_the_move_and_its_ancestors_keep_every_child()
    {
        const ID_R: CSpaceId = 3225;
        const ID_A: CSpaceId = 3226;
        const ID_B: CSpaceId = 3227;
        let r = mk_registered_cspace(ID_R);
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let root = occupy(r, ID_R);
        let src = occupy(a, ID_A);
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        unsafe {
            (*a).slot(src.index.get())
                .expect("src slot")
                .set_object(obj);
        };
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let handle = unsafe { (*a).cap_handle(src.index) };
        let kids = occupy_many(r, ID_R, MAX_REPARENT_EDITS + 9);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; both slots live.
        let mut linked = unsafe { link_child(root, src) };
        for k in &kids
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(src, *k) };
        }
        DERIVATION_LOCK.write_unlock();
        assert!(linked, "setup links must land");
        let MoveStep::Pending(mv) = begin(a, handle, b, Placement::IpcTransfer).expect("begin")
        else
        {
            panic!("expected a pending move");
        };
        let dst = dst_of(ID_B, mv.handle());

        // The source's CSpace starts draining before the next batch.
        DERIVATION_LOCK.write_lock();
        // SAFETY: single-threaded test ownership; DERIVATION_LOCK held.
        unsafe { (*a).set_draining() };
        DERIVATION_LOCK.write_unlock();
        let step = move_cap_drive(mv);
        assert!(
            matches!(step, MoveStep::Done { release: None, .. }),
            "the destination is the capability now: {step:?}"
        );
        assert_eq!(parents_under(&kids, src), 9, "no batch ran after the flag");
        assert_eq!(refcount(obj), 2, "the source slot keeps its reference");
        drain(a, ID_A);

        let d = snap(dst).expect("destination live");
        assert!(!d.pinned);
        assert_eq!(d.parent, Some(root), "the destination under src's parent");
        assert_eq!(parents_under(&kids, dst), MAX_REPARENT_EDITS);
        assert_eq!(
            parents_under(&kids, root),
            9,
            "the unmigrated children under src's parent"
        );
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
        crate::cap::unregister_cspace(ID_R);
    }

    // Defect guarded: a move that migrates into a destination whose CSpace
    // is being torn down, or a teardown that leaves the migrated children
    // outside the source.
    #[test]
    fn a_draining_destination_fails_the_move_and_the_source_keeps_every_child()
    {
        const ID_A: CSpaceId = 3228;
        const ID_B: CSpaceId = 3229;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, sib, kids, handle) = mk_tree(a, ID_A, MAX_REPARENT_EDITS + 9, obj);
        let MoveStep::Pending(mv) = begin(a, handle, b, Placement::IpcTransfer).expect("begin")
        else
        {
            panic!("expected a pending move");
        };
        let dst = dst_of(ID_B, mv.handle());

        DERIVATION_LOCK.write_lock();
        // SAFETY: single-threaded test ownership; DERIVATION_LOCK held.
        unsafe { (*b).set_draining() };
        DERIVATION_LOCK.write_unlock();
        assert!(matches!(
            move_cap_drive(mv),
            MoveStep::Lost(SyscallError::InvalidState)
        ));
        drain(b, ID_B);

        let s = snap(src).expect("source keeps the capability");
        assert!(!s.pinned);
        assert_eq!(s.parent, Some(root));
        assert_eq!(s.next, Some(sib), "source keeps its position");
        assert_eq!(
            parents_under(&kids, src),
            kids.len(),
            "every child back under src"
        );
        assert_eq!(
            snap(dst).map(|d| d.parent),
            Some(None),
            "dst out of the forest"
        );
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    #[test]
    fn ipc_transfer_lands_in_the_reserve_a_general_move_cannot_take()
    {
        const ID_A: CSpaceId = 3223;
        const ID_B: CSpaceId = 3224;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        unsafe { (*b).set_test_page_budget(1) };
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        while unsafe { (*b).allocate_slot() }.is_ok()
        {}
        let obj = mk_object();
        let (_root, _src, _sib, _kids, handle) = mk_tree(a, ID_A, 1, obj);

        assert_eq!(
            begin(a, handle, b, Placement::Any).err(),
            Some(SyscallError::OutOfMemory),
            "a general move must not take the IPC receive reserve"
        );
        let step = begin(a, handle, b, Placement::IpcTransfer).expect("transfer begin");
        let MoveStep::Done { handle, release } = step
        else
        {
            panic!("one child completes in one batch: {step:?}");
        };
        // SAFETY: the reference handed back by the completed move.
        unsafe { release_moved_object(release.expect("source reference")) };
        let dst = dst_of(ID_B, handle);
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let held = unsafe {
            (*b).slot(dst.index.get())
                .and_then(crate::cap::slot::CapabilitySlot::object)
        };
        assert_eq!(held, Some(obj));
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    // Defect guarded: a checked move that lets the destination's reference
    // past the ceiling, or that refuses but leaves the count or a slot changed.
    #[test]
    fn a_checked_move_refuses_at_the_reference_ceiling_and_changes_nothing()
    {
        use crate::cap::object::REF_COUNT_LIMIT;
        const ID_A: CSpaceId = 3217;
        const ID_B: CSpaceId = 3218;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (_root, src, _sib, _kids, handle) = mk_tree(a, ID_A, 1, obj);
        // SAFETY: leaked header, valid for the process lifetime.
        unsafe { obj.as_ref() }
            .ref_count
            .store(REF_COUNT_LIMIT, Ordering::Relaxed);
        let before = snap(src);

        assert!(matches!(
            begin(a, handle, b, Placement::Any),
            Err(SyscallError::QuotaExceeded)
        ));
        assert_eq!(refcount(obj), REF_COUNT_LIMIT);
        assert_eq!(snap(src), before, "the source is untouched");
        assert_eq!(count_populated(b), 0, "no destination was inserted");
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    // Defect guarded: an IPC transfer's move refusing a cap the message check
    // admitted, the partial delivery the check exists to prevent; and a
    // message check that misses one cap at the ceiling among several.
    #[test]
    fn a_message_check_refuses_at_the_ceiling_and_a_prechecked_move_then_succeeds()
    {
        use crate::cap::object::REF_COUNT_LIMIT;
        const ID_A: CSpaceId = 3221;
        const ID_B: CSpaceId = 3222;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let free_obj = mk_object();
        let full_obj = mk_object();
        let (_r1, _s1, _b1, _k1, free_handle) = mk_tree(a, ID_A, 0, free_obj);
        let (_r2, _s2, _b2, _k2, full_handle) = mk_tree(a, ID_A, 0, full_obj);
        // SAFETY: leaked header, valid for the process lifetime.
        unsafe { full_obj.as_ref() }
            .ref_count
            .store(REF_COUNT_LIMIT, Ordering::Relaxed);

        // SAFETY: single-threaded test CSpace; every slot's object is leaked.
        let cs = unsafe { &*a };
        // SAFETY: as above.
        unsafe { check_transfer_ref_limits(cs, &[free_handle]) }.unwrap();
        assert!(matches!(
            // SAFETY: as above.
            unsafe { check_transfer_ref_limits(cs, &[free_handle, full_handle]) },
            Err(SyscallError::QuotaExceeded)
        ));

        // A move the caller prechecked takes its reference unchecked, even
        // when the count reached the ceiling after the check.
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; test CSpaces are live and unshared.
        let step = unsafe {
            move_cap_begin(
                a,
                full_handle,
                b,
                Placement::IpcTransfer,
                DestRef::Prechecked,
            )
        }
        .expect("begin");
        DERIVATION_LOCK.write_unlock();
        let MoveStep::Done { release, .. } = step
        else
        {
            panic!("a childless source completes in one batch: {step:?}");
        };
        assert_eq!(release, Some(full_obj));
        assert_eq!(refcount(full_obj), REF_COUNT_LIMIT + 1);
        // SAFETY: the reference handed back above.
        unsafe { release_moved_object(full_obj) };
        assert_eq!(refcount(full_obj), REF_COUNT_LIMIT);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    // Defect guarded: a move whose destination insert fails keeps the
    // reference it took for the destination, inflating the count for good.
    #[test]
    fn a_failed_destination_insert_returns_the_reference_it_took()
    {
        const ID_A: CSpaceId = 3219;
        const ID_B: CSpaceId = 3220;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (_root, _src, _sib, _kids, handle) = mk_tree(a, ID_A, 1, obj);
        let taken = occupy(b, ID_B);
        let before = refcount(obj);

        begin(a, handle, b, Placement::At(taken.index)).unwrap_err();
        assert_eq!(refcount(obj), before);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }
}
