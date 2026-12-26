// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/transfer.rs

//! Capability move — `SYS_CAP_MOVE` and IPC capability transfer.
//!
//! Relocates an occupied slot to a fresh slot in the same or another
//! `CSpace`. The destination takes the source's exact place in the
//! derivation tree, siblings and children included, and the source slot is
//! freed. That edits a fixed number of links however many children the source
//! has ([`replace`]), so a move is one `DERIVATION_LOCK` hold: a message's
//! receiver does not pay for what its sender derived.
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md)
//! § Move.

use syscall::SyscallError;

use super::cspace::{CSpace, SlotPermit};
use super::derivation::replace;
use super::freed_ref::FreedRef;
use super::slot::SlotId;

/// A completed move.
#[derive(Debug)]
pub struct Moved
{
    /// The destination handle (generation + index), minted at insert.
    pub handle: u64,
    /// The object reference the freed source slot held, which the caller drops
    /// with [`release_moved_object`] after releasing every lock.
    pub release: Option<FreedRef>,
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
/// moved. A handle that names no capability passes: the slot validation that
/// accompanies this check refuses it.
///
/// # Errors
///
/// `QuotaExceeded` when any handle's object is at the ceiling.
///
/// # Safety
///
/// The caller holds `DERIVATION_LOCK`, under which no slot is freed, so every
/// occupied slot's object is live for the call.
pub unsafe fn check_transfer_ref_limits(cs: &CSpace, handles: &[u64]) -> Result<(), SyscallError>
{
    for &handle in handles
    {
        let at_limit = cs
            .live_slot(handle)
            .and_then(|(_, slot)| slot.object())
            // SAFETY: caller contract: an occupied slot stays occupied, and
            // its object live, while DERIVATION_LOCK is held.
            .is_some_and(|o| unsafe { o.as_ref() }.at_ref_limit());
        if at_limit
        {
            return Err(SyscallError::QuotaExceeded);
        }
    }
    Ok(())
}

/// Move a capability: take the destination's object reference (as `dst_ref`
/// says), insert the destination, give it the source's place in the
/// derivation tree, and free the source.
///
/// `src_handle` carries the caller's generation and is validated here,
/// under the lock, against the slot it names (#349). `permit` is the
/// destination's slot, taken before the hold where taking it may grow the
/// `CSpace`: a general one for `SYS_CAP_MOVE`, one of the message's for an
/// IPC transfer (core/kernel/docs/capability-internals.md § IPC Receive
/// Reserve).
///
/// # Errors
///
/// `InvalidCapability` when the handle names no live capability,
/// `InvalidState` while a revoke rooted at the source is in flight, and
/// `QuotaExceeded` at the reference ceiling with [`DestRef::Checked`]. Both
/// slots and the object's reference count are then as they were, and the
/// permit is given back.
///
/// # Safety
///
/// The caller holds `DERIVATION_LOCK` for writing. `src_cspace` is a valid,
/// live `CSpace` pointer, and it and the permit's `CSpace` are registered.
pub unsafe fn move_cap(
    src_cspace: *mut CSpace,
    src_handle: u64,
    permit: SlotPermit<'_>,
    dst_ref: DestRef,
) -> Result<Moved, SyscallError>
{
    // SAFETY: caller contract.
    let src_cs = unsafe { &*src_cspace };
    let (src_idx, src) = src_cs
        .live_slot(src_handle)
        .ok_or(SyscallError::InvalidCapability)?;
    let word = src.word();
    // A revoke of several batches is rooted here (see
    // `CapabilitySlot::pinned`). Transient: retry once it ends.
    if word.pinned()
    {
        return Err(SyscallError::InvalidState);
    }
    let object = src.object().ok_or(SyscallError::InvalidCapability)?;

    // The destination takes its own object reference: the source's is released
    // after the hold, since its release can end an endpoint's receives and free
    // the object (capability-internals.md § Move). It is checked like any new
    // slot's (`REF_COUNT_LIMIT`). An IPC transfer checked every cap of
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

    let dst_cs = permit.cspace();
    let dst = permit.fill(word.tag(), word.rights(), src.badge(), object);
    // SAFETY: DERIVATION_LOCK is held (caller contract).
    unsafe {
        replace(
            SlotId::current(src_cs.id(), src_idx),
            SlotId::current(dst_cs.id(), dst.index),
        );
    }
    Ok(Moved {
        handle: dst.handle(),
        release: src_cs.free_found(src_idx, src),
    })
}

/// End the receives of an endpoint whose Receive capability the move took out
/// of its source slot ([`end_receives`](crate::ipc::endpoint::end_receives)),
/// then drop the object reference the slot held; frees the object if that was
/// the last reference, through
/// [`release_ref`](super::object::release_ref), which states where each type
/// is freed. The source slot's object may be bound to the running thread
/// (see core/kernel/docs/capability-internals.md § Move), which is why the
/// `Thread`, `CSpace`, and `AddressSpace` frees are deferred there.
///
/// # Safety
///
/// - `freed` must carry an outstanding reference the caller owns — the one the
///   freed source slot held, as reported by [`Moved::release`].
/// - The remaining preconditions are `release_ref`'s: syscall context with
///   interrupts disabled, and no `DERIVATION_LOCK`, IPC source, per-TCB
///   `sched_lock`, per-CPU scheduler, or sleep-list lock held.
#[cfg(not(test))]
pub unsafe fn release_moved_object(freed: FreedRef)
{
    // The reference held until the release below is the freed slot's own, not
    // the destination's, so the endpoint outlives the drain whatever another
    // CPU does with the moved capability.
    // SAFETY: the freed source slot's reference is still held; the lock
    // preconditions are the caller's.
    unsafe { crate::ipc::endpoint::end_receives(freed) };
    // SAFETY: forwarded caller contract; the freed source slot's reference
    // is the one released.
    unsafe { super::object::release_ref(freed.object()) };
}

/// Host-test variant: the harness leaks its objects, so only the count is
/// kept.
///
/// # Safety
///
/// As for the kernel variant.
#[cfg(test)]
pub unsafe fn release_moved_object(freed: FreedRef)
{
    // SAFETY: a leaked test header.
    unsafe { freed.object().as_ref().dec_ref() };
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use core::num::NonZeroU32;
    use core::ptr::NonNull;

    use super::*;
    use crate::cap::derivation::harness::*;
    use crate::cap::derivation::{DERIVATION_LOCK, link_child, resolve_slot};
    use crate::cap::object::{KernelObjectHeader, ObjectType};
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
        last_child: Option<SlotId>,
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
            // SAFETY: as above.
            parent: unsafe { parent_of(id) },
            first_child: s.deriv_first_child.get(),
            last_child: s.deriv_last_child.get(),
            prev: s.deriv_prev.get(),
            next: s.deriv_next.get(),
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

    /// Take the destination's permit as `SYS_CAP_MOVE` does and move.
    fn move_general(
        src_cs: *mut CSpace,
        src_handle: u64,
        dst_cs: *mut CSpace,
    ) -> Result<Moved, SyscallError>
    {
        // SAFETY: test CSpaces are live and unshared.
        let permit = unsafe { (*dst_cs).general_permit() }?;
        move_with(src_cs, src_handle, permit, DestRef::Checked)
    }

    /// As [`move_general`], with a permit an IPC transfer takes.
    fn move_ipc(
        src_cs: *mut CSpace,
        src_handle: u64,
        dst_cs: *mut CSpace,
    ) -> Result<Moved, SyscallError>
    {
        // SAFETY: test CSpaces are live and unshared.
        let permit = unsafe { (*dst_cs).transfer_permits(1) }?.next().unwrap();
        move_with(src_cs, src_handle, permit, DestRef::Checked)
    }

    /// Run `move_cap` under the lock.
    fn move_with(
        src_cs: *mut CSpace,
        src_handle: u64,
        permit: SlotPermit<'_>,
        dst_ref: DestRef,
    ) -> Result<Moved, SyscallError>
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; test CSpaces are live and unshared.
        let r = unsafe { move_cap(src_cs, src_handle, permit, dst_ref) };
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
        assert_eq!(d.prev, Some(root), "the first child names the parent");
        assert_eq!(d.next, Some(sib));
        assert_eq!(
            (d.first_child, d.last_child),
            (kids.last().copied(), kids.first().copied()),
            "the source's child list, unchanged"
        );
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

    // Defect guarded: a move that leaves a neighbour, or an end of the child
    // list, naming the freed source, or that loses the source's reference; at
    // no child, one, and more than any one lock hold may edit.
    #[test]
    fn a_move_takes_the_source_place_whatever_its_children()
    {
        for (i, n) in [0usize, 1, 2, 3, 1000].into_iter().enumerate()
        {
            let id_a = 3201 + 2 * i as CSpaceId;
            let id_b = id_a + 1;
            let a = mk_registered_cspace(id_a);
            let b = mk_registered_cspace(id_b);
            let obj = mk_object();
            let (root, src, sib, kids, handle) = mk_tree(a, id_a, n, obj);

            let Moved { handle, release } = move_general(a, handle, b).expect("move");
            assert_eq!(
                release.map(FreedRef::object),
                Some(obj),
                "the freed source's reference is handed back"
            );
            assert_eq!(
                refcount(obj),
                2,
                "destination reference taken, source's outstanding"
            );
            // SAFETY: the reference handed back above.
            unsafe { release_moved_object(release.expect("source reference")) };
            assert_eq!(refcount(obj), 1);

            assert_moved(root, src, sib, &kids, dst_of(id_b, handle), obj);
            assert_eq!(count_populated(a), 2 + n, "root, sib, the children");
            assert_eq!(count_populated(b), 1);
            crate::cap::unregister_cspace(id_a);
            crate::cap::unregister_cspace(id_b);
        }
    }

    // Defect guarded: a move of a root that leaves its child list's ends
    // naming the freed slot, or that gives the destination a parent.
    #[test]
    fn a_moved_root_stays_a_root_with_its_children()
    {
        const ID_A: CSpaceId = 3211;
        const ID_B: CSpaceId = 3212;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (root, src, _sib, kids, handle) = mk_tree(a, ID_A, 2, obj);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; the parent of src and sib is live.
        let whole = unsafe { crate::cap::derivation::splice_out(root) };
        DERIVATION_LOCK.write_unlock();
        assert!(whole);

        let moved = move_general(a, handle, b).expect("move");
        let dst = dst_of(ID_B, moved.handle);
        let d = snap(dst).expect("destination live");
        assert_eq!((d.parent, d.prev), (None, None));
        assert_eq!(parents_under(&kids, dst), kids.len());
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
            move_general(a, stale, b),
            Err(SyscallError::InvalidCapability)
        ));

        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; src live.
        unsafe { resolve_slot(src) }.expect("src").pin();
        DERIVATION_LOCK.write_unlock();
        assert!(matches!(
            move_general(a, handle, b),
            Err(SyscallError::InvalidState)
        ));

        assert_eq!(count_populated(b), 0, "nothing inserted");
        assert_eq!(refcount(obj), 1, "no reference taken");
        assert!(snap(src).is_some_and(|s| s.pinned), "source untouched");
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
        let cs = unsafe { &*b };
        while cs.general_permit().is_ok()
        {
            let _filler = occupy(b, ID_B);
        }
        let obj = mk_object();
        let (_root, _src, _sib, _kids, handle) = mk_tree(a, ID_A, 1, obj);

        assert_eq!(
            move_general(a, handle, b).err(),
            Some(SyscallError::OutOfMemory),
            "a general move must not take the IPC receive reserve"
        );
        let Moved { handle, release } = move_ipc(a, handle, b).expect("transfer");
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
            move_general(a, handle, b),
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
        // SAFETY: single-threaded test CSpace.
        let permit = unsafe { (*b).transfer_permits(1) }.unwrap().next().unwrap();
        let Moved { release, .. } =
            move_with(a, full_handle, permit, DestRef::Prechecked).expect("move");
        assert_eq!(release.map(FreedRef::object), Some(full_obj));
        assert_eq!(refcount(full_obj), REF_COUNT_LIMIT + 1);
        // SAFETY: the reference handed back above.
        unsafe { release_moved_object(release.expect("source reference")) };
        assert_eq!(refcount(full_obj), REF_COUNT_LIMIT);
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    // Defect guarded: a refused move that keeps the slot permit it was handed,
    // which would shrink the destination for good, or a reference it took.
    #[test]
    fn a_refused_move_gives_its_permit_back()
    {
        const ID_A: CSpaceId = 3219;
        const ID_B: CSpaceId = 3220;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (_root, _src, _sib, _kids, handle) = mk_tree(a, ID_A, 1, obj);
        let before = refcount(obj);
        let stale = syscall::cap_handle_encode(
            syscall::cap_handle_index(handle),
            syscall::cap_handle_gen(handle) + 1,
        );
        move_general(a, stale, b).unwrap_err();
        move_ipc(a, 0, b).unwrap_err();
        assert_eq!(refcount(obj), before);
        assert_eq!(count_populated(b), 0, "a permit was lost");
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }

    // Defect guarded: a move, or the free of its source, that waits for a
    // CSpace lock inside its DERIVATION_LOCK hold (#2633).
    #[test]
    fn a_move_with_its_permit_takes_no_cspace_lock()
    {
        const ID_A: CSpaceId = 3230;
        const ID_B: CSpaceId = 3231;
        let a = mk_registered_cspace(ID_A);
        let b = mk_registered_cspace(ID_B);
        let obj = mk_object();
        let (_root, src, _sib, _kids, handle) = mk_tree(a, ID_A, 2, obj);
        // SAFETY: test CSpaces are live and unshared.
        let cs_a = unsafe { &*a };
        // SAFETY: as above.
        let cs_b = unsafe { &*b };
        let permit = cs_b.general_permit().unwrap();
        // SAFETY: the flags are passed to the unlock_raw below.
        let saved_a = unsafe { cs_a.lock.lock_raw() };
        // SAFETY: as above.
        let saved_b = unsafe { cs_b.lock.lock_raw() };
        let moved = move_with(a, handle, permit, DestRef::Checked);
        // SAFETY: paired with the lock_raw above.
        unsafe { cs_b.lock.unlock_raw(saved_b) };
        // SAFETY: paired with the lock_raw above.
        unsafe { cs_a.lock.unlock_raw(saved_a) };
        assert!(moved.is_ok(), "{moved:?}");
        assert!(snap(src).is_none(), "source slot freed");
        crate::cap::unregister_cspace(ID_A);
        crate::cap::unregister_cspace(ID_B);
    }
}
