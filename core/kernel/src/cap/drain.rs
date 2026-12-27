// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/drain.rs

//! Derivation drain of a dying `CSpace`.
//!
//! Before a `CSpace` torn down at refcount zero unregisters, its teardown
//! takes every one of its slots out of the derivation forest, as a delete
//! does: the slot's children take its place on the list it was on
//! ([`splice_out`]). Once every slot is out, each capability
//! derived through a dying one is below the nearest ancestor
//! outside the dying `CSpace`, so it stays inside every revoke above it; it
//! becomes a derivation root only when no such ancestor exists. The drain runs
//! in batches of a bounded number of slots under `DERIVATION_LOCK`, and its
//! total work is linear in the slots the dying `CSpace` holds, whatever was
//! derived from them elsewhere.
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md)
//! § Teardown Drain.

use core::num::NonZeroU32;

use super::cspace::{CSpace, L2_SIZE};
use super::derivation::splice_out;
use super::slot::{CSpaceId, SlotId};

/// Maximum slots per `DERIVATION_LOCK` hold while draining a dying
/// `CSpace` (mirrors `MAX_REVOKE_EDITS`), so the teardown of an arbitrarily
/// large donor-funded `CSpace` releases the global lock between batches, and
/// concurrent derivation traffic never stalls behind more than a constant
/// amount of drain work.
pub const MAX_DRAIN_EDITS: u32 = 256;

/// Drain one batch of a dying `CSpace`'s derivation state: the next
/// [`MAX_DRAIN_EDITS`] slots from `cursor` on, which the caller starts at 0
/// and keeps across its holds.
///
/// The first batch marks the `CSpace` draining ([`CSpace::set_draining`]):
/// from then on no IPC capability transfer takes a
/// capability into or out of it.
///
/// Every splice leaves the forest consistent, so the caller releases
/// `DERIVATION_LOCK` between batches and a foreign edit in the window
/// sees ordinary nodes. No such edit links a slot the drain has passed: that
/// slot is on no list and has no children, so no edit reaches it, and no
/// thread bound to the `CSpace` is left to derive from it.
///
/// A link that fails to resolve is contained as in every splice.
///
/// Returns `true` once every slot is out of the forest (the caller then
/// unregisters the `CSpace` in the same hold); `false` when slots are left
/// (call again with the same cursor).
///
/// # Safety
///
/// Caller MUST hold `DERIVATION_LOCK` write lock. `cs_ptr` MUST be a valid
/// `CSpace` whose refcount has reached zero, every thread bound to it
/// stopped, and its registry entry (`dying_id`, `dying_epoch`) still live:
/// the caller unregisters it only after the final batch, in the same hold,
/// so foreign readers see a consistent "drained, then absent" transition.
pub unsafe fn drain_dying_cspace_batch(
    cs_ptr: *mut CSpace,
    dying_id: CSpaceId,
    dying_epoch: u32,
    cursor: &mut u32,
) -> bool
{
    // SAFETY: forwarded caller contract.
    unsafe { drain_batch(cs_ptr, dying_id, dying_epoch, cursor, MAX_DRAIN_EDITS) }
}

/// [`drain_dying_cspace_batch`] with the number of slots as a parameter; the
/// host tests run it with small ones to interleave foreign edits.
///
/// # Safety
///
/// As for [`drain_dying_cspace_batch`].
pub(super) unsafe fn drain_batch(
    cs_ptr: *mut CSpace,
    dying_id: CSpaceId,
    dying_epoch: u32,
    cursor: &mut u32,
    budget: u32,
) -> bool
{
    // SAFETY: caller contract: cs_ptr is valid.
    let cs = unsafe { &*cs_ptr };
    cs.set_draining();
    // Leaves are contiguous behind the grow cursor, so the leaf count bounds
    // the slot range exactly. `MAX_SLOTS_STRUCTURAL` fits a slot index, so the
    // conversion never fails.
    let slot_count = u32::try_from(cs.leaf_count().saturating_mul(L2_SIZE)).unwrap_or(u32::MAX);
    let end = cursor.saturating_add(budget).min(slot_count);
    // Most slots of a small CSpace are empty.
    let linked = |index: NonZeroU32| {
        let slot = cs.slot(index.get())?;
        (!slot.is_null() && !slot.unlinked()).then_some((index, slot))
    };
    for (index, slot) in (*cursor..end)
        .filter_map(NonZeroU32::new)
        .filter_map(linked)
    {
        let node = SlotId::with_epoch(dying_id, dying_epoch, index);
        // A child list with a dead end is dropped and logged, and the drain
        // goes on.
        // SAFETY: DERIVATION_LOCK held (caller contract); slot is the occupied
        // slot node names.
        let _ = unsafe { splice_out(node, slot) };
    }
    *cursor = end;
    end >= slot_count
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::cap::derivation::harness::*;
    use crate::cap::derivation::{
        BatchStatus, DERIVATION_LOCK, link_child, resolve_slot, revoke_subtree_batch,
    };
    use crate::cap::registry_epoch;
    use crate::cap::slot::CapabilitySlot;

    /// More drain calls than any test needs: a drain that has not finished by
    /// then does not terminate.
    const CALL_LIMIT: usize = 100_000;

    /// Drain `id` to completion through the production entry point, one lock
    /// hold per call; the number of calls, `None` at `CALL_LIMIT`. The
    /// `CSpace` stays registered so its slots can be read.
    fn drain_all(cs: *mut CSpace, id: CSpaceId) -> Option<usize>
    {
        let epoch = registry_epoch(id);
        let mut cursor = 0;
        (1..=CALL_LIMIT).find(|_| {
            DERIVATION_LOCK.write_lock();
            // SAFETY: DERIVATION_LOCK held; the test CSpace is registered
            // and unshared.
            let done = unsafe { drain_dying_cspace_batch(cs, id, epoch, &mut cursor) };
            DERIVATION_LOCK.write_unlock();
            done
        })
    }

    /// Run `read` under the lock.
    fn locked<T>(read: impl FnOnce() -> T) -> T
    {
        DERIVATION_LOCK.write_lock();
        let r = read();
        DERIVATION_LOCK.write_unlock();
        r
    }

    fn parent(id: SlotId) -> Option<SlotId>
    {
        // SAFETY: DERIVATION_LOCK held by `locked`.
        locked(|| unsafe { parent_of(id) })
    }

    fn children(id: SlotId) -> Option<Vec<SlotId>>
    {
        // SAFETY: DERIVATION_LOCK held by `locked`.
        locked(|| unsafe { children_of(id) })
    }

    fn live(id: SlotId) -> bool
    {
        // SAFETY: DERIVATION_LOCK held by `locked`.
        locked(|| unsafe { resolve_slot(id) }.is_some())
    }

    /// Occupied and out of the forest.
    fn isolated(id: SlotId) -> bool
    {
        // SAFETY: DERIVATION_LOCK held by `locked`.
        locked(|| unsafe { resolve_slot(id) }.is_some_and(CapabilitySlot::unlinked))
    }

    /// Link each `(parent, child)` pair under the lock; whether every link
    /// landed.
    fn link_all(pairs: &[(SlotId, SlotId)]) -> bool
    {
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        for &(p, c) in pairs
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(p, c) };
        }
        DERIVATION_LOCK.write_unlock();
        linked
    }

    fn slot_count(cs: *mut CSpace) -> usize
    {
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        (unsafe { (*cs).leaf_count() }) * L2_SIZE
    }

    // Defect guarded: a drain that detaches a dying slot's children into
    // roots, taking them out of the revoke reach of the ancestor outside the
    // dying CSpace; and a drain whose holds grow with what was derived from the
    // dying slots, here a thousand foreign children of one.
    #[test]
    fn a_reverse_index_chain_leaves_every_foreign_child_under_the_ancestor()
    {
        const ID_F: CSpaceId = 3301;
        const ID_D: CSpaceId = 3302;
        const N: usize = 300;
        let f_cs = mk_registered_cspace(ID_F);
        let d_cs = mk_registered_cspace(ID_D);
        let a = occupy(f_cs, ID_F);
        let d = occupy_many(d_cs, ID_D, N);
        let f = occupy_many(f_cs, ID_F, N + 1000);
        // a → d[N-1] → d[N-2] → … → d[0]: every parent at a higher index.
        let mut pairs = vec![(a, d[N - 1])];
        pairs.extend((0..N - 1).map(|i| (d[i + 1], d[i])));
        pairs.extend(f.iter().enumerate().map(|(i, &c)| (d[i.min(N - 1)], c)));
        assert!(link_all(&pairs), "setup links must land");

        let calls = drain_all(d_cs, ID_D);

        assert_eq!(
            calls,
            Some(slot_count(d_cs).div_ceil(MAX_DRAIN_EDITS as usize)),
            "the holds follow from the dying CSpace's slots alone"
        );
        let mut under = children(a).expect("a's list is sound");
        under.sort_unstable_by_key(|s| s.index);
        let mut all = f.clone();
        all.sort_unstable_by_key(|s| s.index);
        assert_eq!(under, all, "a lists exactly the foreign children");
        assert!(
            d.iter().all(|&s| isolated(s)),
            "every dying slot out of the forest"
        );
        crate::cap::unregister_cspace(ID_D);
        crate::cap::unregister_cspace(ID_F);
    }

    // Defect guarded: a capability that escapes a revoke running between
    // drain batches, or a drain that leaves a dead link for the revoke to
    // trip over.
    #[test]
    fn a_revoke_between_drain_batches_still_reaches_every_foreign_descendant()
    {
        const ID_F: CSpaceId = 3303;
        const ID_D: CSpaceId = 3304;
        const N: usize = 120;
        let f_cs = mk_registered_cspace(ID_F);
        let d_cs = mk_registered_cspace(ID_D);
        let anc = occupy(f_cs, ID_F);
        let chain = occupy_many(d_cs, ID_D, N);
        let kids = occupy_many(f_cs, ID_F, N);
        let grandkids = occupy_many(f_cs, ID_F, N);
        let inner = occupy_many(d_cs, ID_D, N / 3);
        let inner_kids = occupy_many(f_cs, ID_F, N / 3);
        let mut pairs = vec![(anc, chain[N - 1])];
        pairs.extend((0..N - 1).map(|i| (chain[i + 1], chain[i])));
        pairs.extend((0..N).map(|i| (chain[i], kids[i])));
        pairs.extend((0..N).map(|i| (kids[i], grandkids[i])));
        // A second region under a foreign slot: kids[3k] → inner[k] → inner_kids[k].
        pairs.extend((0..N / 3).map(|k| (kids[3 * k], inner[k])));
        pairs.extend((0..N / 3).map(|k| (inner[k], inner_kids[k])));
        assert!(link_all(&pairs), "setup links must land");

        let epoch = registry_epoch(ID_D);
        let mut cursor = 0;
        let mut drained = false;
        let mut cleared = false;
        let mut dead_link = false;
        let mut rounds = 0;
        while !(drained && cleared) && rounds < CALL_LIMIT
        {
            DERIVATION_LOCK.write_lock();
            if !drained
            {
                // SAFETY: DERIVATION_LOCK held; the test CSpace is registered.
                drained = unsafe { drain_batch(d_cs, ID_D, epoch, &mut cursor, 17) };
            }
            // SAFETY: DERIVATION_LOCK held; anc is live.
            let (_, status) = unsafe { revoke_subtree_batch(anc) };
            DERIVATION_LOCK.write_unlock();
            dead_link |= status == BatchStatus::DeadLink;
            cleared = status == BatchStatus::Cleared;
            rounds += 1;
        }

        assert!(drained && cleared, "both walks must finish");
        assert!(!dead_link, "the drain leaves no dead link");
        assert_eq!(
            count_populated(f_cs),
            1,
            "the revoke freed every foreign descendant"
        );
        let survivors: Vec<SlotId> = chain
            .iter()
            .chain(&inner)
            .copied()
            .filter(|&s| live(s))
            .collect();
        assert!(
            survivors.iter().all(|&s| isolated(s)),
            "a dying slot the revoke did not free is out of the forest"
        );
        crate::cap::unregister_cspace(ID_D);
        crate::cap::unregister_cspace(ID_F);
    }

    // Defect guarded: a drain that drops, or invents, structure under a dying
    // root: its foreign children have no ancestor left and become roots, and
    // their own subtrees stay whole.
    #[test]
    fn a_dying_root_leaves_its_foreign_children_roots_with_their_subtrees()
    {
        const ID_F: CSpaceId = 3305;
        const ID_D: CSpaceId = 3306;
        let f_cs = mk_registered_cspace(ID_F);
        let d_cs = mk_registered_cspace(ID_D);
        let d1 = occupy(d_cs, ID_D);
        let d2 = occupy(d_cs, ID_D);
        let f1 = occupy(f_cs, ID_F);
        let f2 = occupy(f_cs, ID_F);
        let f3 = occupy(f_cs, ID_F);
        let f1c = occupy(f_cs, ID_F);
        assert!(link_all(&[
            (d1, f1),
            (d1, f2),
            (d1, d2),
            (d2, f3),
            (f1, f1c)
        ]));

        assert!(drain_all(d_cs, ID_D).is_some());
        for root in [f1, f2, f3]
        {
            assert_eq!(parent(root), None, "a root");
        }
        assert_eq!(parent(f1c), Some(f1), "a foreign subtree stays whole");
        assert!(isolated(d1) && isolated(d2));
        crate::cap::unregister_cspace(ID_D);
        crate::cap::unregister_cspace(ID_F);
    }

    // Defect guarded: a drain that skips an ancestor in another CSpace, or
    // whose second teardown loses what the first re-linked.
    #[test]
    fn children_land_under_a_parent_in_another_cspace_through_two_teardowns()
    {
        const ID_F: CSpaceId = 3307;
        const ID_E: CSpaceId = 3308;
        const ID_D: CSpaceId = 3309;
        let f_cs = mk_registered_cspace(ID_F);
        let e_cs = mk_registered_cspace(ID_E);
        let d_cs = mk_registered_cspace(ID_D);
        let r = occupy(f_cs, ID_F);
        let a = occupy(e_cs, ID_E);
        let d = occupy(d_cs, ID_D);
        let c = occupy(f_cs, ID_F);
        assert!(link_all(&[(r, a), (a, d), (d, c)]));

        assert!(drain_all(d_cs, ID_D).is_some());
        crate::cap::unregister_cspace(ID_D);
        assert_eq!(
            parent(c),
            Some(a),
            "c under the ancestor in the other CSpace"
        );

        assert!(drain_all(e_cs, ID_E).is_some());
        assert_eq!(parent(c), Some(r), "the second teardown leaves c under r");
        assert!(isolated(a));
        crate::cap::unregister_cspace(ID_E);
        crate::cap::unregister_cspace(ID_F);
    }

    // Defect guarded: a dead link that a splice carries into a sound list, or
    // that leaves a foreign child naming a vanished parent.
    #[test]
    fn dead_heads_grandchildren_and_parents_are_contained()
    {
        const ID_F: CSpaceId = 3310;
        const ID_D: CSpaceId = 3311;
        const ID_X: CSpaceId = 3312;
        let f_cs = mk_registered_cspace(ID_F);
        let d_cs = mk_registered_cspace(ID_D);
        let x_cs = mk_registered_cspace(ID_X);
        // A dying slot whose head dies: d1 → x1.
        let d1 = occupy(d_cs, ID_D);
        let x1 = occupy(x_cs, ID_X);
        // Two dying slots over one that dies: f0 → t → h → x2.
        let f0 = occupy(f_cs, ID_F);
        let t = occupy(d_cs, ID_D);
        let h = occupy(d_cs, ID_D);
        let x2 = occupy(x_cs, ID_X);
        // A dying slot whose parent dies: x3 → d3 → c.
        let x3 = occupy(x_cs, ID_X);
        let d3 = occupy(d_cs, ID_D);
        let c = occupy(f_cs, ID_F);
        assert!(link_all(&[
            (d1, x1),
            (f0, t),
            (t, h),
            (h, x2),
            (x3, d3),
            (d3, c)
        ]));
        crate::cap::unregister_cspace(ID_X);

        assert!(drain_all(d_cs, ID_D).is_some(), "the drain ends");
        assert!([d1, t, h, d3].iter().all(|&s| isolated(s)));
        assert!(
            isolated(c),
            "a child of a slot whose parent died is a root alone"
        );
        assert_eq!(children(f0), Some(vec![]), "nothing is left under f0");
        crate::cap::unregister_cspace(ID_D);
        crate::cap::unregister_cspace(ID_F);
    }

    // Defect guarded: a dying slot left behind a dropped list, still naming a
    // dying parent that no longer lists it, which the drain leaves in the
    // forest or whose children it links beneath that parent.
    #[test]
    fn a_dying_slot_behind_a_truncated_list_is_drained()
    {
        const ID_F: CSpaceId = 3316;
        const ID_D: CSpaceId = 3317;
        const ID_X: CSpaceId = 3318;
        let f_cs = mk_registered_cspace(ID_F);
        let d_cs = mk_registered_cspace(ID_D);
        let x_cs = mk_registered_cspace(ID_X);
        // Behind a dead first child: x0 → [xd, s1], s1 → c1.
        let x0 = occupy(d_cs, ID_D);
        let s1 = occupy(d_cs, ID_D);
        let xd = occupy(x_cs, ID_X);
        let c1 = occupy(f_cs, ID_F);
        // The same below two dying slots: f0 → t → h → [xg, s2], s2 → c2.
        let f0 = occupy(f_cs, ID_F);
        let t = occupy(d_cs, ID_D);
        let h = occupy(d_cs, ID_D);
        let s2 = occupy(d_cs, ID_D);
        let xg = occupy(x_cs, ID_X);
        let c2 = occupy(f_cs, ID_F);
        assert!(link_all(&[
            (x0, s1),
            (x0, xd),
            (s1, c1),
            (f0, t),
            (t, h),
            (h, s2),
            (h, xg),
            (s2, c2)
        ]));
        crate::cap::unregister_cspace(ID_X);

        assert!(drain_all(d_cs, ID_D).is_some(), "the drain ends");
        assert!([x0, s1, t, h, s2].iter().all(|&s| isolated(s)));
        assert!(
            isolated(c1) && isolated(c2),
            "a child of a slot cut off from its lineage is a root alone"
        );
        assert_eq!(children(f0), Some(vec![]), "nothing is left under f0");
        crate::cap::unregister_cspace(ID_D);
        crate::cap::unregister_cspace(ID_F);
    }

    // Defect guarded: an IPC capability transfer resolving a CSpace whose
    // drain has begun, which could move a capability out of a slot the drain
    // already passed, or link one in behind it.
    #[test]
    fn ipc_resolution_refuses_a_draining_cspace_the_drain_still_resolves()
    {
        const ID_D: CSpaceId = 3315;
        let d_cs = mk_registered_cspace(ID_D);
        // A leaf of slots, so one slot leaves the drain unfinished.
        let _ = occupy(d_cs, ID_D);
        let ident = crate::cap::CSpaceIdentity {
            id: ID_D,
            epoch: registry_epoch(ID_D),
        };
        let mut cursor = 0;
        DERIVATION_LOCK.write_lock();
        let before = ident.lookup().is_some();
        // SAFETY: DERIVATION_LOCK held; the test CSpace is registered.
        let done = unsafe { drain_batch(d_cs, ID_D, ident.epoch, &mut cursor, 1) };
        let after = ident.lookup().is_some();
        let registered = crate::cap::lookup_cspace(ID_D, ident.epoch).is_some();
        DERIVATION_LOCK.write_unlock();

        assert!(before, "a live CSpace resolves");
        assert!(!done);
        assert!(!after, "a draining CSpace resolves to nothing for IPC");
        assert!(registered, "the drain, delete and revoke still resolve it");
        crate::cap::unregister_cspace(ID_D);
    }
}
