// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/forest_property.rs

//! Seeded property test of the derivation forest under every edit that changes
//! it: derive and copy, anchored creation, delete, revoke batches, and the
//! teardown drain of a dying `CSpace`, interleaved in a random order that each
//! seed fixes.
//!
//! The forest has no model or bounded proof; this test is its check. Beside the
//! real forest (the slots' derivation links, edited by the production
//! functions of `derivation` and `drain`) it keeps a reference model: for each
//! live capability, the set of live capabilities above it. A derive, a copy and
//! an anchored create put the new capability under its source or anchor; a
//! delete takes the deleted capability out of every set; a revoke frees exactly
//! the capabilities that have its root in their set; a drain takes the dying
//! `CSpace`'s capabilities out of every set, since it re-links what hung under
//! them under the nearest ancestor outside (core/kernel/docs/capability-internals.md
//! § Derivation Tree, § Teardown Drain).
//!
//! After every batch and at intervals between edits the test checks:
//!
//! - every link of every live capability resolves, and the parent, child and
//!   sibling links agree with one another;
//! - no chain of parent links closes a cycle;
//! - each capability outside a dying `CSpace` has as real ancestors, the
//!   dying `CSpace`'s left out, its model ancestors: an ancestor that stays
//!   live keeps every descendant until it, or an ancestor of it, revokes.
//!   Between two batches of a revoke, which hoists a descendant of its root
//!   past the ancestors it has inside the subtree, a capability of the
//!   subtree keeps the root and every ancestor of the root, and gains no
//!   ancestor the model does not give it;
//! - a revoke batch frees only descendants of its root and returns exactly the
//!   object of each capability it freed, an anchored capability's distinct
//!   object among them, and a revoke that reports its subtree cleared leaves no
//!   descendant.
//!
//! Slot objects are distinct addresses the tree code never dereferences: it
//! only collects them.

use std::collections::{BTreeMap, BTreeSet};

use core::ptr::NonNull;

use crate::cap::cspace::CSpace;
use crate::cap::derivation::harness::mk_registered_cspace;
use crate::cap::derivation::{
    BatchStatus, DERIVATION_LOCK, MAX_REPARENT_EDITS, MAX_REVOKE_EDITS, link_child,
    reparent_children, resolve_slot, revoke_subtree_batch, revoke_subtree_batch_with_budget,
    unlink_node,
};
use crate::cap::drain::{DrainState, drain_batch_with_budget};
use crate::cap::object::KernelObjectHeader;
use crate::cap::registry_epoch;
use crate::cap::slot::{CSpaceId, CapTag, Rights, SlotId};

/// A slot's identity as a map key: `(cspace_id, epoch, index)`.
type Key = (CSpaceId, u32, u32);

fn key(id: SlotId) -> Key
{
    (id.cspace_id, id.epoch, id.index.get())
}

/// The seeds the property runs under.
const SEEDS: [u64; 12] = [
    1,
    2,
    3,
    0x5eed,
    0xdead_beef,
    0x1234_5678_9abc_def0,
    42,
    7_777_777,
    0xfeed_face_cafe_f00d,
    99,
    0x0123_4567,
    31_337,
];

/// Edits per seed.
const STEPS: usize = 4000;

/// Live `CSpace`s kept registered at once.
const SPACES: usize = 4;

/// Steps between full checks of the forest.
const CHECK_EVERY: usize = 16;

/// The first `CSpace` id of each seed's range; one seed registers at most
/// `ID_STRIDE` of them, so the test takes 3501 to 3692, above the ids the other
/// derivation-tree tests take (`derivation::harness`); the scripted test below
/// takes 3693 to 3695.
const ID_BASE: CSpaceId = 3501;
const ID_STRIDE: CSpaceId = 16;

/// xorshift64*: a fixed sequence per seed.
struct Rng(u64);

impl Rng
{
    fn new(seed: u64) -> Self
    {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64
    {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize
    {
        (self.next() % n as u64) as usize
    }
}

struct Space
{
    id: CSpaceId,
    cs: *mut CSpace,
}

/// One seed's run: the real forest's `CSpace`s and the reference model.
struct World
{
    spaces: Vec<Space>,
    next_id: CSpaceId,
    id_end: CSpaceId,
    /// Live capabilities, in creation order.
    live: Vec<SlotId>,
    /// Each live capability's model ancestors.
    above: BTreeMap<Key, BTreeSet<Key>>,
    /// Each live capability's object.
    object: BTreeMap<Key, usize>,
    next_object: usize,
    /// The root of the revoke in flight, pinned against its own delete, as the
    /// syscall pins it.
    revoking: Option<SlotId>,
    /// The `CSpace` being drained, and the drain's position.
    draining: Option<(CSpaceId, DrainState)>,
    /// Anchored capabilities created, revoke batches run, drains finished,
    /// capabilities a revoke freed with an object other than its root's, and
    /// checks made between two batches of one revoke, and capabilities such a
    /// check found hoisted past a model ancestor.
    anchored: usize,
    revoke_batches: usize,
    drains: usize,
    distinct_freed: usize,
    mid_revoke_checks: usize,
    hoisted: usize,
}

fn object_ptr(object: usize) -> NonNull<KernelObjectHeader>
{
    NonNull::new(((object + 1) * 64) as *mut KernelObjectHeader).expect("non-zero address")
}

impl World
{
    fn new(seed_index: usize) -> Self
    {
        let base = ID_BASE + seed_index as CSpaceId * ID_STRIDE;
        let mut w = Self {
            spaces: Vec::new(),
            next_id: base,
            id_end: base + ID_STRIDE,
            live: Vec::new(),
            above: BTreeMap::new(),
            object: BTreeMap::new(),
            next_object: 0,
            revoking: None,
            draining: None,
            anchored: 0,
            revoke_batches: 0,
            drains: 0,
            distinct_freed: 0,
            mid_revoke_checks: 0,
            hoisted: 0,
        };
        for _ in 0..SPACES
        {
            w.add_space();
        }
        w
    }

    fn add_space(&mut self)
    {
        assert!(self.next_id < self.id_end, "the seed's id range is spent");
        let id = self.next_id;
        self.next_id += 1;
        let cs = mk_registered_cspace(id);
        self.spaces.push(Space { id, cs });
    }

    fn dying(&self, id: SlotId) -> bool
    {
        self.draining
            .as_ref()
            .is_some_and(|(d, _)| *d == id.cspace_id)
    }

    fn dying_key(&self, k: Key) -> bool
    {
        self.draining.as_ref().is_some_and(|(d, _)| *d == k.0)
    }

    /// A live `CSpace` that is not dying.
    fn pick_space(&self, rng: &mut Rng) -> usize
    {
        loop
        {
            let i = rng.below(self.spaces.len());
            if self
                .draining
                .as_ref()
                .is_none_or(|(d, _)| *d != self.spaces[i].id)
            {
                return i;
            }
        }
    }

    /// A live capability outside the dying `CSpace`, if any.
    fn pick_live(&self, rng: &mut Rng) -> Option<SlotId>
    {
        let candidates: Vec<SlotId> = self
            .live
            .iter()
            .copied()
            .filter(|&s| !self.dying(s))
            .collect();
        if candidates.is_empty()
        {
            return None;
        }
        Some(candidates[rng.below(candidates.len())])
    }

    /// Occupy a slot of `space` holding `object`; the model's sets are the
    /// caller's.
    fn occupy(&mut self, space: usize, tag: CapTag, object: usize) -> SlotId
    {
        let Space { id, cs } = self.spaces[space];
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let idx = unsafe { (*cs).allocate_slot() }.expect("allocate slot");
        // SAFETY: as above.
        let slot = unsafe { (*cs).slot(idx.get()) }.expect("slot");
        slot.fill(tag, Rights::NONE, 0, object_ptr(object));
        let s = SlotId::current(id, idx);
        self.live.push(s);
        self.object.insert(key(s), object);
        s
    }

    fn fresh_object(&mut self) -> usize
    {
        self.next_object += 1;
        self.next_object
    }

    /// A create with no anchor: a root on a fresh object.
    fn create_root(&mut self, rng: &mut Rng)
    {
        let space = self.pick_space(rng);
        let object = self.fresh_object();
        let s = self.occupy(space, CapTag::Endpoint, object);
        self.above.insert(key(s), BTreeSet::new());
    }

    /// Link `child` under `parent` as derive, copy and the anchored create do:
    /// the child inserted before the hold that links it, the parent live.
    fn link_under(&mut self, parent: SlotId, child: SlotId)
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; both slots are live.
        let linked = unsafe { link_child(parent, child) };
        DERIVATION_LOCK.write_unlock();
        assert!(linked, "a link under a live parent lands");
        let mut set = self.above[&key(parent)].clone();
        set.insert(key(parent));
        self.above.insert(key(child), set);
    }

    /// Derive (same `CSpace`) or copy (another): the source's object.
    fn derive(&mut self, rng: &mut Rng)
    {
        let Some(src) = self.pick_live(rng)
        else
        {
            return;
        };
        if Some(src) == self.revoking
        {
            // A pinned source: the syscall refuses it with InvalidState.
            return;
        }
        let space = self.pick_space(rng);
        let object = self.object[&key(src)];
        let s = self.occupy(space, CapTag::Endpoint, object);
        self.link_under(src, s);
    }

    /// Anchored create: a fresh object, in the anchor's own `CSpace`.
    fn create_anchored(&mut self, rng: &mut Rng)
    {
        let Some(anchor) = self.pick_live(rng)
        else
        {
            return;
        };
        if Some(anchor) == self.revoking
        {
            // A pinned anchor: refused with InvalidState before any link.
            return;
        }
        let space = self
            .spaces
            .iter()
            .position(|sp| sp.id == anchor.cspace_id)
            .expect("the anchor's CSpace is live");
        let object = self.fresh_object();
        let tag = if rng.below(2) == 0
        {
            CapTag::Endpoint
        }
        else
        {
            CapTag::Notification
        };
        let s = self.occupy(space, tag, object);
        self.link_under(anchor, s);
        self.anchored += 1;
    }

    /// Delete: the children move under the parent, then the slot is freed.
    fn delete(&mut self, rng: &mut Rng)
    {
        let Some(x) = self.pick_live(rng)
        else
        {
            return;
        };
        if Some(x) == self.revoking
        {
            return;
        }
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; x is live.
        let parent = unsafe { resolve_slot(x) }.and_then(|s| s.deriv_parent.get());
        // SAFETY: DERIVATION_LOCK held.
        while !unsafe { reparent_children(x, parent, MAX_REPARENT_EDITS) }
        {}
        // SAFETY: DERIVATION_LOCK held; x is childless now.
        unsafe { unlink_node(x) };
        let cs = self
            .spaces
            .iter()
            .find(|sp| sp.id == x.cspace_id)
            .expect("live")
            .cs;
        // SAFETY: single-threaded test ownership; DERIVATION_LOCK held for the
        // occupied-to-free transition.
        unsafe { (*cs).free_slot(x.index.get()) };
        DERIVATION_LOCK.write_unlock();
        self.forget(&[key(x)].into_iter().collect());
    }

    /// Take `gone` out of the model.
    fn forget(&mut self, gone: &BTreeSet<Key>)
    {
        self.live.retain(|&s| !gone.contains(&key(s)));
        for k in gone
        {
            self.above.remove(k);
            self.object.remove(k);
        }
        for set in self.above.values_mut()
        {
            set.retain(|k| !gone.contains(k));
        }
    }

    fn resolves(id: SlotId) -> bool
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held.
        let r = unsafe { resolve_slot(id) }.is_some();
        DERIVATION_LOCK.write_unlock();
        r
    }

    /// One revoke batch, starting a revoke when none is in flight: half of
    /// them the syscall's full batch, half a budget of 1 to 24 edits, so a
    /// revoke's batches end between any two of its edits.
    fn revoke_step(&mut self, rng: &mut Rng)
    {
        if self.revoking.is_none()
        {
            self.revoking = self.pick_live(rng);
        }
        let Some(root) = self.revoking
        else
        {
            return;
        };
        let budget = if rng.below(2) == 0
        {
            MAX_REVOKE_EDITS
        }
        else
        {
            1 + rng.below(24)
        };
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; root is live.
        let (objects, status) = unsafe { revoke_subtree_batch_with_budget(root, budget) };
        let mut collected: Vec<usize> = objects
            .iter()
            .map(|o| o.expect("a freed slot's object").as_ptr() as usize / 64 - 1)
            .collect();
        DERIVATION_LOCK.write_unlock();
        self.revoke_batches += 1;
        assert_ne!(status, BatchStatus::DeadLink, "the forest has no dead link");

        let freed: Vec<SlotId> = self
            .live
            .iter()
            .copied()
            .filter(|&s| !Self::resolves(s))
            .collect();
        let root_object = self.object[&key(root)];
        let mut expected: Vec<usize> = Vec::new();
        for &s in &freed
        {
            assert!(
                self.above[&key(s)].contains(&key(root)),
                "a revoke frees only descendants of its root"
            );
            let o = self.object[&key(s)];
            if o != root_object
            {
                self.distinct_freed += 1;
            }
            expected.push(o);
        }
        collected.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            collected, expected,
            "a batch returns the object of each slot it freed"
        );
        self.forget(&freed.iter().map(|&s| key(s)).collect());

        if status == BatchStatus::Cleared
        {
            // A dying capability the drain already took out of the forest is
            // no descendant any more; the teardown frees it.
            let left: Vec<Key> = self
                .above
                .iter()
                .filter(|(k, set)| set.contains(&key(root)) && !self.dying_key(**k))
                .map(|(k, _)| *k)
                .collect();
            assert!(
                left.is_empty(),
                "a cleared revoke leaves descendants {left:?}"
            );
            self.revoking = None;
        }
    }

    /// One drain batch of at most `budget` steps, starting a drain of a
    /// `CSpace` when none is in flight; a finished drain unregisters it and a
    /// fresh `CSpace` takes its place.
    fn drain_step(&mut self, rng: &mut Rng)
    {
        if self.draining.is_none()
        {
            if self.next_id >= self.id_end
            {
                return;
            }
            let i = rng.below(self.spaces.len());
            let id = self.spaces[i].id;
            if self.revoking.is_some_and(|r| r.cspace_id == id)
            {
                // The revoking thread's CSpace is not torn down under it.
                return;
            }
            self.draining = Some((id, DrainState::new()));
        }
        let (id, mut st) = self.draining.take().expect("set above");
        let cs = self.spaces.iter().find(|sp| sp.id == id).expect("live").cs;
        let budget = 1 + rng.below(24);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; the dying CSpace is registered, and no
        // edit of this test creates in it or takes a capability out of it.
        let done = unsafe { drain_batch_with_budget(cs, id, registry_epoch(id), &mut st, budget) };
        DERIVATION_LOCK.write_unlock();
        self.draining = Some((id, st));
        if !done
        {
            return;
        }
        let dying: Vec<SlotId> = self
            .live
            .iter()
            .copied()
            .filter(|s| s.cspace_id == id)
            .collect();
        for &s in &dying
        {
            assert!(isolated(s), "a drained slot is out of the forest");
        }
        self.draining = None;
        crate::cap::unregister_cspace(id);
        self.spaces.retain(|sp| sp.id != id);
        self.forget(&dying.iter().map(|&s| key(s)).collect());
        self.drains += 1;
        self.add_space();
    }

    /// While a revoke is in flight, its root and the root's model ancestors
    /// outside the dying `CSpace` `dying_id`: what every capability of its
    /// subtree keeps through a hoist.
    fn revoke_kept(&self, dying_id: Option<CSpaceId>) -> Option<(Key, BTreeSet<Key>)>
    {
        self.revoking.map(|r| {
            let mut set = self.above[&key(r)].clone();
            set.insert(key(r));
            set.retain(|k| Some(k.0) != dying_id);
            (key(r), set)
        })
    }

    /// Every invariant the module rustdoc lists, over every live capability.
    fn check(&mut self)
    {
        let dying_id = self.draining.as_ref().map(|(d, _)| *d);
        let kept = self.revoke_kept(dying_id);
        if kept.is_some()
        {
            self.mid_revoke_checks += 1;
        }
        let mut hoists_seen = 0;
        let bound = self.live.len() + 1;
        DERIVATION_LOCK.write_lock();
        let mut failures: Vec<String> = Vec::new();
        for &s in &self.live
        {
            // SAFETY: DERIVATION_LOCK held.
            let Some(slot) = (unsafe { resolve_slot(s) })
            else
            {
                failures.push(format!("{s:?}: a live capability does not resolve"));
                continue;
            };
            let parent = slot.deriv_parent.get();
            let first = slot.deriv_first_child.get();
            let prev = slot.deriv_prev_sibling.get();
            let next = slot.deriv_next_sibling.get();
            for l in [parent, first, prev, next].into_iter().flatten()
            {
                // SAFETY: DERIVATION_LOCK held.
                if unsafe { resolve_slot(l) }.is_none()
                {
                    failures.push(format!("{s:?}: link {l:?} does not resolve"));
                }
            }
            // SAFETY: DERIVATION_LOCK held.
            let back = |l: Option<SlotId>| l.and_then(|l| unsafe { resolve_slot(l) });
            if let Some(f) = back(first)
                && f.deriv_parent.get() != Some(s)
            {
                failures.push(format!("{s:?}: first child names another parent"));
            }
            if let Some(n) = back(next)
                && (n.deriv_prev_sibling.get() != Some(s) || n.deriv_parent.get() != parent)
            {
                failures.push(format!("{s:?}: next sibling does not point back"));
            }
            match back(prev)
            {
                Some(p) if p.deriv_next_sibling.get() != Some(s) =>
                {
                    failures.push(format!("{s:?}: prev sibling does not point back"));
                }
                None if parent.is_some()
                    && back(parent).and_then(|p| p.deriv_first_child.get()) != Some(s) =>
                {
                    failures.push(format!("{s:?}: a first sibling its parent does not head"));
                }
                _ =>
                {}
            }
            // Real ancestors, acyclic within the live count.
            let mut real: BTreeSet<Key> = BTreeSet::new();
            let mut cur = parent;
            let mut steps = 0;
            while let Some(p) = cur
            {
                steps += 1;
                if steps > bound
                {
                    failures.push(format!("{s:?}: a cycle of parent links"));
                    break;
                }
                if Some(p.cspace_id) != dying_id
                {
                    real.insert(key(p));
                }
                cur = back(Some(p)).and_then(|ps| ps.deriv_parent.get());
            }
            let model: BTreeSet<Key> = self.above[&key(s)]
                .iter()
                .copied()
                .filter(|k| Some(k.0) != dying_id)
                .collect();
            // A dying capability leaves the forest as the drain reaches it;
            // what the drain keeps is the reach over the capabilities outside.
            if Some(s.cspace_id) == dying_id
            {
                continue;
            }
            if real != model
            {
                hoists_seen += 1;
            }
            if !reach_holds(&self.above[&key(s)], &real, &model, kept.as_ref())
            {
                failures.push(format!("{s:?}: ancestors {real:?}, model {model:?}"));
            }
        }
        DERIVATION_LOCK.write_unlock();
        self.hoisted += hoists_seen;
        assert!(
            failures.is_empty(),
            "{} violations, first: {}",
            failures.len(),
            failures[0]
        );
    }

    fn finish(self)
    {
        for sp in &self.spaces
        {
            crate::cap::unregister_cspace(sp.id);
        }
    }
}

/// Whether a capability's real ancestors `real` agree with its model
/// ancestors `model` (both without the dying `CSpace`'s), `above` being its
/// whole model set and `kept` the root of a revoke in flight with the set the
/// root's subtree keeps. Outside such a subtree they are equal. Inside it a
/// hoist moves the capability up to the root: it may lose ancestors inside the
/// subtree, never the root or one above it, and gains none.
fn reach_holds(
    above: &BTreeSet<Key>,
    real: &BTreeSet<Key>,
    model: &BTreeSet<Key>,
    kept: Option<&(Key, BTreeSet<Key>)>,
) -> bool
{
    match kept
    {
        Some((root, set)) if above.contains(root) => real.is_subset(model) && set.is_subset(real),
        _ => real == model,
    }
}

/// Occupied and out of the forest.
fn isolated(id: SlotId) -> bool
{
    DERIVATION_LOCK.write_lock();
    // SAFETY: DERIVATION_LOCK held.
    let r = unsafe { resolve_slot(id) }.is_some_and(|s| {
        s.deriv_parent.get().is_none()
            && s.deriv_first_child.get().is_none()
            && s.deriv_prev_sibling.get().is_none()
            && s.deriv_next_sibling.get().is_none()
    });
    DERIVATION_LOCK.write_unlock();
    r
}

/// Run one seed: `STEPS` edits, the mix leaning to creation while the forest
/// is small and to removal while it is large.
fn run(seed_index: usize, seed: u64) -> World
{
    let mut rng = Rng::new(seed);
    let mut w = World::new(seed_index);
    for step in 0..STEPS
    {
        // Past 400 capabilities a roll for a derive or an anchored create
        // deletes instead.
        let large = w.live.len() > 400;
        let roll = rng.below(100);
        match roll
        {
            0..=9 => w.create_root(&mut rng),
            10..=39 if !large => w.derive(&mut rng),
            40..=59 if !large => w.create_anchored(&mut rng),
            75..=86 => w.revoke_step(&mut rng),
            87..=99 => w.drain_step(&mut rng),
            _ => w.delete(&mut rng),
        }
        if step % CHECK_EVERY == 0 || roll >= 75
        {
            w.check();
        }
    }
    // Finish what is in flight, then check once more.
    while w.revoking.is_some()
    {
        w.revoke_step(&mut rng);
    }
    while w.draining.is_some()
    {
        w.drain_step(&mut rng);
    }
    w.check();
    w
}

// Defect guarded: an edit of the derivation forest (derive, copy, anchored
// create, delete, a revoke batch, a drain batch), or an interleaving of them,
// that leaves a link dangling or inconsistent, closes a cycle, takes a
// capability out of the reach of a live ancestor, frees a capability outside
// a revoke's subtree, or loses the object of a capability a revoke freed.
#[test]
fn every_seeded_interleaving_of_forest_edits_keeps_the_forest_and_its_reach()
{
    let mut anchored = 0;
    let mut batches = 0;
    let mut drains = 0;
    let mut distinct = 0;
    let mut mid_revoke = 0;
    let mut hoisted = 0;
    for (i, &seed) in SEEDS.iter().enumerate()
    {
        let w = run(i, seed);
        anchored += w.anchored;
        batches += w.revoke_batches;
        drains += w.drains;
        distinct += w.distinct_freed;
        mid_revoke += w.mid_revoke_checks;
        hoisted += w.hoisted;
        w.finish();
    }
    // The run must have exercised what it claims to check.
    assert!(anchored > 1000, "anchored creates: {anchored}");
    assert!(batches > 500, "revoke batches: {batches}");
    assert!(drains > SEEDS.len(), "drains: {drains}");
    assert!(
        distinct > 100,
        "anchored objects freed by a revoke: {distinct}"
    );
    assert!(
        mid_revoke > 200,
        "checks between two batches of one revoke: {mid_revoke}"
    );
    assert!(
        hoisted > 100,
        "capabilities checked while hoisted past a model ancestor: {hoisted}"
    );
}

/// Occupy a slot of `cs` holding `object` (an address the tree code never
/// dereferences) and return its stamped `SlotId`.
fn occupy_with(cs: *mut CSpace, id: CSpaceId, object: usize) -> SlotId
{
    // SAFETY: single-threaded test ownership of the leaked CSpace.
    let idx = unsafe { (*cs).allocate_slot() }.expect("allocate slot");
    // SAFETY: as above.
    let slot = unsafe { (*cs).slot(idx.get()) }.expect("slot");
    slot.fill(CapTag::Endpoint, Rights::NONE, 0, object_ptr(object));
    SlotId::current(id, idx)
}

/// `id`'s parent, `None` for a root or a slot that does not resolve.
fn parent_of(id: SlotId) -> Option<SlotId>
{
    DERIVATION_LOCK.write_lock();
    // SAFETY: DERIVATION_LOCK held.
    let p = unsafe { resolve_slot(id) }.and_then(|s| s.deriv_parent.get());
    DERIVATION_LOCK.write_unlock();
    p
}

// Defect guarded: the teardown of the `CSpace` that made anchored objects and
// held their anchor (the view service's, at its exit) leaving the copies it
// handed out as roots, or the revoke of the anchor's ancestor (the session's
// end) missing them or their objects.
#[test]
fn a_creators_teardown_leaves_its_anchored_objects_copies_in_the_ancestors_revoke()
{
    const ID_S: CSpaceId = 3693;
    const ID_V: CSpaceId = 3694;
    const ID_C: CSpaceId = 3695;
    let s_cs = mk_registered_cspace(ID_S);
    let v_cs = mk_registered_cspace(ID_V);
    let c_cs = mk_registered_cspace(ID_C);
    // The session's original R (object 1); the view service's anchor A, a
    // copy of R; two objects it created anchored under A (objects 2 and 3);
    // the client's copies of them, and a derivation of one.
    let r = occupy_with(s_cs, ID_S, 1);
    let a = occupy_with(v_cs, ID_V, 1);
    let o1 = occupy_with(v_cs, ID_V, 2);
    let o2 = occupy_with(v_cs, ID_V, 3);
    let c1 = occupy_with(c_cs, ID_C, 2);
    let c2 = occupy_with(c_cs, ID_C, 3);
    let c1d = occupy_with(c_cs, ID_C, 2);
    let late = occupy_with(c_cs, ID_C, 3);
    DERIVATION_LOCK.write_lock();
    let mut linked = true;
    for (p, c) in [(r, a), (a, o1), (a, o2), (o1, c1), (o2, c2), (c1, c1d)]
    {
        // SAFETY: DERIVATION_LOCK held; both slots live.
        linked &= unsafe { link_child(p, c) };
    }
    DERIVATION_LOCK.write_unlock();
    assert!(linked, "setup links must land");

    // The view service's CSpace drains in small batches; between two of them
    // the client derives again from its copy of the second object.
    let epoch = registry_epoch(ID_V);
    let mut st = DrainState::new();
    let mut batches = 0;
    loop
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; the dying CSpace is registered.
        let done = unsafe { drain_batch_with_budget(v_cs, ID_V, epoch, &mut st, 2) };
        if batches == 1
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(c2, late) };
        }
        DERIVATION_LOCK.write_unlock();
        batches += 1;
        if done
        {
            break;
        }
    }
    assert!(
        linked && batches > 2,
        "the drain spans holds around the derive"
    );
    assert_eq!(
        parent_of(c1),
        Some(r),
        "the copy of the first object under R"
    );
    assert_eq!(
        parent_of(c2),
        Some(r),
        "the copy of the second object under R"
    );
    assert_eq!(
        parent_of(c1d),
        Some(c1),
        "the client's own derivation stays"
    );
    assert_eq!(
        parent_of(late),
        Some(c2),
        "a derivation made mid-drain stays"
    );
    assert!(
        [a, o1, o2].iter().all(|&s| isolated(s)),
        "the dying slots are out of the forest"
    );
    crate::cap::unregister_cspace(ID_V);

    // The session ends: R's revoke frees every capability in the client's
    // CSpace, and returns the two anchored objects, not R's.
    let mut objects = Vec::new();
    loop
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; r is live.
        let (batch, status) = unsafe { revoke_subtree_batch(r) };
        objects.extend(
            batch
                .iter()
                .map(|o| o.expect("an object").as_ptr() as usize / 64 - 1),
        );
        DERIVATION_LOCK.write_unlock();
        assert_ne!(status, BatchStatus::DeadLink);
        if status == BatchStatus::Cleared
        {
            break;
        }
    }
    objects.sort_unstable();
    assert_eq!(
        objects,
        [2, 2, 3, 3],
        "the revoke returns each anchored object"
    );
    // SAFETY: single-threaded test ownership of the leaked CSpace.
    let held = unsafe { (*c_cs).populated_count() };
    assert_eq!(held, 0, "the client holds nothing");
    crate::cap::unregister_cspace(ID_S);
    crate::cap::unregister_cspace(ID_C);
}
