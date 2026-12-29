// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/forest_property.rs

//! Seeded property test of the derivation forest under every edit that changes
//! it: derive and copy, anchored creation, a Memory split, move, delete, the
//! calls of a revoke, what a derive pays towards the revokes that have not ended,
//! and the teardown drain of a dying `CSpace`, interleaved in a random order that
//! each seed fixes.
//!
//! The forest has no model or bounded proof; this test is its check. Beside the
//! real forest (the slots' derivation links, edited by the production
//! functions of `derivation` and `drain`) it keeps a reference model: for each
//! live capability, the set of live capabilities above it. A derive, a copy and
//! an anchored create put the new capability under its source or anchor; a
//! split's tail is a root; a move gives the destination the source's set and
//! its place in every other; a delete takes the deleted capability out of every
//! set; a revoke frees exactly the capabilities that have its root in their
//! set, over any number of calls between which its root is as any capability; a
//! derive's payment buries two of them; a drain takes the dying `CSpace`'s
//! capabilities out of every set (core/kernel/docs/capability-internals.md §
//! Derivation Tree, § Teardown Drain).
//!
//! After every batch and at intervals between edits the test checks:
//!
//! - every link of every live capability leads to a live capability, and each
//!   child list is sound: every member names its neighbours back, and only the
//!   two ends name the parent, which names them;
//! - a capability on no child list is a root: its previous and next links, if
//!   it has any, lead to other roots that name it back, along a list with two
//!   ends;
//! - no chain of parents closes a cycle;
//! - each capability outside a dying `CSpace` has as real ancestors, the
//!   dying `CSpace`'s left out, exactly its model ancestors, between two
//!   batches of a revoke too: an ancestor that stays live keeps every
//!   descendant until it, or an ancestor of it, revokes;
//! - a child of a Memory capability is a Memory capability on the same object,
//!   and a Memory capability alone on its object has no link, which is what a
//!   split and a merge rely on;
//! - a revoke batch frees only descendants of its root and returns exactly the
//!   object of each capability it freed, an anchored capability's distinct
//!   object among them, with that of each buried one it freed, and a revoke that
//!   has ended leaves no descendant, and none buried that was when it found its
//!   subtree empty;
//! - a payment takes only descendants of a revoke that has not ended, two of
//!   them while there are as many.
//!
//! A second run also corrupts the forest: it frees a slot without taking it
//! out, so that its neighbours keep dead links, and later capabilities take its
//! index. The tree it was in is then tainted: edits go on in it, and what they
//! owe is containment. Every edit and every walk ends, a tainted revoke frees
//! only tainted capabilities, and every other tree keeps all of the above.
//!
//! A Memory capability names a real `MemoryObject`, which counts its slots. The
//! other objects are distinct addresses the tree code never dereferences: it
//! only collects them.

use std::collections::{BTreeMap, BTreeSet};

use core::ptr::NonNull;

use crate::cap::cspace::CSpace;
use crate::cap::cspace::tests::dummy_object;
use crate::cap::derivation::harness::{
    mk_registered_cspace, parent_of, revoke_subtree_batch, splice,
};
use crate::cap::derivation::{
    BatchStatus, DERIVATION_LOCK, MAX_REVOKE_EDITS, link_child, replace, resolve_slot, revoke_batch,
};
use crate::cap::drain::drain_batch;
use crate::cap::freed_ref::FreedRef;
use crate::cap::object::{KernelObjectHeader, MemoryObject};
use crate::cap::owed::{Batch, By};
use crate::cap::registry_epoch;
use crate::cap::slot::{CSpaceId, CapTag, CapabilitySlot, Rights, SlotId};
use crate::cap::unfinished::{self, Turn};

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

/// The first `CSpace` id of each seed's range, in the run without corruption
/// and in the one with it; one seed registers at most `ID_STRIDE` of them, so
/// the runs take 3501 to 3692 and 3701 to 3892, above the ids the other
/// derivation-tree tests take (`derivation::harness`); the scripted test below
/// takes 3693 to 3695.
const ID_BASE: CSpaceId = 3501;
const ID_BASE_CORRUPT: CSpaceId = 3701;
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
    object: BTreeMap<Key, Object>,
    next_object: usize,
    /// The roots of the revokes that have not ended, each with the burials so far
    /// when a call first found its tree empty.
    unfinished: Vec<(SlotId, Option<usize>)>,
    /// The buried capabilities not freed yet, oldest first.
    buried: Vec<Buried>,
    burials: usize,
    mode: Mode,
    /// The `CSpace` being drained, and the drain's cursor.
    draining: Option<(CSpaceId, u32)>,
    /// Live capabilities of the trees a corruption reached, no longer in the
    /// model.
    tainted: Vec<SlotId>,
    seen: Seen,
}

/// A buried capability.
struct Buried
{
    slot: SlotId,
    object: Object,
    /// Its number among the burials.
    number: usize,
    /// The drain of its `CSpace` took it off the list, and the teardown frees it.
    withdrawn: bool,
}

/// What a run exercised.
#[derive(Default)]
struct Seen
{
    anchored: usize,
    moves: usize,
    splits: usize,
    /// Splits refused because another capability shares the object.
    shared_splits: usize,
    revoke_batches: usize,
    drains: usize,
    /// Capabilities derives buried, and revokes that ended waiting for one.
    burials: usize,
    awaited: usize,
    /// Capabilities a revoke freed with an object other than its root's.
    distinct_freed: usize,
    /// Checks made between two batches of one revoke.
    mid_revoke_checks: usize,
    /// Members of a list with no parent, between its ends, that a check met.
    inner_roots: usize,
    corruptions: usize,
    /// Edits in a tainted tree, and revoke batches in one that met a dead link.
    tainted_edits: usize,
    dead_links: usize,
}

/// A slot's object.
type Object = NonNull<KernelObjectHeader>;

/// The `n`th object that is only an address.
fn object_ptr(n: usize) -> Object
{
    NonNull::new(((n + 1) * 64) as *mut KernelObjectHeader).expect("non-zero address")
}

impl World
{
    fn new(base: CSpaceId, mode: Mode) -> Self
    {
        let mut w = Self {
            spaces: Vec::new(),
            next_id: base,
            id_end: base + ID_STRIDE,
            live: Vec::new(),
            above: BTreeMap::new(),
            object: BTreeMap::new(),
            next_object: 0,
            unfinished: Vec::new(),
            buried: Vec::new(),
            burials: 0,
            mode,
            draining: None,
            tainted: Vec::new(),
            seen: Seen::default(),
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

    /// Occupy a slot of `space` holding `object`.
    fn insert(&mut self, space: usize, tag: CapTag, object: Object) -> SlotId
    {
        let Space { id, cs } = self.spaces[space];
        occupy_with(cs, id, tag, object)
    }

    /// [`insert`](Self::insert) a live capability; the model's sets are the
    /// caller's.
    fn occupy(&mut self, space: usize, tag: CapTag, object: Object) -> SlotId
    {
        let s = self.insert(space, tag, object);
        self.live.push(s);
        self.object.insert(key(s), object);
        s
    }

    fn cs_of(&self, id: SlotId) -> *mut CSpace
    {
        let space = self.spaces.iter().find(|sp| sp.id == id.cspace_id);
        space.expect("a live CSpace").cs
    }

    fn tag_of(&self, id: SlotId) -> CapTag
    {
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let slot = unsafe { (*self.cs_of(id)).slot(id.index.get()) };
        slot.expect("a live slot").tag()
    }

    fn fresh_object(&mut self, tag: CapTag) -> Object
    {
        if tag == CapTag::Memory
        {
            return dummy_object();
        }
        self.next_object += 1;
        object_ptr(self.next_object)
    }

    /// A create with no anchor: a root on a fresh object, one in three a
    /// Memory capability.
    fn create_root(&mut self, rng: &mut Rng)
    {
        let space = self.pick_space(rng);
        let tag = if rng.below(3) == 0
        {
            CapTag::Memory
        }
        else
        {
            CapTag::Endpoint
        };
        let object = self.fresh_object(tag);
        let s = self.occupy(space, tag, object);
        self.above.insert(key(s), BTreeSet::new());
    }

    /// Split a Memory capability: refused, as the syscall refuses it, when
    /// another capability names its object, and otherwise the tail is a root
    /// on a fresh object. The source then has no link, which
    /// [`check`](Self::check) asserts of every such capability.
    fn split(&mut self, rng: &mut Rng)
    {
        let Some(src) = self.pick_live(rng)
        else
        {
            return;
        };
        if self.tag_of(src) != CapTag::Memory
        {
            return;
        }
        let object = self.object[&key(src)];
        let named = self.object.values().filter(|&&o| o == object).count();
        // SAFETY: a Memory capability's object is a live, leaked MemoryObject.
        let alone = unsafe { object.cast::<MemoryObject>().as_ref() }.named_by_one_slot();
        assert_eq!(alone, named == 1, "the slots that name a Memory object");
        if !alone
        {
            self.seen.shared_splits += 1;
            return;
        }
        let space = self.spaces.iter().position(|sp| sp.id == src.cspace_id);
        let object = self.fresh_object(CapTag::Memory);
        let tail = self.occupy(space.expect("live"), CapTag::Memory, object);
        self.above.insert(key(tail), BTreeSet::new());
        self.seen.splits += 1;
    }

    /// Move a capability as `move_cap` does: fill the destination, give it the
    /// source's place, free the source.
    fn move_one(&mut self, rng: &mut Rng)
    {
        let Some(src) = self.pick_live(rng)
        else
        {
            return;
        };
        let space = self.pick_space(rng);
        let object = self.object[&key(src)];
        let dst = self.occupy(space, self.tag_of(src), object);
        self.replace_and_free(src, dst);
        self.live.retain(|&s| s != src);
        self.unfinished.retain(|&(s, _)| s != src);
        self.object.remove(&key(src));
        let set = self.above.remove(&key(src)).expect("a live capability");
        self.above.insert(key(dst), set);
        for set in self.above.values_mut()
        {
            if set.remove(&key(src))
            {
                set.insert(key(dst));
            }
        }
        self.seen.moves += 1;
    }

    fn replace_and_free(&self, src: SlotId, dst: SlotId)
    {
        let cs = self.cs_of(src);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; both slots are live.
        unsafe { replace(src, dst) };
        // SAFETY: single-threaded test ownership; DERIVATION_LOCK held for the
        // occupied-to-free transition.
        unsafe { (*cs).free_one(src.index.get()) };
        DERIVATION_LOCK.write_unlock();
    }

    /// Splice `x` out and free it; whether every link of it was live.
    fn splice_and_free(&self, x: SlotId) -> bool
    {
        let cs = self.cs_of(x);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; x is live.
        let sound = unsafe { splice(x) };
        // SAFETY: single-threaded test ownership; DERIVATION_LOCK held for the
        // occupied-to-free transition.
        unsafe { (*cs).free_one(x.index.get()) };
        DERIVATION_LOCK.write_unlock();
        sound
    }

    /// Link `child` under `parent`, which is live, with the `link_child` that
    /// derive, copy and the anchored create use. They take the slot's permit
    /// before the hold, and fill the slot and link it under one hold of
    /// `DERIVATION_LOCK` (`insert_beneath`). This test is single-threaded and
    /// fills the slot before the hold, so that no call that can fail runs under
    /// the global lock.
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

    /// Pay as the hold that links a new capability below `parent` does first.
    /// Returns whether the parent is still there: the link is refused otherwise.
    fn pay(&mut self, parent: SlotId) -> bool
    {
        if self.mode == Mode::Corrupt
        {
            return true;
        }
        // A revoke that found its tree empty waits for burials alone: what its
        // own holder derives from it after is for its next call.
        let owed: BTreeSet<Key> = self
            .unfinished
            .iter()
            .filter(|(_, awaits)| awaits.is_none())
            .flat_map(|(root, _)| {
                let below = |set: &BTreeSet<Key>| set.contains(&key(*root));
                self.above.iter().filter(move |(_, set)| below(set))
            })
            .map(|(k, _)| *k)
            .collect();
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held.
        let rings = unsafe { unfinished::pay() };
        DERIVATION_LOCK.write_unlock();
        let buried = self.gone();
        assert!(
            buried.iter().all(|&s| owed.contains(&key(s))),
            "a payment buries only what an unfinished revoke would free"
        );
        // A drained capability is below nothing any more, and the model keeps
        // it until the drain ends.
        if self.draining.is_none()
        {
            assert_eq!(
                buried.len(),
                owed.len().min(unfinished::PAID_BURIALS as usize)
            );
        }
        let empty = self.buried.iter().all(|b| b.withdrawn);
        assert_eq!(rings, empty && !buried.is_empty(), "the reaper is rung");
        for &slot in &buried
        {
            self.burials += 1;
            self.buried.push(Buried {
                slot,
                object: self.object[&key(slot)],
                number: self.burials,
                withdrawn: false,
            });
        }
        self.seen.burials += buried.len();
        self.forget(&buried.iter().map(|&s| key(s)).collect());
        // The payment took the entry off a revoke whose tree it found empty.
        let dying = self.draining.map(|(id, _)| id);
        let above = self.above.iter().filter(|(k, _)| Some(k.0) != dying);
        let above: Vec<&BTreeSet<Key>> = above.map(|(_, set)| set).collect();
        self.unfinished.retain(|(root, _)| {
            let kept = has_entry(*root);
            assert!(
                kept || above.iter().all(|set| !set.contains(&key(*root))),
                "a revoke with work left loses its entry"
            );
            kept
        });
        self.live.contains(&parent)
    }

    /// The capabilities of the model that are freed or buried.
    fn gone(&self) -> Vec<SlotId>
    {
        let live = self.live.iter().copied();
        live.filter(|&s| !Self::resolves(s)).collect()
    }

    /// Derive (same `CSpace`) or copy (another): the source's object.
    fn derive(&mut self, rng: &mut Rng)
    {
        let Some(src) = self.pick_live(rng)
        else
        {
            return;
        };
        if !self.pay(src)
        {
            return;
        }
        let space = self.pick_space(rng);
        let object = self.object[&key(src)];
        let s = self.occupy(space, self.tag_of(src), object);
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
        if self.tag_of(anchor) != CapTag::Endpoint || !self.pay(anchor)
        {
            // Only an Endpoint is an anchor.
            return;
        }
        let space = self
            .spaces
            .iter()
            .position(|sp| sp.id == anchor.cspace_id)
            .expect("the anchor's CSpace is live");
        let tag = if rng.below(2) == 0
        {
            CapTag::Endpoint
        }
        else
        {
            CapTag::Notification
        };
        let object = self.fresh_object(tag);
        let s = self.occupy(space, tag, object);
        self.link_under(anchor, s);
        self.seen.anchored += 1;
    }

    /// Delete: the children take the slot's place, and it is freed.
    fn delete(&mut self, rng: &mut Rng)
    {
        let Some(x) = self.pick_live(rng)
        else
        {
            return;
        };
        assert!(self.splice_and_free(x), "the forest has no dead link");
        self.forget(&[key(x)].into_iter().collect());
    }

    /// Take `gone` out of the model.
    fn forget(&mut self, gone: &BTreeSet<Key>)
    {
        self.live.retain(|&s| !gone.contains(&key(s)));
        self.unfinished.retain(|(s, _)| !gone.contains(&key(*s)));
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

    /// Whether `id` names a capability a handle can: occupied and not buried.
    fn resolves(id: SlotId) -> bool
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held.
        let r = unsafe { resolve_slot(id) }.is_some_and(|slot| !slot.word().closing());
        DERIVATION_LOCK.write_unlock();
        r
    }

    /// One call of a revoke, one that has not ended or a new one: one in eight
    /// with the syscall's full batch, the others with one of 1 to 4, so a
    /// revoke's calls end between any two of its frees.
    fn revoke_step(&mut self, rng: &mut Rng)
    {
        let left: Vec<SlotId> = self.unfinished.iter().map(|(r, _)| *r).collect();
        let left: Vec<SlotId> = left.into_iter().filter(|&r| !self.dying(r)).collect();
        let root = if left.is_empty() || rng.below(2) == 0
        {
            self.pick_live(rng)
        }
        else
        {
            Some(left[rng.below(left.len())])
        };
        let budget = if rng.below(8) == 0
        {
            MAX_REVOKE_EDITS
        }
        else
        {
            1 + rng.below(4)
        };
        if let Some(root) = root
        {
            self.revoke_call(root, budget);
        }
    }

    /// One call of the revoke of `root` with a batch of `budget`.
    fn revoke_call(&mut self, root: SlotId, budget: usize)
    {
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let cs = unsafe { &*self.cs_of(root) };
        let mut entries = [None; MAX_REVOKE_EDITS];
        let mut batch = Batch::new(By::Revoke, &mut entries[..budget]);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; root is live.
        let slot = unsafe { resolve_slot(root) }.expect("a live root");
        // SAFETY: as above.
        let status = unsafe { revoke_batch(root, slot, &mut batch) };
        let emptied = status == BatchStatus::Cleared;
        let turn = if self.mode == Mode::Sound
        {
            // SAFETY: DERIVATION_LOCK held since the batch.
            unsafe { unfinished::settle(cs, root.index, slot, status, &mut batch) }
        }
        else if emptied
        {
            Turn::Last
        }
        else
        {
            Turn::More
        };
        DERIVATION_LOCK.write_unlock();
        let mut collected: Vec<Object> = batch.take().into_iter().map(FreedRef::object).collect();
        self.seen.revoke_batches += 1;
        assert_ne!(status, BatchStatus::DeadLink, "the forest has no dead link");

        let freed = self.gone();
        let root_object = self.object[&key(root)];
        let mut expected: Vec<Object> = Vec::new();
        for &s in &freed
        {
            assert!(
                self.above[&key(s)].contains(&key(root)),
                "a revoke frees only descendants of its root"
            );
            let o = self.object[&key(s)];
            if o != root_object
            {
                self.seen.distinct_freed += 1;
            }
            expected.push(o);
        }
        let below = expected.len();
        // The buried ones it freed, oldest first.
        let left: Vec<bool> = self.buried.iter().map(|b| !freed_slot(b.slot)).collect();
        let mut left = left.into_iter();
        self.buried.retain(|b| {
            let kept = left.next() == Some(true);
            if !kept
            {
                expected.push(b.object);
            }
            kept
        });
        assert!(
            emptied || expected.len() == below,
            "a buried slot is freed once nothing is left below the root"
        );
        collected.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            collected, expected,
            "a batch returns the object of each slot it freed"
        );
        self.forget(&freed.iter().map(|&s| key(s)).collect());
        self.settled(root, status, turn);
    }

    /// Take the outcome of a call of the revoke of `root` into the model.
    fn settled(&mut self, root: SlotId, status: BatchStatus, turn: Turn)
    {
        let at = self.unfinished.iter().position(|(r, _)| *r == root);
        let known = at.and_then(|at| self.unfinished.swap_remove(at).1);
        if status != BatchStatus::Cleared
        {
            assert_eq!(turn, Turn::More);
            self.unfinished.push((root, None));
            return;
        }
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
            "an emptied revoke leaves descendants {left:?}"
        );
        let until = known.unwrap_or(self.burials);
        let waits = self
            .buried
            .iter()
            .any(|b| !b.withdrawn && b.number <= until);
        assert_eq!(turn == Turn::More, waits, "a revoke waits for what it must");
        if waits
        {
            self.seen.awaited += 1;
            self.unfinished.push((root, Some(until)));
        }
    }

    /// One drain batch of at most 24 slots, starting a drain of a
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
            self.draining = Some((id, 0));
        }
        let (id, mut cursor) = self.draining.expect("set above");
        let cs = self.spaces.iter().find(|sp| sp.id == id).expect("live").cs;
        let budget = 1 + rng.below(24) as u32;
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; the dying CSpace is registered, and no
        // edit of this test creates in it or takes a capability out of it.
        let done = unsafe { drain_batch(cs, id, registry_epoch(id), &mut cursor, budget) };
        DERIVATION_LOCK.write_unlock();
        self.draining = Some((id, cursor));
        let passed = |s: SlotId| s.cspace_id == id && s.index.get() < cursor;
        self.unfinished.retain(|(r, _)| !passed(*r));
        for b in self.buried.iter_mut().filter(|b| passed(b.slot))
        {
            b.withdrawn = true;
        }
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
        let tainted = self.tainted.iter().filter(|s| s.cspace_id == id);
        let buried = self.buried.iter().map(|b| &b.slot);
        let buried = buried.filter(|s| s.cspace_id == id);
        for &s in dying.iter().chain(tainted).chain(buried)
        {
            assert!(isolated(s), "a drained slot is out of the forest");
            // The teardown then clears every slot.
            // SAFETY: single-threaded test ownership of the leaked CSpace.
            unsafe { (*cs).free_one(s.index.get()) };
        }
        self.draining = None;
        crate::cap::unregister_cspace(id);
        self.spaces.retain(|sp| sp.id != id);
        self.forget(&dying.iter().map(|&s| key(s)).collect());
        self.tainted.retain(|s| s.cspace_id != id);
        self.buried.retain(|b| b.slot.cspace_id != id);
        self.seen.drains += 1;
        self.add_space();
    }

    /// Free a capability without taking it out of the forest, which no
    /// production path does. The whole tree it was in, or the list of roots
    /// with every tree below them, is tainted.
    fn corrupt(&mut self, rng: &mut Rng)
    {
        let Some(x) = self.pick_live(rng)
        else
        {
            return;
        };
        DERIVATION_LOCK.write_lock();
        let mut tree: BTreeSet<Key> = BTreeSet::new();
        let mut queue = vec![x];
        while let Some(s) = queue.pop()
        {
            if tree.insert(key(s))
            {
                // SAFETY: DERIVATION_LOCK held.
                queue.extend(unsafe { resolve_slot(s) }.into_iter().flat_map(links));
            }
        }
        // SAFETY: single-threaded test ownership; DERIVATION_LOCK held.
        unsafe { (*self.cs_of(x)).free_one(x.index.get()) };
        DERIVATION_LOCK.write_unlock();
        let reached = self
            .live
            .iter()
            .copied()
            .filter(|&s| tree.contains(&key(s)) && s != x);
        self.tainted.extend(reached);
        self.forget(&tree);
        self.seen.corruptions += 1;
    }

    /// One edit in a tainted tree: a derive, a move, a delete, or a whole
    /// revoke. The model does not follow it.
    fn tainted_edit(&mut self, rng: &mut Rng)
    {
        let candidates: Vec<SlotId> = self
            .tainted
            .iter()
            .copied()
            .filter(|&s| !self.dying(s))
            .collect();
        if candidates.is_empty()
        {
            return;
        }
        let x = candidates[rng.below(candidates.len())];
        let space = self.pick_space(rng);
        self.seen.tainted_edits += 1;
        match rng.below(5)
        {
            0 | 1 =>
            {
                let object = self.fresh_object(self.tag_of(x));
                let child = self.insert(space, self.tag_of(x), object);
                DERIVATION_LOCK.write_lock();
                // SAFETY: DERIVATION_LOCK held; both slots are live.
                let linked = unsafe { link_child(x, child) };
                DERIVATION_LOCK.write_unlock();
                assert!(linked, "a link under a live parent lands");
                self.tainted.push(child);
            }
            2 =>
            {
                let object = self.fresh_object(self.tag_of(x));
                let dst = self.insert(space, self.tag_of(x), object);
                self.replace_and_free(x, dst);
                self.tainted.retain(|&s| s != x);
                self.tainted.push(dst);
            }
            3 =>
            {
                self.splice_and_free(x);
                self.tainted.retain(|&s| s != x);
            }
            _ => self.tainted_revoke(x),
        }
    }

    /// Revoke `root` to the end, a retry after each dead link.
    fn tainted_revoke(&mut self, root: SlotId)
    {
        // A batch that does not clear frees a slot or empties the root's list.
        for _ in 0..=2 * self.tainted.len() + 2
        {
            DERIVATION_LOCK.write_lock();
            // SAFETY: DERIVATION_LOCK held; root is live.
            let (objects, status) = unsafe { revoke_subtree_batch(root) };
            let collected = objects.len();
            DERIVATION_LOCK.write_unlock();
            assert!(Self::resolves(root), "a revoke keeps its root");
            assert!(
                self.live.iter().all(|&s| Self::resolves(s)),
                "a revoke in a tainted tree frees nothing outside it"
            );
            let before = self.tainted.len();
            self.tainted.retain(|&s| Self::resolves(s));
            assert_eq!(before - self.tainted.len(), collected);
            match status
            {
                BatchStatus::Cleared => return,
                BatchStatus::DeadLink => self.seen.dead_links += 1,
                BatchStatus::MoreWork =>
                {}
            }
        }
        panic!("a revoke in a tainted tree does not end");
    }

    /// Every invariant the module rustdoc lists, over every live capability
    /// outside the tainted trees.
    fn check(&mut self)
    {
        let dying_id = self.draining.map(|(d, _)| d);
        if !self.unfinished.is_empty()
        {
            self.seen.mid_revoke_checks += 1;
        }
        let mut failures: Vec<String> = Vec::new();
        DERIVATION_LOCK.write_lock();
        // Each live capability's slot; a link that leads to none of them is
        // dead or leads into a tainted tree.
        let slots: BTreeMap<Key, (SlotId, &CapabilitySlot)> = self
            .live
            .iter()
            // SAFETY: DERIVATION_LOCK held.
            .filter_map(|&s| unsafe { resolve_slot(s) }.map(|slot| (key(s), (s, slot))))
            .collect();
        if slots.len() != self.live.len()
        {
            failures.push("a live capability does not resolve".into());
        }
        let parents = parents(&slots, &mut failures);
        self.seen.inner_roots += check_roots(&slots, &parents, &mut failures);
        let mut named: BTreeMap<Object, usize> = BTreeMap::new();
        for object in self.object.values()
        {
            *named.entry(*object).or_default() += 1;
        }
        for (&k, &(s, slot)) in &slots
        {
            if slot.tag() == CapTag::Memory
            {
                let object = self.object[&k];
                if named[&object] == 1 && !slot.unlinked()
                {
                    failures.push(format!("{s:?}: linked, and alone on its Memory object"));
                }
                if let Some(p) = parents.get(&k)
                    && (slots[p].1.tag() != CapTag::Memory || self.object[p] != object)
                {
                    failures.push(format!("{s:?}: its parent names another object"));
                }
            }
            else if parents
                .get(&k)
                .is_some_and(|p| slots[p].1.tag() == CapTag::Memory)
            {
                failures.push(format!("{s:?}: a child of a Memory capability"));
            }
            // A dying capability leaves the forest as the drain reaches it;
            // what the drain keeps is the reach over the capabilities outside.
            if Some(s.cspace_id) == dying_id
            {
                continue;
            }
            // Both sides without the dying `CSpace`'s. A walk longer than the
            // forest closes a cycle.
            let outside = |p: &&Key| Some(p.0) != dying_id;
            let model = &self.above[&k];
            let ancestors = || std::iter::successors(parents.get(&k), |p| parents.get(*p));
            let real = ancestors().take(slots.len() + 1).filter(outside).count();
            let agree = real == model.iter().filter(outside).count()
                && ancestors()
                    .take(slots.len() + 1)
                    .filter(outside)
                    .all(|p| model.contains(p));
            if !agree
            {
                let real: Vec<&Key> = ancestors().take(slots.len() + 1).collect();
                failures.push(format!("{s:?}: ancestors {real:?}, model {model:?}"));
            }
        }
        DERIVATION_LOCK.write_unlock();
        assert!(
            failures.is_empty(),
            "{} violations, first: {}",
            failures.len(),
            failures[0]
        );
    }

    fn finish(self) -> Seen
    {
        // What the reaper does with what is left.
        if self.mode == Mode::Sound
        {
            assert_eq!(exhume_all(), self.buried.len(), "the grave holds the rest");
        }
        for sp in &self.spaces
        {
            crate::cap::unregister_cspace(sp.id);
        }
        self.seen
    }
}

/// Whether slot `id` is free.
fn freed_slot(id: SlotId) -> bool
{
    DERIVATION_LOCK.write_lock();
    // SAFETY: DERIVATION_LOCK held.
    let r = unsafe { resolve_slot(id) }.is_none();
    DERIVATION_LOCK.write_unlock();
    r
}

/// Whether a revoke of `id` is listed as unfinished.
fn has_entry(id: SlotId) -> bool
{
    DERIVATION_LOCK.write_lock();
    // SAFETY: DERIVATION_LOCK held.
    let r = unsafe { resolve_slot(id) }.is_some_and(|slot| slot.word().listed());
    DERIVATION_LOCK.write_unlock();
    r
}

/// Free every buried slot, as the reaper does; how many there were.
fn exhume_all() -> usize
{
    let mut freed = 0;
    loop
    {
        let mut entries = [None; 16];
        let mut batch = Batch::new(By::Revoke, &mut entries);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held.
        let done = unsafe { unfinished::exhume(&mut batch, unfinished::all_burials()) };
        DERIVATION_LOCK.write_unlock();
        freed += batch.take().len();
        if done
        {
            return freed;
        }
    }
}

/// Every link `slot` has.
fn links(slot: &CapabilitySlot) -> impl Iterator<Item = SlotId>
{
    [
        slot.deriv_first_child.get(),
        slot.deriv_last_child.get(),
        slot.deriv_prev.get(),
        slot.deriv_next.get(),
    ]
    .into_iter()
    .flatten()
}

/// The parent of each capability on a child list, read by walking every list
/// from its parent; what is wrong with a list goes to `failures`.
fn parents(
    slots: &BTreeMap<Key, (SlotId, &CapabilitySlot)>,
    failures: &mut Vec<String>,
) -> BTreeMap<Key, Key>
{
    let mut parents = BTreeMap::new();
    for (&k, &(s, slot)) in slots
    {
        let last = slot.deriv_last_child.get();
        let mut before = s;
        let mut cur = slot.deriv_first_child.get();
        if cur.is_some() != last.is_some()
        {
            failures.push(format!("{s:?}: a child list with one end"));
        }
        while let Some(c) = cur
        {
            let Some((_, child)) = slots.get(&key(c))
            else
            {
                failures.push(format!("{s:?}: child {c:?} is no live capability"));
                break;
            };
            if child.deriv_prev.get() != Some(before)
            {
                failures.push(format!("{c:?}: does not name back what precedes it"));
            }
            // A list that closes on itself meets a member twice.
            if parents.insert(key(c), k).is_some()
            {
                failures.push(format!("{c:?}: on a child list twice"));
                break;
            }
            let next = child.deriv_next.get();
            if Some(c) == last
            {
                if next != Some(s)
                {
                    failures.push(format!("{c:?}: a last child that does not name its parent"));
                }
                break;
            }
            if next.is_none()
            {
                failures.push(format!("{s:?}: a child list that ends early"));
            }
            before = c;
            cur = next;
        }
    }
    parents
}

/// Check every capability on no child list: its neighbours are roots that name
/// it back, on a list with two ends. Returns how many are between two others.
fn check_roots(
    slots: &BTreeMap<Key, (SlotId, &CapabilitySlot)>,
    parents: &BTreeMap<Key, Key>,
    failures: &mut Vec<String>,
) -> usize
{
    let root = |at: Option<SlotId>| {
        let k = key(at?);
        slots.get(&k).filter(|_| !parents.contains_key(&k))
    };
    let mut inner = 0;
    let mut roots = 0;
    let mut on_lists = 0;
    for &(s, slot) in slots
        .values()
        .filter(|(s, _)| !parents.contains_key(&key(*s)))
    {
        roots += 1;
        let (prev, next) = (slot.deriv_prev.get(), slot.deriv_next.get());
        inner += usize::from(prev.is_some() && next.is_some());
        if prev.is_some() && root(prev).is_none_or(|(_, p)| p.deriv_next.get() != Some(s))
        {
            failures.push(format!("{s:?}: a root's previous link {prev:?}"));
        }
        if next.is_some() && root(next).is_none_or(|(_, n)| n.deriv_prev.get() != Some(s))
        {
            failures.push(format!("{s:?}: a root's next link {next:?}"));
        }
        // Walk each list from its front; a closed list has none, so its
        // members are never counted.
        if prev.is_none()
        {
            let mut cur = Some(s);
            while let Some((_, at)) = root(cur)
                && on_lists < slots.len()
            {
                on_lists += 1;
                cur = at.deriv_next.get();
            }
        }
    }
    if on_lists != roots
    {
        failures.push(format!("{roots} roots, {on_lists} on lists with a front"));
    }
    inner
}

/// Occupied and out of the forest.
fn isolated(id: SlotId) -> bool
{
    DERIVATION_LOCK.write_lock();
    // SAFETY: DERIVATION_LOCK held.
    let r = unsafe { resolve_slot(id) }.is_some_and(CapabilitySlot::unlinked);
    DERIVATION_LOCK.write_unlock();
    r
}

/// Whether a run frees slots without taking them out of the forest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode
{
    Sound,
    Corrupt,
}

/// Run one seed: `STEPS` edits, the mix leaning to creation while the forest
/// is small and to removal while it is large. With [`Mode::Corrupt`], some
/// edits corrupt a tree and some go on in the corrupted ones.
fn run(base: CSpaceId, seed: u64, mode: Mode) -> Seen
{
    let mut rng = Rng::new(seed);
    let mut w = World::new(base, mode);
    for step in 0..STEPS
    {
        if mode == Mode::Corrupt
        {
            match rng.below(60)
            {
                0 => w.corrupt(&mut rng),
                1..=20 => w.tainted_edit(&mut rng),
                _ =>
                {}
            }
        }
        // Past 200 capabilities a roll for a derive or an anchored create
        // deletes instead.
        let large = w.live.len() + w.tainted.len() > 200;
        let roll = rng.below(100);
        match roll
        {
            0..=9 => w.create_root(&mut rng),
            10..=34 if !large => w.derive(&mut rng),
            35..=54 if !large => w.create_anchored(&mut rng),
            55..=57 => w.split(&mut rng),
            58..=65 => w.move_one(&mut rng),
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
    while w.draining.is_some()
    {
        w.drain_step(&mut rng);
    }
    while let Some(&(root, _)) = w.unfinished.first()
    {
        w.revoke_call(root, MAX_REVOKE_EDITS);
    }
    w.check();
    w.finish()
}

/// Run every seed from `first_id` on and add up what the runs exercised.
fn run_all(first_id: CSpaceId, mode: Mode) -> Seen
{
    let mut all = Seen::default();
    for (i, &seed) in SEEDS.iter().enumerate()
    {
        let seen = run(first_id + i as CSpaceId * ID_STRIDE, seed, mode);
        all.anchored += seen.anchored;
        all.moves += seen.moves;
        all.splits += seen.splits;
        all.shared_splits += seen.shared_splits;
        all.revoke_batches += seen.revoke_batches;
        all.burials += seen.burials;
        all.awaited += seen.awaited;
        all.drains += seen.drains;
        all.distinct_freed += seen.distinct_freed;
        all.mid_revoke_checks += seen.mid_revoke_checks;
        all.inner_roots += seen.inner_roots;
        all.corruptions += seen.corruptions;
        all.tainted_edits += seen.tainted_edits;
        all.dead_links += seen.dead_links;
    }
    all
}

/// Assert that a run met each named case more than the stated number of times.
fn exercised(cases: &[(&str, usize, usize)])
{
    for (what, seen, floor) in cases
    {
        assert!(seen > floor, "{what}: {seen}, expected more than {floor}");
    }
}

// Defect guarded: an edit of the derivation forest (derive, copy, anchored
// create, split, move, delete, a revoke batch, a drain batch), or an
// interleaving of them, that leaves a link dangling or inconsistent, closes a
// cycle, takes a capability out of the reach of a live ancestor, frees a
// capability outside a revoke's subtree, or loses the object of a capability a
// revoke freed.
#[test]
fn every_seeded_interleaving_of_forest_edits_keeps_the_forest_and_its_reach()
{
    let _alone = unfinished::tests::alone();
    let seen = run_all(ID_BASE, Mode::Sound);
    exercised(&[
        ("anchored creates", seen.anchored, 1000),
        ("moves", seen.moves, 1000),
        ("splits", seen.splits, 100),
        ("splits of a shared object", seen.shared_splits, 100),
        ("revoke batches", seen.revoke_batches, 500),
        ("burials", seen.burials, 500),
        ("revokes that waited for a burial", seen.awaited, 20),
        ("drains", seen.drains, SEEDS.len()),
        (
            "anchored objects freed by a revoke",
            seen.distinct_freed,
            100,
        ),
        ("checks inside a revoke", seen.mid_revoke_checks, 200),
        ("roots between two others", seen.inner_roots, 100),
    ]);
}

// Defect guarded: a dead link through which an edit in the tree it is in
// reaches a capability outside it, once that has taken the dead slot's index,
// or on which a walk does not end.
#[test]
fn a_dead_link_never_reaches_past_the_tree_it_is_in()
{
    let seen = run_all(ID_BASE_CORRUPT, Mode::Corrupt);
    exercised(&[
        ("corruptions", seen.corruptions, 200),
        ("edits in a corrupted tree", seen.tainted_edits, 5000),
        ("dead links a revoke met", seen.dead_links, 100),
    ]);
}

/// Occupy a slot of `cs` holding `object` and return its stamped `SlotId`.
fn occupy_with(cs: *mut CSpace, id: CSpaceId, tag: CapTag, object: Object) -> SlotId
{
    // SAFETY: single-threaded test ownership of the leaked CSpace.
    let idx = unsafe { &*cs }
        .insert_cap(tag, Rights::NONE, 0, object)
        .expect("insert");
    SlotId::current(id, idx)
}

/// `id`'s parent, read under the lock.
fn parent(id: SlotId) -> Option<SlotId>
{
    DERIVATION_LOCK.write_lock();
    // SAFETY: DERIVATION_LOCK held.
    let p = unsafe { parent_of(id) };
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
    let r = occupy_with(s_cs, ID_S, CapTag::Endpoint, object_ptr(1));
    let a = occupy_with(v_cs, ID_V, CapTag::Endpoint, object_ptr(1));
    let o1 = occupy_with(v_cs, ID_V, CapTag::Endpoint, object_ptr(2));
    let o2 = occupy_with(v_cs, ID_V, CapTag::Endpoint, object_ptr(3));
    let c1 = occupy_with(c_cs, ID_C, CapTag::Endpoint, object_ptr(2));
    let c2 = occupy_with(c_cs, ID_C, CapTag::Endpoint, object_ptr(3));
    let c1d = occupy_with(c_cs, ID_C, CapTag::Endpoint, object_ptr(2));
    let late = occupy_with(c_cs, ID_C, CapTag::Endpoint, object_ptr(3));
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
    let mut cursor = 0;
    let mut batches = 0;
    loop
    {
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; the dying CSpace is registered.
        let done = unsafe { drain_batch(v_cs, ID_V, epoch, &mut cursor, 2) };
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
    assert_eq!(parent(c1), Some(r), "the copy of the first object under R");
    assert_eq!(parent(c2), Some(r), "the copy of the second object under R");
    assert_eq!(parent(c1d), Some(c1), "the client's own derivation stays");
    assert_eq!(parent(late), Some(c2), "a derivation made mid-drain stays");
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
        objects.extend(batch.into_iter().map(FreedRef::object));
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
        [2, 2, 3, 3].map(object_ptr),
        "the revoke returns each anchored object"
    );
    // SAFETY: single-threaded test ownership of the leaked CSpace.
    let held = unsafe { (*c_cs).populated_count() };
    assert_eq!(held, 0, "the client holds nothing");
    crate::cap::unregister_cspace(ID_S);
    crate::cap::unregister_cspace(ID_C);
}
