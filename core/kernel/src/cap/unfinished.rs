// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/unfinished.rs

//! The revokes that have not ended, and what a derive pays towards them.
//!
//! `SYS_CAP_REVOKE` frees one batch and returns, so the holders of what is left
//! can go on deriving while the revoker is away. So that the revoke ends
//! whatever they do, every derive in the system pays first while a revoke is
//! unfinished: [`pay`] takes [`PAID_BURIALS`] capabilities out of such a revoke's
//! tree for the one the derive adds. A derive alone adds a capability below
//! another, so the capabilities that have a parent get fewer with each one, and
//! there are at most as many derives before the revoke has ended as there were
//! such capabilities when it began (core/kernel/docs/capability-internals.md
//! § Unfinished Revokes).
//!
//! ## Burial
//!
//! The deriving thread frees nothing: a free can owe an endpoint the end of its
//! receives, or be an object's last, and that work is not the deriver's. It
//! *buries* the slot: takes it out of the derivation tree, closes it to lookups,
//! and puts it at the end of the [`Grave`], the one list of buried slots, which
//! runs through their derivation links. The slot counts no more on an object that
//! counts the slots that name it, but it keeps its reference and stays taken until
//! a revoke or the reaper *exhumes* it ([`exhume`]): frees it and releases the
//! reference. A delete of its handle does so too, for that slot.
//!
//! A revoke promises that the mappings and bindings made below its capability
//! are gone when it answers that it has ended. So it ends only once every slot
//! buried before its tree was empty has been exhumed, by whichever CPU, and once
//! every release that was under way then is over ([`Releases`]). A delete that
//! finds its capability gone waits for those too, since it promises the same of
//! that capability.
//!
//! ## Which revokes are listed
//!
//! Each `CSpace` has [`UNFINISHED_ROOTS`] entries ([`Unfinished`]) for the
//! capabilities of its own whose revoke has not ended, and the `CSpace`s with an
//! entry whose tree is not empty are linked for [`pay`]. A listed slot says so in
//! its header ([`HeaderWord::listed`](super::slot_header::HeaderWord::listed)), so
//! its free, its move and its burial take the entry off with it.
//!
//! Everything here is read and written under `DERIVATION_LOCK`, but for the end of a
//! release, which only lowers a count.

use core::num::NonZeroU32;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use super::cspace::CSpace;
use super::derivation::{Batch, BatchStatus, first_child, resolve_in, splice_out};
use super::slot::{CapabilitySlot, SlotId, SlotLink};

/// The unfinished revokes of one `CSpace` that derives pay towards. A revoke past
/// them frees its batches as any other, and no derive pays for it.
pub const UNFINISHED_ROOTS: usize = 16;

/// The slots a derive buries for the one it adds. Two is the least with which
/// the capabilities that have a parent get fewer with every derive.
pub const PAID_BURIALS: u32 = 2;

/// The entries with an empty tree a derive takes off before it goes on
/// without having paid. Each cost its revoker a call that freed a whole batch.
const PASSED_ROOTS: u32 = 8;

/// The entry's tree is not empty.
const GROWING: u64 = 0;

/// The unfinished revokes of one `CSpace`.
pub struct Unfinished
{
    /// The slot index of each entry's capability; 0 for a free entry.
    roots: [AtomicU32; UNFINISHED_ROOTS],
    /// For each entry, [`GROWING`], or, once its tree was found empty, the number
    /// of the last burial its revoke waits for.
    awaits: [AtomicU64; UNFINISHED_ROOTS],
    /// The neighbours on the list of `CSpace`s with a growing entry.
    prev: AtomicPtr<CSpace>,
    next: AtomicPtr<CSpace>,
}

/// The first `CSpace` with a growing entry, or null: what every derive reads.
static PAYEES: AtomicPtr<CSpace> = AtomicPtr::new(core::ptr::null_mut());

impl Unfinished
{
    /// No entry.
    pub const fn new() -> Self
    {
        Self {
            roots: [const { AtomicU32::new(0) }; UNFINISHED_ROOTS],
            awaits: [const { AtomicU64::new(GROWING) }; UNFINISHED_ROOTS],
            prev: AtomicPtr::new(core::ptr::null_mut()),
            next: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// The entries, each its slot index and what it awaits.
    fn entries(&self) -> impl Iterator<Item = (&AtomicU32, &AtomicU64)>
    {
        self.roots.iter().zip(&self.awaits)
    }

    /// The entry of slot `index`, or, for 0, a free one.
    fn entry(&self, index: u32) -> Option<(&AtomicU32, &AtomicU64)>
    {
        self.entries()
            .find(|(root, _)| root.load(Ordering::Relaxed) == index)
    }

    /// The slot index of an entry whose tree is not empty.
    fn growing(&self) -> Option<NonZeroU32>
    {
        self.entries()
            .filter(|(_, awaits)| awaits.load(Ordering::Relaxed) == GROWING)
            .find_map(|(root, _)| NonZeroU32::new(root.load(Ordering::Relaxed)))
    }

    /// Whether no entry is taken.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool
    {
        self.roots.iter().all(|r| r.load(Ordering::Relaxed) == 0)
    }

    /// The burial the entry of slot `index` awaits, if it has an entry whose tree
    /// was found empty.
    fn awaited(&self, index: NonZeroU32) -> Option<u64>
    {
        self.entry(index.get())
            .map(|(_, awaits)| awaits.load(Ordering::Relaxed))
            .filter(|&awaits| awaits != GROWING)
    }
}

/// Change the entries of `cs` with `change`, and put it on the list of payees or
/// take it off as they then say.
fn update(cs: &CSpace, change: impl FnOnce(&Unfinished))
{
    let own = cs.unfinished();
    let was_growing = own.growing().is_some();
    change(own);
    let is_growing = own.growing().is_some();
    if is_growing == was_growing
    {
        return;
    }
    let this = core::ptr::from_ref(cs).cast_mut();
    // SAFETY: a `CSpace` on the list is live: its teardown takes every slot out of
    // the forest, and with them its entries, before it is freed.
    let on_list = |at: &AtomicPtr<CSpace>| unsafe { at.load(Ordering::Relaxed).as_ref() };
    if is_growing
    {
        let first = PAYEES.load(Ordering::Relaxed);
        if let Some(first) = on_list(&PAYEES)
        {
            first.unfinished().prev.store(this, Ordering::Relaxed);
        }
        own.next.store(first, Ordering::Relaxed);
        PAYEES.store(this, Ordering::Relaxed);
        return;
    }
    let (prev, next) = (on_list(&own.prev), on_list(&own.next));
    let after = own.next.load(Ordering::Relaxed);
    prev.map_or(&PAYEES, |p| &p.unfinished().next)
        .store(after, Ordering::Relaxed);
    if let Some(next) = next
    {
        next.unfinished()
            .prev
            .store(own.prev.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    own.prev.store(core::ptr::null_mut(), Ordering::Relaxed);
    own.next.store(core::ptr::null_mut(), Ordering::Relaxed);
}

/// List the revoke of `slot`, at `index` of `cs`, as unfinished, or change what its
/// entry awaits. With every entry taken it stays unlisted.
fn list(cs: &CSpace, index: NonZeroU32, slot: &CapabilitySlot, awaits: u64)
{
    let wanted = if slot.word().listed() { index.get() } else { 0 };
    update(cs, |own| {
        if let Some((root, entry)) = own.entry(wanted)
        {
            root.store(index.get(), Ordering::Relaxed);
            entry.store(awaits, Ordering::Relaxed);
            slot.header().list();
        }
    });
}

/// Take the entry of the listed `slot`, at `index` of `cs`, off: its revoke has
/// ended, or its capability is going.
///
/// The caller holds `DERIVATION_LOCK`.
pub fn unlist(cs: &CSpace, index: NonZeroU32, slot: &CapabilitySlot)
{
    if !slot.word().listed()
    {
        return;
    }
    update(cs, |own| {
        if let Some((root, awaits)) = own.entry(index.get())
        {
            root.store(0, Ordering::Relaxed);
            awaits.store(GROWING, Ordering::Relaxed);
        }
    });
    slot.header().unlist();
}

/// The buried slots, oldest first, on one list through their previous and next
/// links, which name nothing at its ends. Each slot holds the number of its
/// burial.
struct Grave
{
    first: SlotLink,
    last: SlotLink,
    /// The burials so far, so the number of the last one: from 1, and in the 63
    /// bits a slot holds never back at a number it had.
    burials: AtomicU64,
}

static GRAVE: Grave = Grave {
    first: SlotLink::none(),
    last: SlotLink::none(),
    burials: AtomicU64::new(GROWING),
};

/// Bury `slot`, the live slot `node` names, in `cs`. Its children take its place in
/// the tree.
///
/// # Safety
/// The caller holds `DERIVATION_LOCK`, and `slot` is occupied and not buried.
unsafe fn bury(node: SlotId, cs: &CSpace, slot: &CapabilitySlot)
{
    unlist(cs, node.index, slot);
    // SAFETY: contract.
    let _ = unsafe { splice_out(node, slot) };
    let number = GRAVE.burials.load(Ordering::Relaxed).wrapping_add(1);
    GRAVE.burials.store(number, Ordering::Relaxed);
    slot.bury(number);
    let last = GRAVE.last.get();
    slot.deriv_prev.set(last);
    // SAFETY: the lock is held; a buried slot is occupied, so it resolves.
    last.and_then(|last| unsafe { resolve_in(last) })
        .map_or(&GRAVE.first, |(_, slot)| &slot.deriv_next)
        .set(Some(node));
    GRAVE.last.set(Some(node));
}

/// Take the buried `slot` off the list. It stays closed and occupied.
///
/// # Safety
/// The caller holds `DERIVATION_LOCK`.
unsafe fn unbury(slot: &CapabilitySlot)
{
    let (prev, next) = (slot.deriv_prev.get(), slot.deriv_next.get());
    // SAFETY: the lock is held; a buried slot is occupied, so it resolves.
    let at = |id: Option<SlotId>| id.and_then(|id| unsafe { resolve_in(id) });
    at(prev)
        .map_or(&GRAVE.first, |(_, slot)| &slot.deriv_next)
        .set(next);
    at(next)
        .map_or(&GRAVE.last, |(_, slot)| &slot.deriv_prev)
        .set(prev);
    slot.deriv_prev.set(None);
    slot.deriv_next.set(None);
}

/// Take `slot`, which is listed or buried, off the unfinished revokes or out of
/// the grave. Returns whether it is still in the derivation tree, as a buried
/// slot is not.
///
/// # Safety
/// As for [`withdraw`].
#[cold]
#[inline(never)]
unsafe fn settle_marks(node: SlotId, cs: &CSpace, slot: &CapabilitySlot) -> bool
{
    if slot.word().closing()
    {
        // SAFETY: contract; under the lock a closed slot is a buried one.
        unsafe { unbury(slot) };
        return false;
    }
    unlist(cs, node.index, slot);
    true
}

/// Take `slot`, the occupied slot `node` names in `cs`, off every list a slot can
/// be on, for its delete or the teardown of its `CSpace`: the derivation tree,
/// its children taking its place, or the grave, and the unfinished revokes.
///
/// # Safety
/// The caller holds `DERIVATION_LOCK`.
#[inline]
pub unsafe fn withdraw(node: SlotId, cs: &CSpace, slot: &CapabilitySlot)
{
    // SAFETY: contract.
    if slot.word().listed_or_closing() && !unsafe { settle_marks(node, cs, slot) }
    {
        return;
    }
    // A child list with a dead end is dropped and logged, and the caller goes on.
    // SAFETY: contract.
    let _ = unsafe { splice_out(node, slot) };
}

/// Pay for the capability a derive is about to add: bury [`PAID_BURIALS`]
/// descendants of an unfinished revoke's capability, if there is any. The
/// derive's own parent can be one of them, so the caller resolves it after this.
///
/// Returns whether the grave was empty and is not any more: the caller then
/// calls [`reaper::ring`](super::reaper::ring) once it has released the lock.
///
/// # Safety
/// The caller holds `DERIVATION_LOCK`.
#[inline]
pub unsafe fn pay() -> bool
{
    if PAYEES.load(Ordering::Relaxed).is_null()
    {
        return false;
    }
    // SAFETY: contract.
    unsafe { pay_listed() }
}

/// [`pay`], with a revoke unfinished.
///
/// # Safety
/// As for [`pay`].
#[cold]
#[inline(never)]
unsafe fn pay_listed() -> bool
{
    let was_empty = GRAVE.first.get().is_none();
    let (mut buried, mut passed) = (0, 0);
    while buried < PAID_BURIALS && passed < PASSED_ROOTS
    {
        // SAFETY: a listed `CSpace` is live (`update`).
        let Some(cs) = (unsafe { PAYEES.load(Ordering::Relaxed).as_ref() })
        else
        {
            break;
        };
        // A payee has a growing entry, whose slot is occupied.
        let Some((index, slot)) = cs
            .unfinished()
            .growing()
            .and_then(|index| Some((index, cs.slot(index.get())?)))
        else
        {
            break;
        };
        let root = SlotId::current(cs.id(), index);
        // SAFETY: the lock is held (contract).
        if let Ok(Some((node, cs, child))) = unsafe { first_child(root, slot) }
        {
            // SAFETY: as above; a slot in the tree is not buried.
            unsafe { bury(node, cs, child) };
            buried = buried.saturating_add(1);
        }
        else
        {
            // Its holders emptied it, or its child list is corrupt, which its
            // revoker's next call reports.
            unlist(cs, index, slot);
            passed = passed.saturating_add(1);
        }
    }
    was_empty && buried != 0
}

/// Free buried slots, oldest first, into `batch` while it has room, up to the
/// burial numbered `until`. Returns whether none buried up to then is left.
///
/// # Safety
/// The caller holds `DERIVATION_LOCK`.
pub unsafe fn exhume(batch: &mut Batch<'_>, until: u64) -> bool
{
    loop
    {
        // SAFETY: the lock is held; a buried slot is occupied, so it resolves.
        let oldest = GRAVE
            .first
            .get()
            .and_then(|id| Some((id, unsafe { resolve_in(id) }?)))
            .filter(|(_, (_, slot))| slot.burial() <= until);
        let Some((id, (cs, slot))) = oldest
        else
        {
            return true;
        };
        if !batch.has_room()
        {
            return false;
        }
        // SAFETY: contract; `slot` is on the list.
        unsafe { unbury(slot) };
        batch.free(cs, id.index, slot);
    }
}

/// Every burial so far, as [`exhume`] takes it.
pub fn all_burials() -> u64
{
    GRAVE.burials.load(Ordering::Relaxed)
}

/// Whether a slot is buried. An advisory read without the lock.
#[cfg_attr(
    test,
    expect(dead_code, reason = "only the reaper's loop, absent on the host, asks")
)]
pub fn any_buried() -> bool
{
    GRAVE.first.get().is_some()
}

/// How a call of a revoke ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Turn
{
    /// What the call freed is the last of it: the revoke has ended once the
    /// releases are over.
    Last,
    /// The call is to be made again.
    More,
    /// It found the tree corrupt, and the revoke cannot tell that it has ended.
    Broken,
}

/// Settle the entry of the revoke of `slot`, at `index` of `cs`, after a batch of
/// it that ended as `status`: list it while its tree is not empty, and once it is,
/// free buried slots into what is left of `batch` until none is left that was
/// buried before.
///
/// # Safety
/// The caller holds `DERIVATION_LOCK` since the batch.
pub unsafe fn settle(
    cs: &CSpace,
    index: NonZeroU32,
    slot: &CapabilitySlot,
    status: BatchStatus,
    batch: &mut Batch<'_>,
) -> Turn
{
    match status
    {
        BatchStatus::Cleared =>
        {}
        BatchStatus::MoreWork =>
        {
            list(cs, index, slot, GROWING);
            return Turn::More;
        }
        BatchStatus::DeadLink =>
        {
            unlist(cs, index, slot);
            return Turn::Broken;
        }
    }
    // What the entry awaits since its tree was first found empty: what others
    // bury from then on is not its concern, so nobody can keep it waiting.
    let until = cs.unfinished().awaited(index).unwrap_or_else(all_burials);
    // SAFETY: contract.
    if unsafe { exhume(batch, until) }
    {
        unlist(cs, index, slot);
        return Turn::Last;
    }
    // Something is buried, so `until` is past `GROWING`.
    list(cs, index, slot, until);
    Turn::More
}

/// The batches of freed references whose release is under way: those of revokes
/// and of the reaper's exhumations, and a device capability's that a delete or the
/// teardown of its `CSpace` freed.
///
/// The reference of a slot is released after the lock's hold that freed it, so
/// a revoke that finds its tree empty waits for the releases then under way:
/// one can be withdrawing a mapping made below its capability. They are
/// counted in two counts in turn. A release that begins is counted in the count
/// of the present phase, and the phase advances only when the other count is
/// zero, so two advances after an instant every release that was under way at it
/// is over, whatever has begun since.
pub struct Releases
{
    phase: AtomicU64,
    under_way: [AtomicU32; 2],
}

/// The kernel's releases.
pub static RELEASES: Releases = Releases::new();

/// A batch counted as under way, from [`Releases::begin`] until it is dropped, when
/// every mapping, binding and receive made through the batch's capabilities has
/// ended.
#[must_use = "a release is counted until this is dropped"]
pub struct UnderWay<'a>(&'a AtomicU32);

/// Release the reference of a freed slot that `_counted` counts, as a sent
/// capability's whatever its origin: the object of a device capability is torn
/// down here, and an unreferenced object whose size its maker chose is the
/// reaper's. That bounds [`Releases::wait`].
///
/// # Safety
/// As for [`super::object::release_freed`].
#[cfg(not(test))]
pub unsafe fn release_counted(_counted: &UnderWay<'_>, freed: super::freed_ref::FreedRef)
{
    // SAFETY: contract.
    unsafe { super::object::release_freed(freed.as_sent()) };
}

/// Release the references of `batch` that `count` counts, as [`release_counted`]
/// does, but for each Receive capability that a receive came through, which
/// owes its endpoint's waiting receives their end: those are ended here
/// ([`cut_freed`](crate::ipc::endpoint::cut_freed)), once for a run of
/// such capabilities on one endpoint, and [`wake_batch`] does the rest, as long
/// as the endpoint's holders made it, once the count is gone.
///
/// # Safety
/// The references are the caller's, which calls [`wake_batch`] with the same
/// batch next. Otherwise as for [`super::object::release_freed`].
#[cfg(not(test))]
pub unsafe fn release_batch(batch: &Batch<'_>, count: &UnderWay<'_>)
{
    let mut run = super::freed_ref::DrainRun::default();
    for freed in batch.freed()
    {
        let freed = run.owed(freed);
        if freed.receives().used
        {
            // SAFETY: the slot's reference keeps the endpoint live; the rest is
            // the contract.
            unsafe { crate::ipc::endpoint::cut_freed(freed) };
        }
        else
        {
            // SAFETY: contract.
            unsafe { release_counted(count, freed) };
        }
    }
}

/// Wake the receivers whose receives [`release_batch`] ended, and release the
/// references it left.
///
/// # Safety
/// `batch` is the one [`release_batch`] had, unchanged, and is not used again;
/// no release is counted for it any more. Otherwise as there.
#[cfg(not(test))]
pub unsafe fn wake_batch(batch: &Batch<'_>)
{
    let mut run = super::freed_ref::DrainRun::default();
    for freed in batch.freed()
    {
        let freed = run.owed(freed);
        if freed.receives().used
        {
            // SAFETY: the slot's reference, still held, keeps the endpoint live;
            // the rest is the contract.
            unsafe { crate::ipc::endpoint::wake_freed(freed) };
            // SAFETY: contract.
            unsafe { super::object::release_freed(freed.as_sent().woken()) };
        }
    }
}

impl Drop for UnderWay<'_>
{
    fn drop(&mut self)
    {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// What [`Releases::wait`] waits for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Others(Option<u64>);

impl Releases
{
    const fn new() -> Self
    {
        Self {
            phase: AtomicU64::new(0),
            under_way: [const { AtomicU32::new(0) }; 2],
        }
    }

    /// The count of phase `phase`.
    fn count(&self, phase: u64) -> &AtomicU32
    {
        let [even, odd] = &self.under_way;
        if phase & 1 == 0 { even } else { odd }
    }

    /// The releases under way now. Under `DERIVATION_LOCK`, before the caller's own
    /// begins.
    pub fn others(&self) -> Others
    {
        let idle = self
            .under_way
            .iter()
            // Acquire: with the end's Release, what an ended release did
            // happens before the answer that it has.
            .all(|count| count.load(Ordering::Acquire) == 0);
        Others((!idle).then(|| self.phase.load(Ordering::Relaxed)))
    }

    /// Count the release of what the caller freed in this hold of
    /// `DERIVATION_LOCK`. The caller stays on its CPU until it ends it, so that a
    /// waiter waits for work that runs.
    pub fn begin(&self) -> UnderWay<'_>
    {
        let count = self.count(self.phase.load(Ordering::Relaxed));
        // One a CPU at most.
        count.fetch_add(1, Ordering::Relaxed);
        UnderWay(count)
    }

    /// Advance the phase if it can be, and return whether every one of `others`
    /// is over. Under `DERIVATION_LOCK`.
    pub fn over(&self, others: Others) -> bool
    {
        let Some(then) = others.0
        else
        {
            return true;
        };
        let now = self.phase.load(Ordering::Relaxed);
        if now.wrapping_sub(then) >= 2
        {
            return true;
        }
        let next = now.wrapping_add(1);
        // Acquire: as in `others`.
        if self.count(next).load(Ordering::Acquire) == 0
        {
            self.phase.store(next, Ordering::Relaxed);
        }
        false
    }

    /// Wait until every one of `others` is over: at most one batch's release on
    /// each other CPU, none of which gives up its CPU.
    ///
    /// The caller holds no lock and has no release under way, and runs where an
    /// interrupt window may open, in which it answers the TLB shootdowns those
    /// releases can wait for.
    #[cfg(not(test))]
    pub fn wait(&self, others: Others)
    {
        if others.0.is_none()
        {
            return;
        }
        loop
        {
            super::DERIVATION_LOCK.write_lock();
            let over = self.over(others);
            super::DERIVATION_LOCK.write_unlock();
            if over
            {
                return;
            }
            super::object::interrupt_window();
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(super) mod tests
{
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::*;
    use crate::cap::derivation::harness::*;
    use crate::cap::derivation::{
        DERIVATION_LOCK, MAX_REVOKE_EDITS, link_child, resolve_slot, revoke_batch,
    };
    use crate::cap::slot::CSpaceId;

    /// The payees and the grave are the kernel's one of each, so the tests that
    /// list or bury run one at a time.
    pub(in crate::cap) fn alone() -> MutexGuard<'static, ()>
    {
        static ONE: Mutex<()> = Mutex::new(());
        ONE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `f` in a hold of the lock.
    fn held<R>(f: impl FnOnce() -> R) -> R
    {
        DERIVATION_LOCK.write_lock();
        let out = f();
        DERIVATION_LOCK.write_unlock();
        out
    }

    /// One call of the revoke of `root`, in `cs`, of `budget` edits: the slots it
    /// freed, and how it ended.
    fn call(cs: *mut CSpace, root: SlotId, budget: usize) -> (usize, Turn)
    {
        // SAFETY: a leaked, registered test CSpace.
        let cs = unsafe { &*cs };
        let mut entries = [None; MAX_REVOKE_EDITS];
        let mut batch = Batch::new(&mut entries[..budget]);
        let turn = held(|| {
            // SAFETY: DERIVATION_LOCK held; root is live.
            let slot = unsafe { resolve_slot(root) }.expect("root");
            // SAFETY: as above.
            let status = unsafe { revoke_batch(root, slot, &mut batch) };
            // SAFETY: as above.
            unsafe { settle(cs, root.index, slot, status, &mut batch) }
        });
        (batch.freed().count(), turn)
    }

    // Defect guarded: a buried slot that its object still counts, so that a receive
    // whose capability was the endpoint's last is told that another is left, and a
    // split of a Memory object that one handle names is refused; and an exhumation
    // that counts the slot off again, or forgets that it was the endpoint's last,
    // whose callers would then wait for ever.
    #[test]
    fn a_burial_takes_its_slot_off_the_objects_count_once()
    {
        use crate::cap::cspace::tests::dummy_object;
        use crate::cap::freed_ref::{FreedRef, Receives};
        use crate::cap::object::{EndpointObject, KernelObjectHeader, MemoryObject, ObjectType};
        use crate::cap::slot::{CapTag, EpRights, MemRights};
        use crate::cap::slot_header::Origin;
        use crate::ipc::endpoint::EndpointState;
        use core::ptr::NonNull;

        const ID: CSpaceId = 3907;
        let _alone = alone();
        let cs = mk_registered_cspace(ID);
        // SAFETY: a leaked, registered test CSpace.
        let space = unsafe { &*cs };
        let state: &EndpointState = Box::leak(Box::new(EndpointState::new()));
        let endpoint = NonNull::from(Box::leak(Box::new(EndpointObject {
            header: KernelObjectHeader::new(ObjectType::Endpoint),
            state: core::ptr::from_ref(state).cast_mut(),
            deferred_next: core::ptr::null_mut(),
        })))
        .cast::<KernelObjectHeader>();
        let memory = dummy_object();
        // SAFETY: a leaked MemoryObject.
        let alone_named = || unsafe { memory.cast::<MemoryObject>().as_ref() }.named_by_one_slot();

        let root = occupy(cs, ID);
        let fill = |tag, rights, object| {
            let index = space.insert_cap(tag, rights, 0, object).expect("insert");
            SlotId::current(ID, index)
        };
        let _kept = fill(CapTag::Memory, MemRights::MAP.erase(), memory);
        let received = fill(CapTag::Endpoint, EpRights::RECEIVE.erase(), endpoint);
        let shared = fill(CapTag::Memory, MemRights::MAP.erase(), memory);
        for child in [received, shared, occupy(cs, ID)]
        {
            // SAFETY: DERIVATION_LOCK held; both slots are live.
            assert!(held(|| unsafe { link_child(root, child) }));
        }
        assert_eq!(
            call(cs, root, 1),
            (1, Turn::More),
            "the last linked is freed"
        );
        assert!(state.has_receiver() && !alone_named());

        // SAFETY: DERIVATION_LOCK held.
        assert!(held(|| unsafe { pay() }));
        assert!(!open(received) && !open(shared), "both are buried");
        assert!(!state.has_receiver(), "no receiver is left at the burial");
        assert!(alone_named(), "one handle names the Memory object");

        let mut entries = [None; MAX_REVOKE_EDITS];
        let mut batch = Batch::new(&mut entries);
        // SAFETY: DERIVATION_LOCK held.
        assert!(held(|| unsafe { exhume(&mut batch, all_burials()) }));
        let last = Receives {
            used: false,
            last: true,
        };
        let freed: Vec<FreedRef> = batch.freed().collect();
        let released = |object, receives| FreedRef::new(object, receives, Origin::Own);
        assert_eq!(freed.len(), 2);
        assert!(freed.contains(&released(endpoint, last)));
        assert!(freed.contains(&released(memory, Receives::default())));
        assert_eq!(state.receivers.load(Ordering::Relaxed), 0);
        assert!(alone_named(), "the exhumation counts nothing off");
        assert_eq!(call(cs, root, 1), (0, Turn::Last));
        crate::cap::unregister_cspace(ID);
    }

    /// Derive from `parent` into `cs` as the syscall does: pay, then link while
    /// the parent is still there.
    fn derive(cs: *mut CSpace, id: CSpaceId, parent: SlotId) -> Option<SlotId>
    {
        held(|| {
            // SAFETY: DERIVATION_LOCK held.
            let _ = unsafe { pay() };
            // SAFETY: as above.
            let open = unsafe { resolve_slot(parent) }.is_some_and(|s| !s.word().closing());
            open.then(|| {
                let child = occupy(cs, id);
                // SAFETY: as above; both slots are live.
                assert!(unsafe { link_child(parent, child) });
                child
            })
        })
    }

    /// Whether a handle can still name slot `id`.
    fn open(id: SlotId) -> bool
    {
        // SAFETY: DERIVATION_LOCK held.
        held(|| unsafe { resolve_slot(id) }.is_some_and(|s| !s.word().closing()))
    }

    /// Whether the revoke of the capability at `index` of `cs` is one derives pay
    /// towards.
    fn is_payee(cs: *mut CSpace, index: NonZeroU32) -> bool
    {
        // SAFETY: a leaked, registered test CSpace.
        let own = unsafe { (*cs).unfinished() };
        own.entry(index.get())
            .is_some_and(|(_, awaits)| awaits.load(Ordering::Relaxed) == GROWING)
    }

    // Defect guarded: a holder that keeps a revoke from ending by deriving more
    // between two of its calls than a call frees, whether from what it holds or
    // from capabilities of its own, with revokes of its own listed ahead of it.
    // However it mixes them, its derives while the revoke is a payee are no more
    // than the capabilities that had a parent when the revoke was listed.
    #[test]
    fn a_revoke_ends_whatever_its_holders_do_between_its_calls()
    {
        const ID: CSpaceId = 3901;
        const ID_OWN: CSpaceId = 3902;
        const BELOW: usize = 300;
        let _alone = alone();
        let cs = mk_registered_cspace(ID);
        let own = mk_registered_cspace(ID_OWN);
        for seed in [1u64, 77, 0x5eed]
        {
            let mut state = seed;
            let mut below = |n: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (state >> 33) as usize % n
            };
            let root = occupy(cs, ID);
            let mut below_root = vec![derive(own, ID_OWN, root).expect("a derive")];
            while below_root.len() < BELOW
            {
                let from = below_root[below(below_root.len())];
                below_root.push(derive(own, ID_OWN, from).expect("a derive"));
            }
            assert_eq!(call(cs, root, 8), (8, Turn::More));
            let had_a_parent = BELOW - 8;
            let mut mine = below_root;
            let mut roots = Vec::new();
            let mut derives = 0;
            let mut calls = 0;
            while is_payee(cs, root.index)
            {
                for _ in 0..below(60)
                {
                    let roll = below(10);
                    if roll == 0
                    {
                        let new = occupy(own, ID_OWN);
                        roots.push(new);
                        mine.push(new);
                    }
                    else if roll < 3 && !roots.is_empty()
                    {
                        let _ = call(own, roots[below(roots.len())], 1);
                    }
                    else
                    {
                        mine.retain(|&s| open(s));
                        if mine.is_empty()
                        {
                            continue;
                        }
                        // Mostly the newest: away from what the next call frees.
                        let from = mine[mine.len() - 1 - below(mine.len().min(8))];
                        let new = derive(own, ID_OWN, from);
                        mine.extend(new);
                        derives += usize::from(new.is_some() && is_payee(cs, root.index));
                    }
                }
                calls += 1;
                assert!(calls < 1000, "the revoke does not end");
                let _ = call(cs, root, 1);
            }
            assert!(
                derives <= had_a_parent,
                "{derives} derives against {had_a_parent} capabilities"
            );
            assert!(derives > 20, "the holder derived meanwhile: {derives}");
            // What was buried before is freed, however much is buried from now on.
            let until = all_burials();
            while call(cs, root, 1).1 == Turn::More
            {}
            let oldest = held(|| {
                GRAVE.first.get().map(|id| {
                    // SAFETY: DERIVATION_LOCK held.
                    unsafe { resolve_slot(id) }.expect("buried").burial()
                })
            });
            assert!(oldest.is_none_or(|number| number > until));
            for r in roots
            {
                while call(own, r, MAX_REVOKE_EDITS).1 == Turn::More
                {}
            }
        }
        assert!(
            PAYEES.load(Ordering::Relaxed).is_null(),
            "no revoke is left"
        );
        assert!(GRAVE.first.get().is_none() && GRAVE.last.get().is_none());
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        assert!(unsafe { &*cs }.unfinished().is_empty());
        crate::cap::unregister_cspace(ID);
        crate::cap::unregister_cspace(ID_OWN);
    }

    // Defect guarded: an entry left behind by a listed capability that is freed,
    // which a derive would follow to whatever takes its slot, and a revoke past
    // the entries of its `CSpace` that does not end.
    #[test]
    fn an_entry_goes_with_its_capability_and_a_revoke_past_them_ends()
    {
        const ID: CSpaceId = 3903;
        let _alone = alone();
        let cs = mk_registered_cspace(ID);
        let roots: Vec<SlotId> = (0..=UNFINISHED_ROOTS).map(|_| occupy(cs, ID)).collect();
        for &root in &roots
        {
            let kids: Vec<_> = (0..3).map(|_| derive(cs, ID, root)).collect();
            assert!(kids.iter().all(Option::is_some), "nothing is listed yet");
        }
        for &root in &roots
        {
            assert_eq!(call(cs, root, 1), (1, Turn::More));
        }
        let past = roots[UNFINISHED_ROOTS];
        // SAFETY: a leaked, registered test CSpace.
        let space = unsafe { &*cs };
        let listed = |id: SlotId| space.slot(id.index.get()).expect("slot").word().listed();
        assert!(roots[..UNFINISHED_ROOTS].iter().all(|&r| listed(r)));
        assert!(!listed(past), "no entry was free");
        assert_eq!(call(cs, past, 1), (1, Turn::More));
        assert_eq!(call(cs, past, 1), (1, Turn::Last), "it ends without one");

        for &root in &roots[..UNFINISHED_ROOTS]
        {
            held(|| {
                // SAFETY: DERIVATION_LOCK held; root is live.
                assert!(unsafe { splice(root) });
                let _ = space.free_slot(root.index.get());
            });
        }
        assert!(space.unfinished().is_empty());
        assert!(PAYEES.load(Ordering::Relaxed).is_null());
        crate::cap::unregister_cspace(ID);
    }

    // Defect guarded: a payee list that loses a `CSpace`, or keeps one whose
    // teardown took its last entry.
    #[test]
    fn a_capability_space_leaves_the_payees_with_its_last_entry()
    {
        const IDS: [CSpaceId; 3] = [3904, 3905, 3906];
        for gone in 0..IDS.len()
        {
            let _alone = alone();
            let spaces = IDS.map(|id| (id, mk_registered_cspace(id)));
            let roots = spaces.map(|(id, cs)| {
                let root = occupy(cs, id);
                for _ in 0..4
                {
                    assert!(derive_unpaid(cs, id, root));
                }
                assert_eq!(call(cs, root, 1), (1, Turn::More));
                root
            });
            let (_, dying) = spaces[gone];
            held(|| {
                // SAFETY: a leaked, registered test CSpace.
                let cs = unsafe { &*dying };
                // SAFETY: DERIVATION_LOCK held.
                let slot = unsafe { resolve_slot(roots[gone]) }.expect("root");
                // SAFETY: as above; the root is live.
                unsafe { withdraw(roots[gone], cs, slot) };
            });
            let mut payees = Vec::new();
            let mut at = PAYEES.load(Ordering::Relaxed);
            // SAFETY: a listed CSpace is a leaked test one.
            while let Some(cs) = unsafe { at.as_ref() }
            {
                payees.push(cs.id());
                at = cs.unfinished().next.load(Ordering::Relaxed);
            }
            let mut left: Vec<CSpaceId> = IDS.into();
            left.remove(gone);
            left.reverse();
            assert_eq!(payees, left, "the last listed is first");
            for (i, (id, cs)) in spaces.into_iter().enumerate()
            {
                while i != gone && call(cs, roots[i], MAX_REVOKE_EDITS).1 == Turn::More
                {}
                crate::cap::unregister_cspace(id);
            }
            assert!(PAYEES.load(Ordering::Relaxed).is_null());
        }
    }

    /// Link a new capability of `cs` below `parent`, whatever is unfinished.
    fn derive_unpaid(cs: *mut CSpace, id: CSpaceId, parent: SlotId) -> bool
    {
        let child = occupy(cs, id);
        // SAFETY: DERIVATION_LOCK held; both slots are live.
        held(|| unsafe { link_child(parent, child) })
    }

    // Defect guarded: a wait that ends with a release still under way that had
    // begun before it, or one that releases begun since can keep from ending.
    #[test]
    fn a_wait_is_over_with_the_releases_that_were_under_way()
    {
        let releases = Releases::new();
        assert!(releases.over(releases.others()), "nothing is under way");
        // In either phase, with a release begun in each of the two counts.
        for _ in 0..3
        {
            let first = releases.begin();
            let probe = releases.others();
            assert!(!releases.over(probe), "the phase advances");
            let second = releases.begin();
            let waits = releases.others();
            for _ in 0..4
            {
                assert!(!releases.over(waits), "both are under way");
            }
            drop(first);
            let mut later = Vec::new();
            for _ in 0..4
            {
                later.push(releases.begin());
                assert!(!releases.over(waits), "one is under way");
            }
            drop(second);
            drop(later);
            let mut asked = 0;
            while !releases.over(waits)
            {
                // Another begins before the last has ended.
                let _next = releases.begin();
                asked += 1;
                assert!(asked < 4, "later releases keep it waiting");
            }
        }
        assert!(releases.over(releases.others()));
    }
}
