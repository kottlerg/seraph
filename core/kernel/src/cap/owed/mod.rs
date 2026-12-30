// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/owed/mod.rs

//! What a capability that has left the derivation tree still owes, and who waits
//! for it.
//!
//! A slot is freed in a hold of `DERIVATION_LOCK`, and the reference it held is
//! released after it: the release takes other locks, and it can withdraw the
//! mappings and bindings made through the capability, end the receives made
//! through it, and free its object. In between, no revoke finds the capability,
//! so a revoke on another CPU that answers that it has ended would answer for
//! what is still there. Therefore the release is *counted* ([`Releases`]) from
//! the hold that freed the slot on, and that revoke waits for it.
//!
//! Every free goes the same way, whichever path makes it ([`By`]):
//!
//! 1. [`CSpace::free_slot`](super::cspace::CSpace::free_slot) frees the slot into
//!    the hold's [`Batch`], and hands the reference to nobody else.
//! 2. [`Batch::end_hold`] raises the count, if the batch owes what one waits
//!    for, and ends the hold. It returns the [`Owed`], which nothing else makes.
//! 3. [`Owed::settle`] does what is counted, lowers the count, and does the rest.
//!
//! What is counted has a bound that no client sets, and what a client can size
//! comes after it. The states, the paths, what an answer promises and its
//! exceptions are in core/kernel/docs/capability-internals.md § What a Leaving
//! Capability Owes; `model` checks them at every interleaving of the paths.

#[cfg(test)]
use core::cell::Cell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::derivation::DERIVATION_LOCK;
use super::drain::names_device;
use super::freed_ref::{DrainRun, FreedRef};
use super::slot::CapTag;
use super::slot_header::Origin;

#[cfg(test)]
mod model;

/// The edits of a batch that the free of a device capability counts for: its
/// release withdraws every mapping or binding made through it.
pub const DEVICE_EDITS: u32 = 16;

/// The path that frees the slots of a batch, which decides whose work the
/// references are and what is counted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum By
{
    /// A delete, a memory merge of the tail it consumes, or the teardown of a
    /// `CSpace` of a device capability: what a thread made itself it tears down
    /// itself.
    Delete,
    /// A revoke, or the reaper for one. Its caller did not size what it frees, so
    /// each reference is released as a sent capability's. It is always counted,
    /// so that a revoke's answer covers the references too.
    Revoke,
    /// A move. The capability lives on at the destination, so the reference is an
    /// object's last only when another thread freed that one meanwhile, and the
    /// mover does not pay for that: it is a sent one's.
    Move,
    /// A call's message, as [`By::Move`], of capabilities the caller ended the
    /// receives of and the hold barred
    /// ([`bar_receives`](super::transfer::bar_receives)): a receive that
    /// marked one since reads the bar, or the free, and does not wait, so none
    /// is owed its end.
    Call,
}

/// The slots a caller frees in one hold of `DERIVATION_LOCK`: the references they
/// held, which wait in the caller's buffer for the end of the hold
/// ([`Self::end_hold`]), and what is left of the edits it may make.
#[must_use = "the references of a batch are released only through its end_hold"]
pub struct Batch<'a>
{
    freed: &'a mut [Option<FreedRef>],
    /// The entries of `freed` written.
    len: usize,
    edits: u32,
    by: By,
    /// The batch owes what a revoke's answer waits for.
    counted: bool,
}

impl<'a> Batch<'a>
{
    /// An empty batch of at most `freed`'s length of edits.
    #[inline]
    pub fn new(by: By, freed: &'a mut [Option<FreedRef>]) -> Self
    {
        let edits = u32::try_from(freed.len()).unwrap_or(u32::MAX);
        Self {
            freed,
            len: 0,
            edits,
            by,
            counted: matches!(by, By::Revoke),
        }
    }

    /// Whether the batch may free another slot.
    pub fn has_room(&self) -> bool
    {
        self.edits != 0
    }

    /// Take `freed`, the reference of a slot freed in this hold, which held a
    /// capability of type `tag`, with what this path owes for it.
    ///
    /// A device capability's object is torn down with it, which withdraws what
    /// was made through it: that is counted, and what it leaves unreferenced is
    /// not the freeing thread's.
    #[inline]
    pub(super) fn put(&mut self, mut freed: FreedRef, tag: CapTag)
    {
        let device = names_device(tag);
        if self.by == By::Call
        {
            freed = freed.owing_no_end();
        }
        if self.by != By::Delete || device
        {
            freed = freed.as_sent();
        }
        self.counted |= freed.receives().used | device;
        self.edits = self
            .edits
            .saturating_sub(if device { DEVICE_EDITS } else { 1 });
        // A free costs an edit at least and the batch began with one an entry,
        // so an entry is left. Were none, the object would keep the reference:
        // leaked, never freed while referenced.
        if let Some(entry) = self.freed.get_mut(self.len)
        {
            *entry = Some(freed);
            self.len = self.len.saturating_add(1);
        }
    }

    /// End the hold of `DERIVATION_LOCK` the batch was filled in, which the caller
    /// has and gives up. What the batch owes is counted before another CPU can
    /// find its capabilities gone.
    #[inline]
    pub fn end_hold(self) -> Owed<'a>
    {
        let owed = self.close(&RELEASES);
        DERIVATION_LOCK.write_unlock();
        owed
    }

    /// [`Self::end_hold`], counted in `releases` and with the lock kept.
    #[inline]
    fn close(mut self, releases: &'a Releases) -> Owed<'a>
    {
        let len = core::mem::take(&mut self.len);
        let freed = core::mem::take(&mut self.freed);
        Owed {
            // `len` counts entries.
            freed: freed.get_mut(..len).unwrap_or_default(),
            count: self.counted.then(|| releases.begin()),
        }
    }

    /// The references, for a test that settles none of them.
    #[cfg(test)]
    pub fn take(&mut self) -> Vec<FreedRef>
    {
        let len = core::mem::take(&mut self.len);
        self.freed[..len]
            .iter_mut()
            .filter_map(Option::take)
            .collect()
    }
}

#[cfg(debug_assertions)]
impl Drop for Batch<'_>
{
    fn drop(&mut self)
    {
        debug_assert!(
            self.len == 0,
            "cap: a batch of freed slots is dropped unsettled"
        );
    }
}

/// What the capabilities freed in one hold owe, from the end of that hold on
/// ([`Batch::end_hold`]).
#[must_use = "a reference is leaked, and what it owes is not done, until this is settled"]
pub struct Owed<'a>
{
    freed: &'a mut [Option<FreedRef>],
    /// The count of what a revoke's answer waits for, if the batch owes any.
    count: Option<UnderWay<'a>>,
}

/// One act of [`Owed::settle`] for a batch that is counted, in its order.
pub enum Act<'a>
{
    /// End the receives on the endpoint the reference names, so that no call is
    /// given to one of them ([`cut_freed`](crate::ipc::endpoint::cut_freed)). The
    /// caller keeps the reference.
    Cut(FreedRef),
    /// Release the reference of a sent capability, which owes no wake
    /// ([`release_freed`](super::object::release_freed)).
    Release(FreedRef),
    /// Everything a revoke's answer waits for is done: drop the count.
    Settled(UnderWay<'a>),
}

impl<'a> Owed<'a>
{
    /// Do what the freed capabilities owe: one `act` at a time what a counted
    /// batch owes, and then `release` for each reference left. Each is released
    /// once, by either.
    ///
    /// Within the count: the cut of the receives each owes an end, once for a run
    /// of capabilities on one endpoint ([`DrainRun`]), and the release of each
    /// reference of a sent capability, a device capability's among them, whose
    /// work no client can size. After it, with `release`: the wakes of the receivers
    /// whose receives a cut ended, which a reference still owes that has
    /// [`Receives::used`] set, and of which there are as many as the endpoint's
    /// holders made wait, and the release of what the caller made itself, which it
    /// can have made as long as it likes. `release` bounds both: a delete goes on
    /// with them in steps, and every other path makes one batch of wakes and leaves
    /// the rest to the reaper ([`Self::release`]).
    ///
    /// [`Receives::used`]: super::freed_ref::Receives::used
    #[inline]
    pub fn settle(mut self, act: impl FnMut(Act<'a>), mut release: impl FnMut(FreedRef))
    {
        let freed = core::mem::take(&mut self.freed);
        if let Some(count) = self.count.take()
        {
            settle_counted(freed, count, act);
        }
        for &freed in freed.iter().flatten()
        {
            release(freed);
        }
    }

    /// [`Self::settle`] by the kernel, with `release` for the references that no
    /// revoke waits for.
    ///
    /// # Safety
    /// As for [`release_freed`](super::object::release_freed), of each reference of
    /// the batch; `release` does as that does, or goes on with the teardown
    /// itself.
    #[cfg(not(test))]
    #[inline]
    pub unsafe fn release_with(self, release: impl FnMut(FreedRef))
    {
        // SAFETY: the references are the batch's, each held until its release; the
        // rest is the contract.
        let act = unsafe { kernel_acts() };
        self.settle(act, release);
    }

    /// [`Self::release_with`] of [`release_freed`](super::object::release_freed),
    /// with the wakes of one batch of receivers for the whole of the batch, and those
    /// [`release_freed`](super::object::release_freed) adds to it.
    ///
    /// # Safety
    /// As for it.
    #[cfg(not(test))]
    pub unsafe fn release(self)
    {
        let mut wakes = crate::ipc::DRAIN_BATCH_WAITERS;
        let release = |freed| {
            // SAFETY: contract; each reference is released once.
            unsafe { super::object::release_freed(freed, &mut wakes) }
        };
        // SAFETY: as above.
        unsafe { self.release_with(release) };
    }
}

/// The kernel's [`Act`]s.
///
/// # Safety
/// As for [`release_freed`](super::object::release_freed) at each act, of a
/// reference that the caller owns, and gives up with its release.
#[cfg(not(test))]
unsafe fn kernel_acts<'a>() -> impl FnMut(Act<'a>)
{
    |act| match act
    {
        Act::Cut(freed) =>
        {
            // SAFETY: contract.
            unsafe { crate::ipc::endpoint::cut_freed(freed) }
        }
        Act::Release(freed) =>
        {
            // SAFETY: contract; it owes no wake.
            unsafe { super::object::release_freed(freed, &mut 0) }
        }
        Act::Settled(count) => drop(count),
    }
}

/// The counted part of [`Owed::settle`] of the references `freed`. What is left
/// there owes its release, and the wakes when it has
/// [`Receives::used`](super::freed_ref::Receives::used) set.
#[cold]
#[inline(never)]
fn settle_counted<'a>(
    freed: &mut [Option<FreedRef>],
    count: UnderWay<'a>,
    mut act: impl FnMut(Act<'a>),
)
{
    let mut run = DrainRun::default();
    for entry in freed.iter_mut()
    {
        let Some(freed) = entry.take().map(|freed| run.owed(freed))
        else
        {
            continue;
        };
        if freed.receives().used
        {
            act(Act::Cut(freed));
        }
        else if freed.origin() == Origin::Sent
        {
            act(Act::Release(freed));
            continue;
        }
        *entry = Some(freed);
    }
    act(Act::Settled(count));
}

#[cfg(test)]
impl Owed<'_>
{
    /// Settle this, and return how many references there were.
    pub fn references(self) -> usize
    {
        let released = Cell::new(0);
        let count = |_| released.set(released.get() + 1);
        self.settle(
            |act| {
                if let Act::Release(freed) = act
                {
                    count(freed);
                }
            },
            count,
        );
        released.get()
    }
}

#[cfg(debug_assertions)]
impl Drop for Owed<'_>
{
    fn drop(&mut self)
    {
        debug_assert!(
            self.freed.is_empty(),
            "cap: freed references are dropped unsettled"
        );
    }
}

/// The batches of freed references under way, which a revoke's answer, and that
/// of a delete whose capability another path has freed, wait for.
///
/// They are counted in two counts in turn. A release that begins is counted in
/// the count of the present phase, and the phase advances only when the other
/// count is zero, so two advances after an instant every release that was under
/// way at it is over, whatever has begun since.
pub struct Releases
{
    phase: AtomicU64,
    under_way: [AtomicU32; 2],
}

/// The kernel's releases.
pub static RELEASES: Releases = Releases::new();

/// A batch counted as under way, from the hold that freed its slots until this is
/// dropped, when every mapping, binding and receive made through its capabilities
/// has ended.
///
/// Preemption is disabled for as long, so that whoever waits for this waits for
/// work that runs: this is dropped on the CPU that began it.
#[must_use = "a release is counted until this is dropped"]
pub struct UnderWay<'a>(&'a AtomicU32);

impl Drop for UnderWay<'_>
{
    fn drop(&mut self)
    {
        self.0.fetch_sub(1, Ordering::Release);
        #[cfg(not(test))]
        crate::percpu::preempt_enable();
    }
}

/// What [`Releases::wait`] waits for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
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
    /// `DERIVATION_LOCK`.
    fn begin(&self) -> UnderWay<'_>
    {
        #[cfg(not(test))]
        crate::percpu::preempt_disable();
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
            DERIVATION_LOCK.write_lock();
            let over = self.over(others);
            DERIVATION_LOCK.write_unlock();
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
mod tests
{
    use core::cell::RefCell;
    use core::ptr::NonNull;

    use super::*;
    use crate::cap::freed_ref::Receives;
    use crate::cap::object::KernelObjectHeader;

    // Defect guarded: a path whose capability a revoke does not wait for, or one
    // whose release within the count is as long as a client made it.
    #[test]
    fn what_a_free_owes_follows_from_its_path_and_its_capability()
    {
        let used = Receives {
            used: true,
            last: false,
        };
        let object = NonNull::<KernelObjectHeader>::dangling();
        for by in [By::Delete, By::Revoke, By::Move, By::Call]
        {
            for (tag, receives) in [
                (CapTag::Mmio, Receives::default()),
                (CapTag::IoPort, Receives::default()),
                (CapTag::Interrupt, Receives::default()),
                (CapTag::Endpoint, used),
                (CapTag::Endpoint, Receives::default()),
                (CapTag::Thread, Receives::default()),
            ]
            {
                let device = names_device(tag);
                let ends = receives.used && by != By::Call;
                let mut freed = [None; 32];
                let mut batch = Batch::new(by, &mut freed);
                batch.put(FreedRef::new(object, receives, Origin::Own), tag);
                assert_eq!(
                    batch.edits,
                    32 - if device { DEVICE_EDITS } else { 1 },
                    "{by:?} {tag:?}"
                );
                let releases = Releases::new();
                let owed = batch.close(&releases);
                assert_eq!(
                    owed.count.is_some(),
                    device || ends || by == By::Revoke,
                    "{by:?} {tag:?}"
                );
                let counted = Cell::new(owed.count.is_some());
                let acts = RefCell::new(Vec::new());
                let log = |what| acts.borrow_mut().push((what, counted.get()));
                let release = |freed: FreedRef| {
                    let own = freed.origin() == Origin::Own;
                    assert_eq!(own, by == By::Delete && !device, "{by:?} {tag:?}");
                    if freed.receives().used
                    {
                        log("wake");
                    }
                    log("release");
                };
                owed.settle(
                    |act| match act
                    {
                        Act::Cut(_) => log("cut"),
                        Act::Release(freed) => release(freed),
                        Act::Settled(_) => counted.set(false),
                    },
                    release,
                );
                let in_count = device || by == By::Revoke;
                let expected = if ends
                {
                    vec![("cut", true), ("wake", false), ("release", false)]
                }
                else
                {
                    vec![("release", in_count)]
                };
                assert_eq!(acts.into_inner(), expected, "{by:?} {tag:?}");
            }
        }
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
