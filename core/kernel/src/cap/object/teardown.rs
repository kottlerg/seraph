// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/object/teardown.rs

//! The kernel's side of `kernel_teardown`: the steps of a teardown
//! ([`Kernel`]), the one function that polls it ([`poll_step`]), and where its
//! state lies while it runs.
//!
//! A teardown is a future that pauses after each step. It runs in one of three
//! places:
//!
//! - On the stack of a thread that runs it to its end ([`in_place`]): the
//!   reaper's, for whatever it is handed, and that of a thread whose create
//!   failed.
//! - In the dying object's own page ([`Host`]), for a `CSpace` or an address
//!   space that a delete or a failed create tears down.
//! - Without the future, for everything else that a delete tears down
//!   ([`Rest`]): the place of the teardown and the objects it left unreferenced
//!   are all it needs, and they fit in the TCB of the thread that deletes.
//!
//! A delete gives up its CPU between two steps of either of the last two, and
//! whoever comes first goes on ([`crate::cap::hosted`]).
//!
//! A step holds no lock when it returns, and only a step touches the kernel, so
//! nothing is held across a pause. The page a hosted teardown lies in goes back
//! last, by [`step`], once the future is over and dropped.
//!
//! Design: [capability-internals.md](../../../docs/capability-internals.md)
//! § Teardown.

use core::cell::UnsafeCell;
use core::future::Future;
use core::marker::PhantomPinned;
use core::mem::MaybeUninit;
use core::pin::{Pin, pin};
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use core::task::{Context, Poll, Waker};

use kernel_teardown::{Kind, Object, Objects, Page, Place, Released, Step, Steps, Stopped};

use super::{
    ARENA_BATCH_PAGES, AddressSpaceObject, ArenaPage, CSpaceKernelObject, CascadeStack,
    DonationRecord, EndpointObject, HolesCell, KernelObjectHeader, LastRef, MemoryObject,
    ObjectType, PagePool, RECORDS_PER_PAGE, RELEASE_BATCH_LEAVES, RecordPage, ancestor_group,
    block_page, donation_key, free_object, interrupt_window, log_self_teardown, pool_lock,
    pool_unlock, references_in, release_observer_batch, release_source_waiters, retype_place,
    source_bytes,
};
use crate::cap::PAGE_BYTES;
use crate::cap::cspace::{CSpace, L2_SIZE};
use crate::cap::drain::DeviceScan;
use crate::cap::freed_ref::{FreedRef, Receives};
use crate::cap::hosted::{Entry, LIST, Node, OwedDelete, Reclaimed, Rest, Taken};
use crate::cap::retype::{
    CLEAR_BATCH_PAGES, FreePlace, clear_freed, retype_free, retype_free_runs,
};
use crate::cap::slot_header::Origin;
use crate::mm::paging::{phys_to_virt, virt_to_phys};
use crate::sched::thread::{DeathObserver, ThreadControlBlock};

/// Cuts of a donation's span around the pages it keeps
/// ([`crate::cap::arena::cut`]) that a step passes: each costs a read of a kept
/// page, and one more insertion in the Memory object's page free list, in one
/// hold of its allocator lock, or the start of a clear.
const RUN_BATCH_CUTS: usize = 128;

/// The place of a walk over the donations of a group and their kept pages.
#[derive(Clone, Copy)]
struct RunWalk
{
    /// The donation the walk is on.
    record: usize,
    /// Whether the fields below are that donation's.
    open: bool,
    /// Where its span goes on.
    at: u64,
    /// Its first kept page not passed.
    page: *mut ArenaPage,
}

impl RunWalk
{
    const START: Self = Self {
        record: 0,
        open: false,
        at: 0,
        page: core::ptr::null_mut(),
    };

    /// Go on to the next donation.
    fn close(&mut self)
    {
        // Below the group's length.
        self.record = self.record.saturating_add(1);
        self.open = false;
    }
}

/// Which records [`Donations`] has not taken yet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordsLeft
{
    /// Every one of the owner's.
    All,
    /// Those of the record page at this physical address and older, then the
    /// inline ones; 0 when no page is left.
    Pages(u64),
    /// None: the owner's own donation is taken, and with it the owner may be
    /// gone.
    None,
}

/// The donations of a dying owner, taken group by group, in an order that keeps
/// each record readable until it is used: the spilled records newest page first,
/// a page's other records before its record 0, whose donation holds the page;
/// then the inline ones, record 0, the create-time slab that holds the owner,
/// last.
struct Donations
{
    left: RecordsLeft,
    /// The records of the page, or of the inline set, that are in no group yet,
    /// but for its record 0; sorted.
    rest: NonNull<[DonationRecord]>,
    /// A copy of that page's or set's record 0, since its return frees the
    /// original.
    own: DonationRecord,
    /// Whether `own` is still to be taken.
    own_due: bool,
    /// The group taken last; the record `own` when `None`.
    group: Option<NonNull<[DonationRecord]>>,
    /// Whether that group is the slab whose first page holds this state.
    hosts: bool,
    walk: RunWalk,
    /// The rest of the run being cleared.
    span: (u64, u64),
    /// Where the last batch of runs left the Memory object's page free list.
    place: FreePlace,
}

impl Donations
{
    const fn new() -> Self
    {
        Self {
            left: RecordsLeft::All,
            rest: NonNull::slice_from_raw_parts(NonNull::dangling(), 0),
            own: DonationRecord::VACANT,
            own_due: false,
            group: None,
            hosts: false,
            walk: RunWalk::START,
            span: (0, 0),
            place: FreePlace::new(),
        }
    }

    /// Take the next group of `pool`'s donations; `false` when none is left.
    ///
    /// # Safety
    /// `pool` is the pool of an owner under teardown, which nothing else
    /// reaches, and is live until the group with its slab is returned.
    unsafe fn next(&mut self, pool: *const PagePool) -> bool
    {
        loop
        {
            // SAFETY: records of a page or of the inline set whose record 0 is
            // not returned yet, or none; this walk's alone.
            let rest = unsafe { self.rest.as_ref() };
            let taken = ancestor_group(rest, donation_key);
            if taken != 0
            {
                let start = self.rest.cast::<DonationRecord>();
                self.group = Some(NonNull::slice_from_raw_parts(start, taken));
                // SAFETY: `taken` is at most the slice's length.
                let after = unsafe { start.add(taken) };
                self.rest =
                    NonNull::slice_from_raw_parts(after, self.rest.len().saturating_sub(taken));
                return true;
            }
            if core::mem::take(&mut self.own_due)
            {
                self.group = None;
                return true;
            }
            match self.left
            {
                RecordsLeft::All =>
                {
                    // SAFETY: contract.
                    let head = unsafe { &(*pool).record_head_phys };
                    self.left = RecordsLeft::Pages(head.load(Ordering::Acquire));
                }
                RecordsLeft::Pages(0) =>
                {
                    // SAFETY: contract.
                    let inline = unsafe { &(*pool).inline };
                    let used = inline
                        .iter()
                        .take_while(|record| record.is_populated())
                        .count();
                    self.left = RecordsLeft::None;
                    // An `InlineRecord` is a `DonationRecord` of atomics
                    // (asserted beside it), and the dying pool's are this walk's
                    // alone.
                    let records = core::ptr::from_ref(inline).cast_mut();
                    self.open(records.cast::<DonationRecord>(), used);
                }
                RecordsLeft::Pages(phys) =>
                {
                    let page = phys_to_virt(phys) as *mut RecordPage;
                    // SAFETY: a record page of the pool is live until its record
                    // 0 is returned, after every read of it.
                    self.left = RecordsLeft::Pages(unsafe { (*page).next_phys });
                    // SAFETY: as above.
                    let used = unsafe { (*page).used };
                    debug_assert!((1..=RECORDS_PER_PAGE).contains(&used));
                    // SAFETY: as above.
                    let records = unsafe { &raw mut (*page).records };
                    // The page is trusted kernel state and a corrupt record is
                    // not survivable; the clamp only keeps the access inside it.
                    self.open(records.cast::<DonationRecord>(), used.min(RECORDS_PER_PAGE));
                }
                RecordsLeft::None =>
                {
                    self.left = RecordsLeft::All;
                    return false;
                }
            }
        }
    }

    /// Begin the `used` records at `records`: copy record 0, and sort the
    /// others.
    fn open(&mut self, records: *mut DonationRecord, used: usize)
    {
        let Some(records) = NonNull::new(records)
        else
        {
            return;
        };
        // SAFETY: `next` passes the records of a live page or of the inline set,
        // `used` of them populated, which are this walk's alone.
        let records = unsafe { NonNull::slice_from_raw_parts(records, used).as_mut() };
        if let Some((own, others)) = records.split_first_mut()
        {
            self.own = *own;
            self.own_due = true;
            others.sort_unstable_by_key(donation_key);
            self.rest = NonNull::from(others);
        }
    }

    /// The records of the group taken last.
    fn group(&mut self) -> &mut [DonationRecord]
    {
        match self.group
        {
            Some(mut group) =>
            {
                // SAFETY: records of a page or of the inline set whose record 0
                // is not returned yet; this walk's alone.
                unsafe { group.as_mut() }
            }
            None => core::slice::from_mut(&mut self.own),
        }
    }

    /// The Memory object the group goes back to.
    fn memory(&mut self) -> &'static MemoryObject
    {
        let Some(first) = self.group().first()
        else
        {
            crate::fatal("teardown: a group without a donation");
        };
        // SAFETY: the group's references keep its Memory object live until
        // `release`, which ends the group; no caller keeps the reference.
        unsafe { &*first.ancestor.cast::<MemoryObject>() }
    }

    /// The next cut of the group's spans around the pages they keep, from
    /// `walk` on: a run to give back, empty when the walk is on a kept page;
    /// `None` once every donation is passed.
    ///
    /// The run starts a page later in the slab that holds this state.
    fn next_run(&mut self) -> Option<(u64, u64)>
    {
        let base = self.memory().base;
        let hosts = self.hosts;
        let mut walk = self.walk;
        let run = loop
        {
            let Some(record) = self.group().get(walk.record)
            else
            {
                break None;
            };
            let end = block_page(record.base_offset, record.page_count);
            if !walk.open
            {
                walk.open = true;
                walk.at = block_page(record.base_offset, u64::from(hosts));
                walk.page = record.holes;
            }
            if walk.at >= end
            {
                walk.close();
                continue;
            }
            // SAFETY: a page of the donation's list, held by the teardown.
            let hole = unsafe { walk.page.as_ref() }.map(|page| {
                walk.page = page.next.load(Ordering::Relaxed);
                offset_in(base, core::ptr::from_ref(page).cast_mut())
            });
            let cut = crate::cap::arena::cut(walk.at, end, hole);
            let run = (walk.at, cut.to);
            walk.at = cut.next;
            break Some(run);
        };
        self.walk = if run.is_some() { walk } else { RunWalk::START };
        run
    }

    /// As [`Steps::lease_kept`].
    fn lease(&mut self) -> Step
    {
        let memory = self.memory();
        let ancestor = NonNull::from(&memory.header);
        let mut walk = self.walk;
        let mut left = ARENA_BATCH_PAGES;
        while let Some(record) = self.group().get(walk.record)
        {
            if !walk.open
            {
                walk.open = true;
                walk.page = record.holes;
            }
            // SAFETY: a page of the donation's list, held by the teardown.
            while let Some(page) = unsafe { walk.page.as_ref() }
            {
                if left == 0
                {
                    self.walk = walk;
                    return Step::More;
                }
                left = left.saturating_sub(1);
                walk.page = page.next.load(Ordering::Relaxed);
                // Taken while the donation's reference still holds the object.
                memory.header.inc_ref();
                page.header
                    .ancestor
                    .store(ancestor.as_ptr(), Ordering::Release);
            }
            walk.close();
        }
        self.walk = RunWalk::START;
        Step::Done
    }

    /// As [`Steps::clear_donations`].
    fn clear(&mut self) -> Step
    {
        let memory = self.memory();
        let mut bytes = (CLEAR_BATCH_PAGES as u64).saturating_mul(PAGE_BYTES);
        let mut cuts = RUN_BATCH_CUTS;
        loop
        {
            let (from, to) = self.span;
            if from < to
            {
                let part = bytes.min(to.saturating_sub(from));
                if part == 0
                {
                    return Step::More;
                }
                // SAFETY: part of a run of the group: page-class memory of the
                // dead owner that no kept page covers and nothing uses.
                unsafe { clear_freed(memory, from, part) };
                bytes = bytes.saturating_sub(part);
                self.span.0 = from.saturating_add(part);
                continue;
            }
            if cuts == 0
            {
                return Step::More;
            }
            cuts = cuts.saturating_sub(1);
            let Some(run) = self.next_run()
            else
            {
                return Step::Done;
            };
            self.span = run;
        }
    }

    /// As [`Steps::free_donations`].
    fn free(&mut self) -> Step
    {
        let memory = self.memory();
        let mut place = self.place;
        let mut step = Step::More;
        // SAFETY: the runs are the parts of the donations' page-class retypes
        // that no kept page covers, cleared, in ascending order within and across
        // the calls (the records are sorted by offset and their spans disjoint);
        // the dead owner uses none of them, and no lock is held.
        unsafe {
            retype_free_runs(memory, &mut place, |free_run| {
                for _ in 0..RUN_BATCH_CUTS
                {
                    let Some((from, to)) = self.next_run()
                    else
                    {
                        step = Step::Done;
                        break;
                    };
                    if from < to
                    {
                        free_run(from, to.saturating_sub(from));
                    }
                }
            });
        }
        self.place = if step == Step::Done
        {
            FreePlace::new()
        }
        else
        {
            place
        };
        step
    }
}

/// The offset of the page `page` in the region of the Memory object at physical
/// address `base`, which holds it.
fn offset_in(base: u64, page: *mut ArenaPage) -> u64
{
    virt_to_phys(page as u64).wrapping_sub(base)
}

/// The page a hosted teardown leaves to its driver: the first of the create-time
/// slab, which holds the object and the teardown's state.
#[derive(Clone, Copy)]
pub(super) struct LastPage
{
    /// The slab's Memory object, whose reference is not released yet.
    memory: NonNull<KernelObjectHeader>,
    offset: u64,
}

/// The kernel's steps ([`Steps`]) and the places of the walks they make, one
/// teardown's.
pub(super) struct Kernel
{
    stack: CascadeStack,
    /// The object whose first page holds this state.
    host: Option<NonNull<KernelObjectHeader>>,
    last_page: Option<LastPage>,
    /// The stop of the bound threads; its registry walk serves the walk that
    /// frees their port-binding tables too. A thread's removal from the registry
    /// reaches it by address.
    stop: UnsafeCell<crate::sched::StopWalk>,
    /// The `CSpace` whose slots are being released, once its wrapper no longer
    /// names it.
    cspace: *mut CSpace,
    /// The place of the walk under way of a space whose place is one number: a slot
    /// index or a user address.
    at: u64,
    /// The first arena page not parted, while `parting`.
    page: *mut ArenaPage,
    parting: bool,
    /// Every arena page kept, linked through [`ArenaPage::kept_next`].
    kept: *mut ArenaPage,
    /// The death observers taken from an address space and not yet released.
    observers: *mut DeathObserver,
    donations: Donations,
    /// `stop` is reached by address.
    _pinned: PhantomPinned,
}

/// The header `object` names.
fn header_of(object: Object) -> NonNull<KernelObjectHeader>
{
    object.0.cast()
}

fn object_of(header: NonNull<KernelObjectHeader>) -> Object
{
    Object(header.cast())
}

/// The arena page `page` names, or null.
fn arena_page(page: Option<Page>) -> *mut ArenaPage
{
    page.map_or(core::ptr::null_mut(), |page| page.0.as_ptr().cast())
}

fn page_of(page: *mut ArenaPage) -> Option<Page>
{
    NonNull::new(page).map(|page| Page(page.cast()))
}

/// How the object at `header` is torn down.
///
/// Only an endpoint can still be referenced: one that was handed over with a
/// reference, whose waiters or ended receivers are owed their release first.
///
/// # Safety
/// The object is the caller's to tear down, or comes with a reference that is the
/// caller's, so it is live; it is on no queue and no [`CascadeStack`].
unsafe fn kind_of(header: NonNull<KernelObjectHeader>) -> Kind
{
    // SAFETY: live (contract).
    let object = unsafe { header.as_ref() };
    match object.obj_type
    {
        ObjectType::CSpaceObj =>
        {
            // SAFETY: the header starts a CSpaceKernelObject.
            if unsafe { (*Kernel::cspace_object(object_of(header))).cspace }.is_null()
            {
                Kind::ReleasedCSpace
            }
            else
            {
                Kind::CSpace
            }
        }
        ObjectType::AddressSpace => Kind::AddressSpace,
        ObjectType::Thread => Kind::Thread,
        ObjectType::Notification | ObjectType::EventQueue | ObjectType::WaitSet => Kind::Waited,
        ObjectType::Endpoint =>
        {
            if references_in(object.ref_count.load(Ordering::Relaxed)) == 0
            {
                return Kind::Plain;
            }
            // SAFETY: the header starts an EndpointObject, live as said.
            let state = unsafe { (*header.as_ptr().cast::<EndpointObject>()).state };
            // SAFETY: the state lives as long as its object.
            let state = unsafe { &*state };
            if state.has_receiver()
            {
                Kind::Ended
            }
            else
            {
                Kind::Unreceived
            }
        }
        ObjectType::Memory
        | ObjectType::Mmio
        | ObjectType::Interrupt
        | ObjectType::IoPort
        | ObjectType::SchedControl
        | ObjectType::SbiControl
        | ObjectType::EntropyControl
        | ObjectType::KernelLog
        | ObjectType::PmuControl
        | ObjectType::ArenaPage => Kind::Plain,
    }
}

/// [`Step::More`] when `.0`.
struct More(bool);

impl From<More> for Step
{
    fn from(more: More) -> Self
    {
        if more.0 { Self::More } else { Self::Done }
    }
}

impl Kernel
{
    fn new(host: Option<NonNull<KernelObjectHeader>>) -> Self
    {
        Self {
            stack: CascadeStack::new(),
            host,
            last_page: None,
            stop: UnsafeCell::new(crate::sched::StopWalk::new()),
            cspace: core::ptr::null_mut(),
            at: 0,
            page: core::ptr::null_mut(),
            parting: false,
            kept: core::ptr::null_mut(),
            observers: core::ptr::null_mut(),
            donations: Donations::new(),
            _pinned: PhantomPinned,
        }
    }

    /// The wrapper of the dying `CSpace` `object`.
    fn cspace_object(object: Object) -> *mut CSpaceKernelObject
    {
        object.0.as_ptr().cast()
    }

    fn aspace_object(object: Object) -> *mut AddressSpaceObject
    {
        object.0.as_ptr().cast()
    }

    /// Release one reference on `object` that this teardown owns, queueing the
    /// object when it was the last.
    ///
    /// # Safety
    /// The reference is the caller's to give up.
    unsafe fn release(&mut self, object: NonNull<KernelObjectHeader>)
    {
        // SAFETY: contract.
        if unsafe { LastRef::release(object) }.is_some()
        {
            // SAFETY: the reference was the object's last, so no slot, pin or
            // kernel owner names it and it is on no stack; a `CSpace` wrapper
            // stays reachable only through its arena pages' `owner`, which
            // `CascadeStack::push` allows.
            unsafe { self.stack.push(object) };
        }
    }

    /// Release the slot `index` of the `CSpace` whose slots are being released.
    /// Returns the endpoint whose waiters are owed their release first, its
    /// reference still held, when the slot held its last capability that could
    /// receive.
    fn release_slot(&mut self, slot: &crate::cap::slot::CapabilitySlot) -> Option<Object>
    {
        let word = slot.word();
        let object = slot.object()?;
        // The slot stops naming its object here, as a freed slot does in
        // `CSpace::free_slot`.
        // SAFETY: read above; the teardown releases each slot once, and nothing
        // else reaches a slot of this `CSpace` any more.
        let last = unsafe { slot.uncount(word, object) };
        if last
        {
            if word.origin() == Origin::Own
            {
                return Some(object_of(object));
            }
            // The waiters of a sent endpoint are its sender's to choose: the
            // reaper releases them. No other receive waits that came through this
            // `CSpace`: its bound threads are stopped.
            let receives = Receives { used: false, last };
            // SAFETY: the slot's reference is still held; no lock is.
            if unsafe {
                crate::ipc::endpoint::end_receives(FreedRef::new(object, receives, word.origin()))
            }
            {
                // The reaper has the reference.
                return None;
            }
        }
        // SAFETY: the slot's reference, released once.
        let orphan = unsafe { LastRef::release(object) }?;
        // SAFETY: the object's last reference is gone; no lock is held.
        if word.origin() == Origin::Sent && unsafe { orphan.is_owner_sized() }
        {
            // SAFETY: as for the push below, which it replaces.
            unsafe { crate::cap::reaper::hand_over(object) };
        }
        else
        {
            // SAFETY: as in `release`.
            unsafe { self.stack.push(object) };
        }
        None
    }
}

/// The steps for the objects no thread is bound to, which need nothing but the
/// stack for what they leave unreferenced.
///
/// The long ones are out of line, so that the delete of a small object pays for
/// no frame of theirs.
impl Objects for CascadeStack
{
    #[inline(never)]
    fn stop_thread(&mut self, thread: Object) -> Stopped
    {
        // SAFETY: a refcount-0 ThreadObject; no lock is held.
        match unsafe { super::stop_thread(header_of(thread), self) }
        {
            Some(first) if first.is_null() => Stopped::Yes,
            Some(_) => Stopped::Observed,
            None => Stopped::GivenAway,
        }
    }

    #[inline(never)]
    fn release_thread_observers(&mut self, thread: Object) -> Step
    {
        // SAFETY: `stop_thread` stopped it; no lock is held.
        More(unsafe { super::release_thread_observers(header_of(thread), self) }).into()
    }

    #[inline(never)]
    fn free_thread(&mut self, thread: Object)
    {
        // SAFETY: `stop_thread` stopped it, and its observers are released; no
        // lock is held.
        unsafe { super::free_thread(header_of(thread), self) };
    }

    #[inline(never)]
    fn wake_receivers(&mut self, endpoint: Object, at: &mut u64) -> Step
    {
        // SAFETY: the header starts an EndpointObject, live by the teardown's
        // reference.
        let state = unsafe { (*header_of(endpoint).as_ptr().cast::<EndpointObject>()).state };
        let mut room = crate::ipc::DRAIN_BATCH_WAITERS;
        // SAFETY: as above; no lock is held.
        More(unsafe { crate::ipc::endpoint::wake_ended(state, at, &mut room) }).into()
    }

    fn release_waiters(&mut self, source: Object, at: &mut u64) -> Step
    {
        // SAFETY: an endpoint without a receiver, or a notification, queue or
        // wait set at refcount 0; no lock is held; the walk of a wait set's
        // members uses no place but `at`.
        More(unsafe { release_source_waiters(header_of(source), at) }).into()
    }

    fn release_reference(&mut self, endpoint: Object) -> bool
    {
        // SAFETY: the reference that came with the endpoint is the teardown's.
        unsafe { LastRef::release(header_of(endpoint)) }.is_some()
    }

    fn release_sent(&mut self, endpoint: Object)
    {
        // SAFETY: an endpoint, by the teardown's reference, which goes with it; no
        // lock is held, where a window may open.
        if unsafe { crate::ipc::endpoint::leave_unreceived(header_of(endpoint)) }
        {
            return;
        }
        // SAFETY: the reference that came with the endpoint is the teardown's.
        if let Some(last) = unsafe { LastRef::release(header_of(endpoint)) }
        {
            // SAFETY: no lock is held, where a window may open.
            unsafe { last.teardown() };
        }
    }

    fn has_storage(&self, source: Object) -> bool
    {
        let header = header_of(source);
        // SAFETY: a refcount-0 source, live until its free.
        let obj_type = unsafe { header.as_ref() }.obj_type;
        // The other sources take a page at most (`ipc::endpoint` asserts it).
        let has_buffer = matches!(obj_type, ObjectType::EventQueue | ObjectType::WaitSet);
        // A page is a class, so the rounding to one changes nothing here.
        // SAFETY: as above.
        has_buffer && unsafe { source_bytes(header) } > PAGE_BYTES
    }

    #[inline(never)]
    fn clear_storage(&mut self, source: Object, at: &mut u64) -> Step
    {
        // SAFETY: as above.
        let bytes = unsafe { storage_end(source) };
        if *at == 0
        {
            // SAFETY: a refcount-0 source whose waiters are released; no lock is
            // held.
            unsafe { super::wait_out_source(header_of(source)) };
            // The first page holds the lock and the sizes until the free.
            *at = PAGE_BYTES;
        }
        // SAFETY: a retyped object.
        let (memory, offset) = unsafe { retype_place(header_of(source)) };
        // SAFETY: its lease keeps its Memory object live.
        let memory = unsafe { memory.as_ref() };
        let part = bytes
            .saturating_sub(*at)
            .min((CLEAR_BATCH_PAGES as u64).saturating_mul(PAGE_BYTES));
        // SAFETY: storage of the object behind its first page, which nothing
        // reads any more.
        unsafe { clear_freed(memory, offset.saturating_add(*at), part) };
        *at = at.saturating_add(part);
        if *at < bytes
        {
            return Step::More;
        }
        *at = 0;
        Step::Done
    }

    fn free(&mut self, object: Object)
    {
        // SAFETY: refcount 0, its waiters released and its storage cleared; no
        // lock is held.
        unsafe { free_object(header_of(object), self) };
    }
}

/// Where the storage of `source`, which starts in its first page, ends in the
/// slab of the object.
///
/// # Safety
/// `source` is a live IPC source or wait set.
unsafe fn storage_end(source: Object) -> u64
{
    // SAFETY: contract.
    crate::cap::retype::round_to_class(unsafe { source_bytes(header_of(source)) })
}

impl Steps for Kernel
{
    /// The page that holds a hosted teardown's state.
    type Left = Option<LastPage>;
    type Objects = CascadeStack;

    fn objects(&mut self) -> &mut CascadeStack
    {
        &mut self.stack
    }

    fn next(&mut self) -> Option<Object>
    {
        debug_assert!(
            self.at == 0,
            "teardown: a walk that is done left its place to the next object's"
        );
        self.stack.pop().map(object_of)
    }

    fn kind(&self, object: Object) -> Kind
    {
        // SAFETY: an object under teardown is live until its free.
        unsafe { kind_of(header_of(object)) }
    }

    // Every thread bound to a dying space is marked Exited and waited off its
    // CPU before anything else runs: no thread can be in a syscall against slot
    // pages or page tables when they go, and none can link a derivation during
    // the drain. Their objects are freed when their own last capabilities go.
    // When the running thread is one of them, or another teardown stopped it,
    // the step has more to do and the thread's return ends its call; the reaper,
    // which is bound to nothing, makes the step again.
    fn stop_bound(&mut self, space: Object) -> Step
    {
        let walk = self.stop.get();
        // SAFETY: an object under teardown.
        let done = if unsafe { header_of(space).as_ref() }.obj_type == ObjectType::CSpaceObj
        {
            // SAFETY: the header starts a CSpaceKernelObject.
            let cspace = unsafe { (*Self::cspace_object(space)).cspace };
            let bound = |tcb: *mut ThreadControlBlock| {
                // SAFETY: stop_bound_batch passes only valid TCB pointers.
                core::ptr::eq(unsafe { (*tcb).cspace }, cspace)
            };
            // SAFETY: no lock is held and the CPU is stable during a step;
            // `bound` only reads through the pointer it is given; the walk stays
            // in place until this teardown ends, and only its steps use it.
            unsafe { crate::sched::stop_bound_batch(bound, walk) }
        }
        else
        {
            // SAFETY: the header starts an AddressSpaceObject.
            let aspace = unsafe { (*Self::aspace_object(space)).address_space };
            let bound = |tcb: *mut ThreadControlBlock| {
                // SAFETY: as above.
                core::ptr::eq(unsafe { (*tcb).address_space }, aspace)
            };
            // SAFETY: as above.
            unsafe { crate::sched::stop_bound_batch(bound, walk) }
        };
        More(!done).into()
    }

    fn free_port_tables(&mut self, cspace: Object) -> Step
    {
        // SAFETY: the walk is this teardown's, and its last use has ended.
        let walk = unsafe { crate::sched::StopWalk::registry(self.stop.get()) };
        // SAFETY: a CSpaceKernelObject whose bound threads are all stopped, so
        // none binds again; no lock is held.
        let object = unsafe { &*Self::cspace_object(cspace) };
        // SAFETY: as above.
        let done = unsafe { crate::cap::ioport_bindings::free_tables_batch(object, walk) };
        More(!done).into()
    }

    // The mappings and bindings made through an Mmio, IoPort or Interrupt
    // capability end before the capability leaves the reach of a revoke for
    // good, as a delete ends them: each such slot is freed by itself and its
    // object torn down in the same step, which runs with preemption disabled and is
    // counted (`cap::owed`), so a revoke that finds it gone waits for it. Until
    // its turn the slot stays in the forest, so a revoke of an ancestor reaches
    // it however long this `CSpace` waits for its next step.
    fn free_device_slot(&mut self, cspace: Object) -> Step
    {
        // SAFETY: the header starts a CSpaceKernelObject.
        let dying = unsafe { (*Self::cspace_object(cspace)).cspace };
        if self.at == 0
        {
            // SAFETY: at refcount 0, its bound threads stopped; no lock is held.
            unsafe { crate::cap::drain::close_dying_cspace(dying) };
        }
        // SAFETY: live until its drop, which follows this walk.
        let cs = unsafe { &*dying };
        // A slot index.
        let mut cursor = self.at as u32;
        let found = crate::cap::drain::next_device_slot(cs, &mut cursor, RELEASE_BATCH_LEAVES);
        self.at = u64::from(cursor);
        match found
        {
            DeviceScan::More =>
            {}
            DeviceScan::End =>
            {
                self.at = 0;
                return Step::Done;
            }
            DeviceScan::Found(index) =>
            {
                let mut entry = [None];
                let id = cs.id();
                let epoch = crate::cap::registry_epoch(id);
                // SAFETY: closed above and still registered; `index` is the
                // scan's; no lock is held.
                let owed = unsafe {
                    crate::cap::drain::free_device_slot(dying, id, epoch, index, &mut entry)
                };
                // SAFETY: the freed slot's reference is the batch's; no lock is
                // held.
                unsafe { owed.release() };
            }
        }
        Step::More
    }

    // One batch a hold of `DERIVATION_LOCK`, so a large `CSpace` never stalls
    // other derivations behind its teardown. The first marks the `CSpace`
    // draining, which closes it to IPC capability transfer. It leaves the
    // registry in the hold of the last, so that a foreign reader sees it drained,
    // then absent. With the epoch check of `lookup_cspace` that lets its id be
    // used again: no foreign slot keeps a link to it, and one that did would fail
    // on the epoch.
    fn drain(&mut self, cspace: Object) -> Step
    {
        // SAFETY: the header starts a CSpaceKernelObject.
        let dying = unsafe { (*Self::cspace_object(cspace)).cspace };
        // SAFETY: live until its drop, which follows the drain.
        let id = unsafe { (*dying).id() };
        let epoch = crate::cap::registry_epoch(id);
        // A slot index.
        let mut cursor = self.at as u32;
        crate::cap::derivation::DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; at refcount 0, its bound threads
        // stopped; its registry entry is live until the last batch's hold.
        let done =
            unsafe { crate::cap::drain::drain_dying_cspace_batch(dying, id, epoch, &mut cursor) };
        if done
        {
            crate::cap::unregister_cspace(id);
        }
        crate::cap::derivation::DERIVATION_LOCK.write_unlock();
        self.at = if done { 0 } else { u64::from(cursor) };
        More(!done).into()
    }

    fn requeue(&mut self, cspace: Object)
    {
        let wrapper = Self::cspace_object(cspace);
        // SAFETY: at refcount 0, so nothing else reads or writes the field; a
        // null one marks the wrapper as one whose slots are released.
        self.cspace = unsafe { core::mem::replace(&mut (*wrapper).cspace, core::ptr::null_mut()) };
        // SAFETY: refcount 0, so no capability or pin reaches the wrapper, and it
        // was popped, so it is on no stack. Another CPU reaches it only through
        // an arena page's `owner`, which a chunk free borrows for `cs_pool`'s
        // lock and `arena_free` alone (`free_arena_chunk`), as
        // `CascadeStack::push` allows.
        unsafe { self.stack.push(header_of(cspace)) };
    }

    // No other CPU reads the slots: the `CSpace` is drained and unregistered and
    // its bound threads are stopped.
    fn release_slots(&mut self, _: Object) -> Released
    {
        // SAFETY: the `CSpace` `requeue` took, live until `drop_slots`.
        let cs = unsafe { &*self.cspace };
        // A slot index.
        let mut index = self.at as usize;
        for _ in 0..RELEASE_BATCH_LEAVES
        {
            let (leaf, first) = (index / L2_SIZE, index % L2_SIZE);
            if leaf >= cs.leaf_count()
            {
                self.at = 0;
                return Released::Done;
            }
            for slot in cs.leaf_slots(leaf).get(first..).unwrap_or_default()
            {
                // Below the slots a `CSpace` can hold.
                index = index.saturating_add(1);
                if let Some(endpoint) = self.release_slot(slot)
                {
                    self.at = index as u64;
                    return Released::Unreceived(endpoint);
                }
            }
        }
        self.at = index as u64;
        Released::More
    }

    fn drop_slots(&mut self, _: Object)
    {
        let dying = core::mem::replace(&mut self.cspace, core::ptr::null_mut());
        // SAFETY: the `CSpace` `requeue` took.
        let id = unsafe { (*dying).id() };
        // Its pages go back with the donations.
        // SAFETY: nothing reads it any more, and its page goes back after this.
        unsafe { core::ptr::drop_in_place(dying) };
        // Drained, unregistered and dropped. The id's new epoch invalidates any
        // SlotId stamped with the old one.
        crate::cap::free_cspace_id(id);
    }

    // Every object the slots held is torn down, so a chunk still live belongs to
    // a body whose capability was moved to another `CSpace`. Clearing a page's
    // owner under its lock keeps every later chunk free away from the wrapper; a
    // page with a live chunk is kept, by the hold the wrapper had on it.
    fn part_pages(&mut self, cspace: Object) -> Step
    {
        if !self.parting
        {
            // SAFETY: the header starts a CSpaceKernelObject.
            let pages = unsafe { &(*Self::cspace_object(cspace)).arena_pages };
            self.page = pages.swap(core::ptr::null_mut(), Ordering::AcqRel);
            self.parting = true;
        }
        for _ in 0..ARENA_BATCH_PAGES
        {
            let cur = self.page;
            // SAFETY: a page of this arena, live by the owner's hold on it, which
            // the teardown now carries.
            let Some(page) = (unsafe { cur.as_ref() })
            else
            {
                self.parting = false;
                return Step::Done;
            };
            self.page = page.next.load(Ordering::Relaxed);
            pool_lock(&page.lock);
            page.owner.store(core::ptr::null_mut(), Ordering::Release);
            pool_unlock(&page.lock);
            // No chunk can be allocated, so a count of 1 (the hold alone) stays
            // 1; a higher count can only fall, never below the hold.
            if page.header.ref_count.load(Ordering::Acquire) > 1
            {
                let cell = page.record.load(Ordering::Relaxed) as HolesCell;
                if cell.is_null()
                {
                    crate::fatal("CSpace teardown: an arena page carries no donation record");
                }
                // SAFETY: the cell is a field of a record of this pool, which
                // stays in place until the donations are taken, after this walk;
                // only this walk writes it.
                let first = unsafe { core::mem::replace(&mut *cell, cur) };
                page.next.store(first, Ordering::Relaxed);
                page.kept_next.store(self.kept, Ordering::Relaxed);
                self.kept = cur;
            }
        }
        Step::More
    }

    fn release_kept(&mut self) -> Step
    {
        for _ in 0..ARENA_BATCH_PAGES
        {
            // SAFETY: a kept page, held by the teardown until the release below;
            // its ancestor and lease were set when its donation went back.
            let Some(page) = (unsafe { self.kept.as_ref() })
            else
            {
                return Step::Done;
            };
            self.kept = page.kept_next.load(Ordering::Relaxed);
            debug_assert!(
                !page.header.ancestor.load(Ordering::Relaxed).is_null(),
                "a kept arena page lies in no donation of its CSpace"
            );
            if page.header.dec_ref() == 0
            {
                // SAFETY: its last chunk went while the teardown held it.
                unsafe { self.stack.push(NonNull::from(&page.header)) };
            }
        }
        Step::More
    }

    fn unload(&mut self, aspace: Object) -> Step
    {
        // SAFETY: the header starts an AddressSpaceObject, whose space lies
        // behind it until `drop_aspace`.
        let space = unsafe { (*Self::aspace_object(aspace)).address_space };
        // SAFETY: as above.
        let space = unsafe { &*space };
        // SAFETY: every bound thread is Exited and off every run queue; no
        // scheduler lock is held.
        if !unsafe { crate::sched::wait_until_aspace_inactive(space) }
        {
            return Step::More;
        }
        debug_assert!(
            space.inactive_everywhere(),
            "dealloc AddressSpace: freeing root while active_cpus != 0"
        );
        // No TLB flush is needed: no CPU has the space loaded, and one that
        // cached its tag while switched away is flushed by the generation check
        // when it next loads the tag, for whatever space claims it. free_tag
        // reads the tag under the pool lock, since an eviction can give this
        // inactive space's tag to another.
        crate::mm::tag_allocator::free_tag(space);
        Step::Done
    }

    fn release_frames(&mut self, aspace: Object) -> Step
    {
        // SAFETY: as for `unload`.
        let space = unsafe { (*Self::aspace_object(aspace)).address_space };
        // SAFETY: as above.
        let space = unsafe { &*space };
        // SAFETY: the space is loaded nowhere and its bound threads are stopped;
        // at refcount 0 nothing maps into it.
        More(unsafe { space.release_frames_step(&mut self.at) }).into()
    }

    fn drop_aspace(&mut self, aspace: Object)
    {
        // SAFETY: as for `unload`.
        let space = unsafe { (*Self::aspace_object(aspace)).address_space };
        // Every bound thread is stopped and off its CPU, so no terminal-end post
        // still reads the observers.
        // SAFETY: valid and this teardown's alone; no lock is held.
        self.observers =
            unsafe { crate::mm::address_space::AddressSpace::take_death_observers(space) };
        // SAFETY: nothing reads the space any more; its page goes back after this.
        unsafe { core::ptr::drop_in_place(space) };
    }

    fn release_observers(&mut self) -> Step
    {
        // SAFETY: the chain was taken from its owner; no lock is held.
        self.observers = unsafe { release_observer_batch(self.observers, &mut self.stack) };
        More(!self.observers.is_null()).into()
    }

    fn next_donations(&mut self, owner: Object) -> bool
    {
        let owner = header_of(owner);
        // Once its last records are open the pool is not read again: the group
        // with its slab may have gone back.
        let pool = if self.donations.left == RecordsLeft::None
        {
            core::ptr::null()
        }
        else
        {
            // SAFETY: a refcount-0 owner, live until its slab goes back.
            unsafe { super::pool_of(owner) }
        };
        // SAFETY: a refcount-0 owner whose space is dropped.
        if !unsafe { self.donations.next(pool) }
        {
            return false;
        }
        // The slab is the last group.
        self.donations.hosts = self.host == Some(owner)
            && self.donations.left == RecordsLeft::None
            && self.donations.group.is_none();
        if self.donations.hosts
            && let Some(memory) = NonNull::new(self.donations.own.ancestor)
        {
            self.last_page = Some(LastPage {
                memory,
                offset: self.donations.own.base_offset,
            });
        }
        true
    }

    fn kept_pages(&mut self, at: usize) -> Option<Option<Page>>
    {
        self.donations
            .group()
            .get(at)
            .map(|record| page_of(record.holes))
    }

    fn set_kept_pages(&mut self, at: usize, first: Option<Page>)
    {
        if let Some(record) = self.donations.group().get_mut(at)
        {
            record.holes = arena_page(first);
        }
    }

    fn page_after(&self, page: Page) -> Option<Page>
    {
        // SAFETY: a kept page, held by the teardown.
        page_of(
            unsafe { page.0.cast::<ArenaPage>().as_ref() }
                .next
                .load(Ordering::Relaxed),
        )
    }

    fn set_page_after(&mut self, page: Page, next: Option<Page>)
    {
        // SAFETY: as above; only the teardown reads the links.
        unsafe { page.0.cast::<ArenaPage>().as_ref() }
            .next
            .store(arena_page(next), Ordering::Relaxed);
    }

    fn lease_kept(&mut self) -> Step
    {
        self.donations.lease()
    }

    fn clear_donations(&mut self) -> Step
    {
        self.donations.clear()
    }

    fn free_donations(&mut self) -> Step
    {
        self.donations.free()
    }

    fn release_donations(&mut self)
    {
        let memory = NonNull::from(&self.donations.memory().header);
        // The reference of the slab that hosts this state goes with its page.
        let held = self
            .donations
            .group()
            .len()
            .saturating_sub(usize::from(self.donations.hosts));
        for _ in 0..held
        {
            // SAFETY: one donation's reference, released once, after its runs.
            unsafe { self.release(memory) };
        }
    }

    fn left(&mut self) -> Option<LastPage>
    {
        self.last_page.take()
    }
}

/// Poll `future` once: one step of a teardown. The one place where a teardown's
/// future is polled.
fn poll_step<F: Future>(future: Pin<&mut F>) -> Poll<F::Output>
{
    one_step(|| future.poll(&mut Context::from_waker(Waker::noop())))
}

/// Make `step`, one step of a teardown.
///
/// Preemption is disabled for the step: it can wait for other CPUs, and the
/// reaper, which gives up its CPU in every other interrupt window, keeps it
/// within a step.
///
/// # Panics
/// In a debug build, when the step returns with a lock, a disabled preemption or
/// an interrupt state that it did not find: nothing is held across a pause.
fn one_step<R>(step: impl FnOnce() -> R) -> R
{
    crate::percpu::preempt_disable();
    let before = cfg!(debug_assertions).then(held_state);
    let made = step();
    debug_assert!(
        Some(held_state()) == before && !holds_derivation_lock(),
        "a teardown's step returned with something held"
    );
    crate::percpu::preempt_enable();
    made
}

/// Take the teardown `rest` on by one step. After [`Step::Done`] nothing is left
/// of it.
///
/// # Safety
/// The caller has `rest`; it runs in kernel context with interrupts disabled or
/// preemption disabled, with no lock held.
#[inline]
unsafe fn advance(rest: &mut Rest) -> Step
{
    let Rest { place, stack } = rest;
    if one_step(|| place.step(stack)) == Step::More
    {
        return Step::More;
    }
    while let Some(next) = stack.pop()
    {
        // SAFETY: popped, so unreferenced and this teardown's.
        if let Some(first) = Place::first(object_of(next), unsafe { kind_of(next) })
        {
            *place = first;
            return Step::More;
        }
        // A space, whose teardown can stop the thread that runs it.
        // SAFETY: as above; the context is the contract's.
        unsafe { crate::cap::reaper::hand_over(next) };
    }
    Step::Done
}

/// This CPU's preemption depth and whether it takes interrupts.
fn held_state() -> (u32, bool)
{
    (
        crate::percpu::preempt_depth(),
        crate::arch::current::interrupts::are_enabled(),
    )
}

/// Whether this CPU holds `DERIVATION_LOCK`.
fn holds_derivation_lock() -> bool
{
    crate::cap::derivation::DERIVATION_LOCK
        .debug_snapshot()
        .holder
        == crate::sched::cpu_stamp()
}

/// Tear `first` down, with everything that leaves unreferenced, on the caller's
/// stack, to the end; `pause` runs between two steps, holding nothing.
///
/// # Safety
/// As for [`dealloc_object`](super::dealloc_object), but that `first` can be an
/// endpoint that comes with a reference of the caller's, which this consumes
/// ([`kind_of`]). For a `CSpace` or an address space the caller is the reaper,
/// which nothing stops: the state of a thread that is stopped could not outlive
/// its stack.
#[inline(never)]
pub(in crate::cap) unsafe fn in_place(first: NonNull<KernelObjectHeader>, mut pause: impl FnMut())
{
    let mut future = pin!(kernel_teardown::teardown(
        Kernel::new(None),
        object_of(first)
    ));
    while poll_step(future.as_mut()).is_pending()
    {
        pause();
    }
}

/// What a hosted teardown keeps in the page of its object, at the page's end:
/// behind the wrapper and the space.
#[repr(C, align(16))]
struct Host
{
    node: Node,
    state: UnsafeCell<MaybeUninit<State>>,
}

/// Room for the teardown's future, whose type has no name.
#[repr(C, align(16))]
struct State([u8; STATE_BYTES]);

/// The size of what `f` returns.
const fn output_size<A, B, F>(_: fn(A, B) -> F) -> usize
{
    core::mem::size_of::<F>()
}

/// The alignment of what `f` returns.
const fn output_align<A, B, F>(_: fn(A, B) -> F) -> usize
{
    core::mem::align_of::<F>()
}

const STATE_BYTES: usize = output_size(kernel_teardown::teardown::<Kernel>);

/// The most a teardown's state may take: a quarter of its page.
const STATE_LIMIT: usize = crate::mm::PAGE_SIZE / 4;

const _: () = assert!(
    STATE_BYTES <= STATE_LIMIT,
    "a teardown's state passes a quarter of its object's page"
);
const _: () = assert!(
    output_align(kernel_teardown::teardown::<Kernel>) <= core::mem::align_of::<State>(),
    "a teardown's state is not aligned in its object's page"
);

/// Where a [`Host`] lies in its page.
const HOST_OFFSET: usize = crate::mm::PAGE_SIZE - core::mem::size_of::<Host>();

const _: () = assert!(
    core::mem::size_of::<CSpaceKernelObject>() + core::mem::size_of::<CSpace>() <= HOST_OFFSET,
    "a CSpace's page has no room for its teardown's state"
);
const _: () = assert!(
    core::mem::size_of::<AddressSpaceObject>()
        + core::mem::size_of::<crate::mm::address_space::AddressSpace>()
        + crate::cpu_mask::MAX_MASK_WORDS * core::mem::size_of::<u64>()
        <= HOST_OFFSET,
    "an address space's page has no room for its teardown's state"
);

/// The future in `host`, as the type `_` returns.
fn state_of<A, B, F>(host: NonNull<Host>, _: fn(A, B) -> F) -> *mut F
{
    // SAFETY: a projection within the live host.
    unsafe { &(*host.as_ptr()).state }.get().cast()
}

/// Begin the teardown of `space`, a `CSpace` or an address space, in its own
/// page.
///
/// # Safety
/// `space` is at refcount 0 and the caller's to tear down, and starts a page.
unsafe fn begin(space: NonNull<KernelObjectHeader>) -> NonNull<Node>
{
    // SAFETY: the page's end holds nothing but this (asserted above).
    let host = unsafe { space.cast::<u8>().add(HOST_OFFSET) }.cast::<Host>();
    // SAFETY: a projection within the page.
    let node = unsafe { &raw mut (*host.as_ptr()).node };
    // SAFETY: as above; aligned, since the page and the host's size are.
    unsafe { node.write(Node::new()) };
    let teardown = kernel_teardown::teardown::<Kernel>;
    // SAFETY: as above, for the state's bytes, which have its size and alignment.
    unsafe { state_of(host, teardown).write(teardown(Kernel::new(Some(space)), object_of(space))) };
    host.cast()
}

/// Take the hosted teardown `node` on by one step; returns whether it is over,
/// with its page back in its Memory object.
///
/// # Safety
/// The caller has `node` ([`crate::cap::hosted`]), which it does not use after
/// a `true`; no lock is held.
unsafe fn step(node: NonNull<Node>) -> bool
{
    let future = state_of(node.cast::<Host>(), kernel_teardown::teardown::<Kernel>);
    // SAFETY: `begin` wrote it, and it is dropped once, below.
    let place = unsafe { &mut *future };
    // SAFETY: it never moves.
    let Poll::Ready(last_page) = poll_step(unsafe { Pin::new_unchecked(place) })
    else
    {
        return false;
    };
    // SAFETY: the future is over and is not polled again.
    unsafe { core::ptr::drop_in_place(future) };
    let Some(page) = last_page
    else
    {
        crate::fatal("teardown: a hosted teardown ended without its page");
    };
    // SAFETY: the caller has the node, whose page is freed below.
    let ending = unsafe { LIST.end(node) };
    // SAFETY: the slab's reference keeps its Memory object live.
    let memory = unsafe { page.memory.cast::<MemoryObject>().as_ref() };
    // SAFETY: the first page of the slab, which the teardown left out: nothing
    // names the object, its state is dropped, and its node is on no list.
    unsafe { retype_free(memory, page.offset, PAGE_BYTES) };
    // SAFETY: the slab's reference, which the teardown left to this.
    let last = unsafe { LastRef::release(page.memory) };
    ending.settle();
    if let Some(last) = last
    {
        // SAFETY: no lock is held, in the caller's context.
        unsafe { last.teardown() };
    }
    true
}

/// Tear down `space`, a `CSpace` or an address space that no slot ever named,
/// before the call that built it returns, so that its memory is back; the
/// reaper goes on when the running thread is stopped meanwhile.
///
/// # Safety
/// `space` is at refcount 0 and the caller's; syscall context, with no lock
/// held.
pub(super) unsafe fn undo(space: NonNull<KernelObjectHeader>)
{
    // SAFETY: contract.
    let node = unsafe { begin(space) };
    // SAFETY: held since `begin`.
    while !unsafe { step(node) }
    {
        interrupt_window();
        // SAFETY: the running thread, in a syscall, with no lock held.
        if unsafe { crate::sched::running_thread_stopped() }
        {
            // SAFETY: held; it is not used again.
            unsafe { leave(node, None) };
            return;
        }
    }
}

/// Give up the teardown `node` to the reaper, or to the next entry of the
/// delete `record` names; returns whether that entry goes on with it.
///
/// # Safety
/// As for [`List::offer`](crate::cap::hosted::List::offer), in the context of
/// [`crate::cap::reaper::ring`].
unsafe fn leave(node: NonNull<Node>, record: Option<(&OwedDelete, u64)>) -> bool
{
    // SAFETY: contract.
    let offered = unsafe { LIST.offer(node, record) };
    if offered.first
    {
        // SAFETY: contract.
        unsafe { crate::cap::reaper::ring() };
    }
    offered.owned
}

/// How an entry of a delete ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Deleted
{
    /// The delete has nothing left to do.
    Done,
    /// It stopped between two steps of a teardown, and the call is to be made
    /// again.
    Stopped,
}

/// Run the teardown `node` in the delete of `handle` by the running thread
/// `tcb` until it is over or `stops` says that the call returns.
///
/// # Safety
/// The caller holds `node`; `tcb` is the running thread, in a syscall, with no
/// lock held.
unsafe fn run(
    node: NonNull<Node>,
    tcb: *mut ThreadControlBlock,
    handle: u64,
    stops: impl Fn() -> bool,
) -> Deleted
{
    // SAFETY: held.
    while !unsafe { step(node) }
    {
        if !stops()
        {
            continue;
        }
        // SAFETY: the running thread, with no lock held.
        if unsafe { crate::sched::running_thread_stopped() }
        {
            log_self_teardown(tcb, "CSpace or AddressSpace");
        }
        // SAFETY: the running thread's TCB.
        let record = unsafe { &(*tcb).owed_delete };
        // SAFETY: held, and not used again; the thread's dealloc forgets its
        // record.
        return if unsafe { leave(node, Some((record, handle))) }
        {
            Deleted::Stopped
        }
        else
        {
            // Another delete of this thread's goes on first: the reaper has this
            // one.
            Deleted::Done
        };
    }
    Deleted::Done
}

/// Tear down `space`, a `CSpace` or an address space whose last capability, one
/// of the running thread `tcb`'s own, its delete of `handle` has freed: until it
/// is over, or `stops` says that the call returns.
///
/// # Safety
/// `space` is at refcount 0 and the caller's; `tcb` is the running thread, in a
/// syscall, with no lock held.
pub(super) unsafe fn delete(
    space: NonNull<KernelObjectHeader>,
    tcb: *mut ThreadControlBlock,
    handle: u64,
    stops: impl Fn() -> bool,
) -> Deleted
{
    // SAFETY: contract.
    let node = unsafe { begin(space) };
    // SAFETY: held since `begin`.
    unsafe { run(node, tcb, handle, stops) }
}

/// Release the reference of a slot that the delete of `handle` by the running
/// thread `tcb` freed, with what the free still owes, until all of it is done or
/// `stops` says that the call returns ([`resume_delete`] goes on).
///
/// - The receivers whose receives the free ended are woken by this thread, whoever
///   made the capability: they came through it.
/// - Of a capability that had been sent, everything else is the reaper's
///   ([`super::release_freed`]).
/// - When the capability was the thread's own, this thread also releases the
///   waiters of an endpoint that nobody can receive on any more, and tears down an
///   object whose last reference this was, with what that leaves unreferenced.
///
/// # Safety
/// As for [`super::release_freed`]; `tcb` is the running thread, in a syscall.
pub unsafe fn release_deleted(
    freed: FreedRef,
    tcb: *mut ThreadControlBlock,
    handle: u64,
    stops: impl Fn() -> bool,
) -> Deleted
{
    let object = object_of(freed.object());
    let owed = freed.receives();
    let own = freed.origin() == Origin::Own;
    let first = if own && owed.last
    {
        Place::first(object, Kind::Unreceived)
    }
    else if owed.used
    {
        if own
        {
            Place::first(object, Kind::Ended)
        }
        else
        {
            // Its last step leaves the other waiters of the last one to the reaper.
            Some(Place::sent_receivers(object))
        }
    }
    else
    {
        // SAFETY: the reference is held, and no lock is (contract).
        if owed.last && unsafe { crate::ipc::endpoint::end_receives(freed) }
        {
            // The reaper has the reference.
            return Deleted::Done;
        }
        None
    };
    let place = if let Some(place) = first
    {
        // The cut was a batch of its own.
        interrupt_window();
        place
    }
    else
    {
        // SAFETY: the reference is the caller's (contract).
        let Some(last) = (unsafe { LastRef::release(freed.object()) })
        else
        {
            return Deleted::Done;
        };
        if !own
        {
            // SAFETY: contract.
            unsafe { last.teardown() };
            return Deleted::Done;
        }
        // SAFETY: refcount 0, so this thread's to tear down.
        let Some(place) = Place::first(object, unsafe { kind_of(last.obj) })
        else
        {
            // SAFETY: refcount 0; the running thread's syscall, with no lock held.
            return unsafe { delete(last.obj, tcb, handle, stops) };
        };
        place
    };
    let rest = Rest {
        place,
        stack: CascadeStack::new(),
    };
    // SAFETY: `rest` is this thread's; the rest is the contract.
    unsafe { run_rest(rest, tcb, handle, Entry::First, stops) }
}

/// Run the teardown `rest` in the delete of `handle` by the running thread `tcb`
/// until it is over or `stops` says that the call returns.
///
/// An entry makes a step before it asks `stops`, so a delete that is stopped each
/// time still ends. That step is made here, in line: it is the only one of a
/// small object, which so pays for no loop.
///
/// # Safety
/// `rest` is the caller's; `tcb` is the running thread, in a syscall, with no
/// lock held.
#[inline]
unsafe fn run_rest(
    mut rest: Rest,
    tcb: *mut ThreadControlBlock,
    handle: u64,
    entry: Entry,
    stops: impl Fn() -> bool,
) -> Deleted
{
    // SAFETY: contract; a syscall runs with interrupts disabled.
    if unsafe { advance(&mut rest) } == Step::Done
    {
        return Deleted::Done;
    }
    // SAFETY: contract.
    unsafe { run_further(rest, tcb, handle, entry, stops) }
}

/// The steps of [`run_rest`] after its first, `stops` being asked before each.
///
/// # Safety
/// As for [`run_rest`].
#[inline(never)]
unsafe fn run_further(
    mut rest: Rest,
    tcb: *mut ThreadControlBlock,
    handle: u64,
    entry: Entry,
    stops: impl Fn() -> bool,
) -> Deleted
{
    loop
    {
        if !stops()
        {
            // SAFETY: contract; a syscall runs with interrupts disabled.
            if unsafe { advance(&mut rest) } == Step::Done
            {
                return Deleted::Done;
            }
            continue;
        }
        // SAFETY: the running thread's TCB.
        let record = unsafe { &(*tcb).owed_delete };
        // SAFETY: the running thread's own record, which its dealloc forgets.
        return match unsafe { LIST.offer_rest(rest, record, handle, entry) }
        {
            Ok(first) =>
            {
                if first
                {
                    // SAFETY: a syscall, with no lock held.
                    unsafe { crate::cap::reaper::ring() };
                }
                Deleted::Stopped
            }
            Err(rest) =>
            {
                // Another delete of this thread's goes on first.
                // SAFETY: `rest` is this thread's to give up, with no lock held.
                unsafe { crate::cap::reaper::hand_over_rest(rest) };
                Deleted::Done
            }
        };
    }
}

/// Go on with the delete of `handle` that the running thread `tcb` owes
/// ([`OwedDelete::owes`]). Out of line, so that a delete that never stops does
/// not pay for the registers this takes.
///
/// # Safety
/// `tcb` is the running thread, in a syscall, with no lock held.
#[inline(never)]
pub unsafe fn resume_delete(
    tcb: *mut ThreadControlBlock,
    handle: u64,
    stops: impl Fn() -> bool,
) -> Deleted
{
    // SAFETY: the running thread's TCB.
    let record = unsafe { &(*tcb).owed_delete };
    // SAFETY: the running thread's own record, with no lock held.
    let deleted = match unsafe { reclaim(record) }
    {
        // The reclaim settled the record.
        Reclaimed::Over => return Deleted::Done,
        Reclaimed::Stopped => return Deleted::Stopped,
        Reclaimed::Held(node) =>
        {
            // SAFETY: held.
            unsafe { run(node, tcb, handle, stops) }
        }
        Reclaimed::Rest(rest) =>
        {
            // SAFETY: this thread's from here on.
            unsafe { run_rest(rest, tcb, handle, Entry::Later, stops) }
        }
    };
    if deleted == Deleted::Done
    {
        record.settle();
    }
    deleted
}

/// [`List::reclaim`](crate::cap::hosted::List::reclaim) for the running thread,
/// which takes interrupts while it waits for the reaper's step: that step may
/// wait for this CPU to acknowledge one.
///
/// # Safety
/// `record` is the running thread's own, in a syscall, with no lock held.
unsafe fn reclaim(record: &OwedDelete) -> Reclaimed
{
    crate::percpu::preempt_disable();
    // SAFETY: ring 0; restored below.
    let saved = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
    crate::sched::spin_site_enter(crate::sched::SPIN_SITE_DELETE_RECLAIM);
    let stopped = || {
        interrupt_window();
        // SAFETY: the running thread, with no lock held.
        unsafe { crate::sched::running_thread_stopped() }
    };
    // SAFETY: contract.
    let reclaimed = unsafe { LIST.reclaim(record, stopped) };
    crate::sched::spin_site_exit();
    // SAFETY: `saved` came from save_and_disable_interrupts above.
    unsafe { crate::arch::current::cpu::restore_interrupts(saved) };
    crate::percpu::preempt_enable();
    reclaimed
}

/// For the reaper: take the first teardown its delete left on by one step.
/// Returns whether there was one.
///
/// # Safety
/// The reaper's thread, with no lock held.
pub(in crate::cap) unsafe fn step_left() -> bool
{
    // Until the teardown is given back, so that a delete that waits for it waits
    // for this step alone.
    crate::percpu::preempt_disable();
    let taken = LIST.take();
    let one = taken.is_some();
    match taken
    {
        Some(Taken::Hosted(node)) =>
        {
            // SAFETY: the reaper has it.
            if !unsafe { step(node) }
            {
                // SAFETY: as above; it is not used again.
                unsafe { LIST.put_back(node) };
            }
        }
        Some(Taken::Rest(mut rest)) =>
        {
            // SAFETY: the reaper has it; preemption is disabled.
            if unsafe { advance(&mut rest) } == Step::Done
            {
                // SAFETY: what `take` gave this thread last, which is over.
                unsafe { LIST.finish() };
            }
            // SAFETY: what `take` gave this thread last.
            else if let Some(rest) = unsafe { LIST.give_back(rest) }
            {
                // SAFETY: its thread is gone, so it is this one's to give up.
                unsafe { crate::cap::reaper::hand_over_rest(rest) };
            }
        }
        None =>
        {}
    }
    crate::percpu::preempt_enable();
    one
}
