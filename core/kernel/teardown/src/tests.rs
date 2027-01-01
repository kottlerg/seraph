// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/teardown/src/tests.rs

//! The teardown over a model kernel whose objects are numbers. Every step the
//! model makes is written down, so a test compares orders, not effects.

use core::future::Future;
use core::num::NonZeroUsize;
use core::pin::{Pin, pin};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use super::{
    Kind, Object, Objects, Page, Place, Released, SORT_BATCH, Step, Steps, Stopped, teardown,
};

/// One step the model made, with the object it made it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Made
{
    StopBound(usize),
    PortTables(usize),
    DeviceSlot(usize),
    Drain(usize),
    Slots(usize),
    DropSlots(usize),
    PartPages(usize),
    ReleaseKept,
    Unload(usize),
    Frames(usize),
    DropAspace(usize),
    SpaceObservers,
    StopThread(usize),
    FreeThread(usize),
    Observers(usize),
    Receivers(usize),
    Waiters(usize),
    Reference(usize),
    Sent(usize),
    Clear(usize),
    Free(usize),
    Donations(usize),
    Lease,
    ClearDonations,
    FreeDonations,
    DonationsGone,
}

/// An object of the model.
#[derive(Clone)]
struct Model
{
    kind: Kind,
    /// References left.
    refs: usize,
    /// What a capability space's slots, or an object's free, release.
    holds: Vec<usize>,
    /// The kept pages of each donation, by group.
    donations: Vec<Vec<Vec<usize>>>,
    /// Observers or waiters that nobody has released yet. A step releases one.
    waits: usize,
    /// It has storage that is cleared before its free.
    storage: bool,
    freed: bool,
}

fn model(kind: Kind, refs: usize, holds: &[usize]) -> Model
{
    Model {
        kind,
        refs,
        holds: holds.to_vec(),
        donations: vec![vec![vec![]], vec![vec![]]],
        waits: 0,
        storage: true,
        freed: false,
    }
}

/// The model kernel. A walk takes `batches` steps, and each object has as many
/// waiters.
#[derive(Clone)]
struct Fake
{
    objects: BTreeMap<usize, Model>,
    stack: Vec<usize>,
    batches: usize,
    /// Batches the walk under way has made.
    walked: usize,
    /// The next group of the owner whose donations go back.
    group: usize,
    owner: usize,
    /// The next slot of the space whose slots are released.
    slot: usize,
    /// Endpoints whose last receiver goes with a space's slot.
    received: Vec<usize>,
    links: BTreeMap<usize, usize>,
    /// Counted for the test that holds the other reference too.
    link_reads: Arc<AtomicUsize>,
    running: Option<usize>,
    made: Vec<Made>,
}

impl Fake
{
    fn new(objects: &[(usize, Model)], batches: usize) -> Self
    {
        let waiting = |(at, object): &(usize, Model)| {
            let mut object = object.clone();
            object.waits = batches;
            (*at, object)
        };
        Self {
            objects: objects.iter().map(waiting).collect(),
            stack: Vec::new(),
            batches,
            walked: 0,
            group: 0,
            owner: 0,
            slot: 0,
            received: Vec::new(),
            links: BTreeMap::new(),
            link_reads: Arc::default(),
            running: None,
            made: Vec::new(),
        }
    }

    fn walk(&mut self, made: Made) -> Step
    {
        self.made.push(made);
        self.walked += 1;
        if self.walked < self.batches
        {
            return Step::More;
        }
        self.walked = 0;
        Step::Done
    }

    fn release(&mut self, object: usize)
    {
        let model = self.objects.get_mut(&object).unwrap();
        model.refs = model.refs.checked_sub(1).expect("released too often");
        if model.refs == 0
        {
            self.stack.push(object);
        }
    }

    /// Release one that waits on `object`, which is not freed.
    fn wake(&mut self, object: Object, made: Made) -> Step
    {
        self.made.push(made);
        let model = self.live(object);
        model.waits = model.waits.saturating_sub(1);
        if model.waits == 0
        {
            Step::Done
        }
        else
        {
            Step::More
        }
    }

    fn live(&mut self, object: Object) -> &mut Model
    {
        let model = self.objects.get_mut(&number(object)).unwrap();
        assert!(!model.freed, "a step on a freed object");
        model
    }

    /// Free `object`, with what it holds.
    fn end(&mut self, object: Object, made: Made)
    {
        self.made.push(made);
        let model = self.live(object);
        assert_eq!((model.refs, model.waits), (0, 0), "still in use: {made:?}");
        model.freed = true;
        self.release_all(number(object));
    }

    fn release_all(&mut self, holder: usize)
    {
        for held in core::mem::take(&mut self.objects.get_mut(&holder).unwrap().holds)
        {
            self.release(held);
        }
    }

    fn times(&self, made: Made) -> usize
    {
        self.made.iter().filter(|&&m| m == made).count()
    }

    fn at(&self, made: Made) -> usize
    {
        self.made.iter().position(|&m| m == made).unwrap()
    }
}

fn address(number: usize) -> NonNull<()>
{
    NonNull::without_provenance(NonZeroUsize::new(number).unwrap())
}

fn number(object: Object) -> usize
{
    object.0.addr().get()
}

fn page(page: usize) -> Page
{
    Page(address(page))
}

impl Objects for Fake
{
    fn stop_thread(&mut self, thread: Object) -> Stopped
    {
        self.made.push(Made::StopThread(number(thread)));
        if self.running == Some(number(thread))
        {
            Stopped::GivenAway
        }
        else if self.live(thread).waits == 0
        {
            Stopped::Yes
        }
        else
        {
            Stopped::Observed
        }
    }

    fn release_thread_observers(&mut self, thread: Object) -> Step
    {
        self.wake(thread, Made::Observers(number(thread)))
    }

    fn free_thread(&mut self, thread: Object)
    {
        self.end(thread, Made::FreeThread(number(thread)));
    }

    fn wake_receivers(&mut self, endpoint: Object, at: &mut u64) -> Step
    {
        let step = self.wake(endpoint, Made::Receivers(number(endpoint)));
        *at = u64::from(step == Step::More);
        step
    }

    fn release_waiters(&mut self, source: Object, _: &mut u64) -> Step
    {
        self.wake(source, Made::Waiters(number(source)))
    }

    fn release_reference(&mut self, endpoint: Object) -> bool
    {
        self.made.push(Made::Reference(number(endpoint)));
        let model = self.live(endpoint);
        model.refs = model.refs.checked_sub(1).expect("released too often");
        model.refs == 0
    }

    fn release_sent(&mut self, endpoint: Object)
    {
        self.made.push(Made::Sent(number(endpoint)));
        self.live(endpoint).refs -= 1;
    }

    fn has_storage(&self, source: Object) -> bool
    {
        self.objects[&number(source)].storage
    }

    fn clear_storage(&mut self, source: Object, at: &mut u64) -> Step
    {
        assert_eq!(self.live(source).waits, 0, "the storage is still in use");
        self.made.push(Made::Clear(number(source)));
        *at += 1;
        if *at < self.batches as u64
        {
            Step::More
        }
        else
        {
            Step::Done
        }
    }

    fn free(&mut self, object: Object)
    {
        // What waits on a plain object is not the teardown's to know.
        if self.kind(object) == Kind::Plain
        {
            self.live(object).waits = 0;
        }
        self.end(object, Made::Free(number(object)));
    }
}

impl Steps for Fake
{
    type Left = Self;
    type Objects = Self;

    fn objects(&mut self) -> &mut Self
    {
        self
    }

    fn next(&mut self) -> Option<Object>
    {
        self.stack.pop().map(|object| Object(address(object)))
    }

    fn kind(&self, object: Object) -> Kind
    {
        let model = &self.objects[&number(object)];
        if model.refs == 0 && matches!(model.kind, Kind::Ended | Kind::Unreceived)
        {
            return Kind::Plain;
        }
        model.kind
    }

    fn stop_bound(&mut self, space: Object) -> Step
    {
        self.walk(Made::StopBound(number(space)))
    }

    fn free_port_tables(&mut self, cspace: Object) -> Step
    {
        self.walk(Made::PortTables(number(cspace)))
    }

    fn free_device_slot(&mut self, cspace: Object) -> Step
    {
        self.walk(Made::DeviceSlot(number(cspace)))
    }

    fn drain(&mut self, cspace: Object) -> Step
    {
        self.walk(Made::Drain(number(cspace)))
    }

    fn requeue(&mut self, cspace: Object)
    {
        self.objects.get_mut(&number(cspace)).unwrap().kind = Kind::ReleasedCSpace;
        self.stack.push(number(cspace));
        self.slot = 0;
    }

    fn release_slots(&mut self, cspace: Object) -> Released
    {
        let cspace = number(cspace);
        self.made.push(Made::Slots(cspace));
        let Some(&held) = self.objects[&cspace].holds.get(self.slot)
        else
        {
            return Released::Done;
        };
        self.slot += 1;
        if let Some(at) = self.received.iter().position(|&ep| ep == held)
        {
            self.received.remove(at);
            return Released::Unreceived(Object(address(held)));
        }
        self.release(held);
        Released::More
    }

    fn drop_slots(&mut self, cspace: Object)
    {
        self.made.push(Made::DropSlots(number(cspace)));
    }

    fn part_pages(&mut self, cspace: Object) -> Step
    {
        self.walk(Made::PartPages(number(cspace)))
    }

    fn release_kept(&mut self) -> Step
    {
        self.walk(Made::ReleaseKept)
    }

    fn unload(&mut self, aspace: Object) -> Step
    {
        self.walk(Made::Unload(number(aspace)))
    }

    fn release_frames(&mut self, aspace: Object) -> Step
    {
        self.walk(Made::Frames(number(aspace)))
    }

    fn drop_aspace(&mut self, aspace: Object)
    {
        self.made.push(Made::DropAspace(number(aspace)));
    }

    fn release_observers(&mut self) -> Step
    {
        self.walk(Made::SpaceObservers)
    }

    fn next_donations(&mut self, owner: Object) -> bool
    {
        let owner = number(owner);
        self.made.push(Made::Donations(owner));
        if self.owner == owner
        {
            self.group += 1;
        }
        else
        {
            self.owner = owner;
            self.group = 0;
        }
        let left = self.group < self.objects[&owner].donations.len();
        if !left
        {
            self.owner = 0;
        }
        left
    }

    fn kept_pages(&mut self, at: usize) -> Option<Option<Page>>
    {
        let kept = self.objects[&self.owner].donations[self.group].get(at)?;
        for pair in kept.windows(2)
        {
            self.links.insert(pair[0], pair[1]);
        }
        Some(kept.first().map(|&first| page(first)))
    }

    fn set_kept_pages(&mut self, at: usize, first: Option<Page>)
    {
        let mut sorted = Vec::new();
        let mut next = first.map(|page| page.0.addr().get());
        while let Some(page) = next
        {
            sorted.push(page);
            next = self.links.get(&page).copied();
        }
        self.objects.get_mut(&self.owner).unwrap().donations[self.group][at] = sorted;
    }

    fn page_after(&self, page: Page) -> Option<Page>
    {
        self.link_reads.fetch_add(1, Ordering::Relaxed);
        self.links
            .get(&page.0.addr().get())
            .map(|&next| super::Page(address(next)))
    }

    fn set_page_after(&mut self, page: Page, next: Option<Page>)
    {
        match next
        {
            Some(next) =>
            {
                self.links.insert(page.0.addr().get(), next.0.addr().get());
            }
            None =>
            {
                self.links.remove(&page.0.addr().get());
            }
        }
    }

    fn lease_kept(&mut self) -> Step
    {
        self.walk(Made::Lease)
    }

    fn clear_donations(&mut self) -> Step
    {
        self.walk(Made::ClearDonations)
    }

    fn free_donations(&mut self) -> Step
    {
        self.walk(Made::FreeDonations)
    }

    fn release_donations(&mut self)
    {
        self.made.push(Made::DonationsGone);
        if self.group + 1 == self.objects[&self.owner].donations.len()
        {
            // A released space's slots were released before.
            if self.objects[&self.owner].kind == Kind::ReleasedCSpace
            {
                self.objects.get_mut(&self.owner).unwrap().holds.clear();
            }
            self.release_all(self.owner);
        }
    }

    fn left(&mut self) -> Self
    {
        core::mem::replace(self, Self::new(&[], 1))
    }
}

/// Tear `first` down to the end, with `between` run at each pause; returns the
/// model and the pauses.
fn run(fake: Fake, first: usize, mut between: impl FnMut()) -> (Fake, usize)
{
    let mut future = pin!(teardown(fake, Object(address(first))));
    let mut pauses = 0;
    loop
    {
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(fake) => return (fake, pauses),
            Poll::Pending =>
            {
                pauses += 1;
                between();
            }
        }
    }
}

// Guards: a step made out of the order the kernel's safety rests on: a slot
// released before the threads are stopped and the device mappings gone, one
// torn down after the pool that holds its body, a page returned while the
// space is loaded, or an endpoint's reference released before its waiters.
#[test]
fn a_space_is_stopped_drained_released_and_only_then_given_back()
{
    let objects = [
        (1, model(Kind::CSpace, 0, &[2, 3, 4])),
        (2, model(Kind::AddressSpace, 1, &[])),
        (3, model(Kind::Unreceived, 1, &[])),
        (4, model(Kind::Thread, 1, &[5])),
        (5, model(Kind::Waited, 1, &[])),
    ];
    let mut fake = Fake::new(&objects, 2);
    fake.received.push(3);
    let (done, _) = run(fake, 1, || {});
    let order = [
        Made::StopBound(1),
        Made::PortTables(1),
        Made::DeviceSlot(1),
        Made::Drain(1),
        Made::Slots(1),
        Made::Waiters(3),
        Made::Reference(3),
        Made::Free(3),
        Made::DropSlots(1),
        Made::PartPages(1),
        Made::Donations(1),
        Made::ReleaseKept,
    ];
    assert!(order.is_sorted_by_key(|&made| done.at(made)));
    let aspace = [
        Made::StopBound(2),
        Made::Unload(2),
        Made::Frames(2),
        Made::DropAspace(2),
        Made::Donations(2),
    ];
    assert!(aspace.is_sorted_by_key(|&made| done.at(made)));
    let thread = [
        Made::StopThread(4),
        Made::Observers(4),
        Made::FreeThread(4),
        Made::Waiters(5),
        Made::Clear(5),
        Made::Free(5),
    ];
    assert!(thread.is_sorted_by_key(|&made| done.at(made)));
    for held in [
        Made::Donations(2),
        Made::Free(3),
        Made::FreeThread(4),
        Made::Free(5),
    ]
    {
        assert!(done.at(held) < done.at(Made::PartPages(1)), "{held:?}");
    }
    assert!(done.objects.values().all(|object| object.refs == 0));
}

// Guards: a poll that makes more than one step, whose length the owner then
// chooses; and a step lost or made twice at a pause.
#[test]
fn a_poll_makes_one_step_whatever_the_size_of_the_walks()
{
    let objects = [
        (1, model(Kind::CSpace, 0, &[2, 3, 4, 6])),
        (2, model(Kind::AddressSpace, 1, &[])),
        (3, model(Kind::Plain, 1, &[])),
        (4, model(Kind::Thread, 1, &[5])),
        (5, model(Kind::Waited, 1, &[])),
        (6, model(Kind::CSpace, 1, &[7])),
        (7, model(Kind::Plain, 1, &[])),
    ];
    for batches in [1, 2, 7]
    {
        let (done, pauses) = run(Fake::new(&objects, batches), 1, || {});
        // The steps made in the poll of another one: the drop of the slots and
        // the release of a group's references.
        let joined = done
            .made
            .iter()
            .filter(|made| matches!(made, Made::DropSlots(_) | Made::DonationsGone))
            .count();
        assert_eq!(pauses + 1, done.made.len() - joined, "{batches} batches");
        assert_eq!(done.times(Made::Drain(1)), batches);
        assert_eq!(done.times(Made::Drain(6)), batches);
        assert_eq!(done.times(Made::Frames(2)), batches);
    }
}

// Guards: a chain of capability spaces, each holding the last reference to the
// next, that recurses or tears one down twice or not at all.
#[test]
fn a_chain_of_spaces_is_torn_down_by_one_loop()
{
    const DEPTH: usize = 2000;
    let objects: Vec<_> = (1..=DEPTH)
        .map(|i| {
            let next = (i < DEPTH).then_some(i + 1);
            (i, model(Kind::CSpace, usize::from(i != 1), next.as_slice()))
        })
        .collect();
    let (done, _) = run(Fake::new(&objects, 1), 1, || {});
    for i in 1..=DEPTH
    {
        assert_eq!(done.times(Made::DropSlots(i)), 1);
        assert_eq!(done.times(Made::PartPages(i)), 1);
    }
    // Its memory goes back after everything it held.
    assert!((1..DEPTH).all(|i| done.at(Made::PartPages(i + 1)) < done.at(Made::PartPages(i))));
}

// Guards: a thread that tears itself down is freed under its own feet.
#[test]
fn a_running_thread_is_left_to_another()
{
    let mut fake = Fake::new(&[(1, model(Kind::Thread, 0, &[]))], 1);
    fake.running = Some(1);
    let (done, _) = run(fake, 1, || {});
    assert_eq!(done.made, [Made::StopThread(1)]);
}

/// Take the teardown of `first` on without a future, a step at a time, and lose
/// where it stands before each step of `lost`: what is left begins again from the
/// objects, as the kernel's reaper finds them on its queue. Returns the steps.
fn in_pieces(fake: &mut Fake, first: usize, lost: &[usize]) -> usize
{
    let mut lost: Vec<usize> = lost.to_vec();
    let mut queue = VecDeque::from([first]);
    let mut steps = 0;
    while let Some(object) = queue.pop_front()
    {
        let begin = |fake: &Fake, object: usize| {
            let object = Object(address(object));
            Place::first(object, fake.kind(object)).unwrap()
        };
        let mut place = begin(fake, object);
        loop
        {
            if let Some(at) = lost.iter().position(|&at| at == steps)
            {
                lost.remove(at);
                queue.push_back(number(place.object()));
                queue.extend(fake.stack.drain(..).rev());
                break;
            }
            steps += 1;
            if place.step(fake) == Step::More
            {
                continue;
            }
            let Some(next) = fake.stack.pop()
            else
            {
                break;
            };
            place = begin(fake, next);
        }
    }
    steps
}

// Guards: a teardown left at a pause to a thread that has only the object, and
// that releases an observer or a waiter twice or not at all, frees an object
// twice or while it is in use, or never ends.
#[test]
fn a_teardown_lost_at_any_pause_ends_the_same_from_the_object()
{
    let mut bare = model(Kind::Waited, 1, &[]);
    bare.storage = false;
    let objects = [
        (1, model(Kind::Thread, 0, &[2, 3, 4])),
        (2, model(Kind::Waited, 1, &[])),
        (3, bare),
        (4, model(Kind::Plain, 1, &[5])),
        (5, model(Kind::Thread, 1, &[])),
        (6, model(Kind::Unreceived, 1, &[4])),
        (7, model(Kind::Ended, 1, &[4])),
        // Another reference is left.
        (8, model(Kind::Ended, 2, &[])),
        (9, model(Kind::Unreceived, 2, &[])),
    ];
    for (first, freed) in [
        (1, &[1, 2, 3, 4, 5][..]),
        (6, &[6, 4, 5]),
        (7, &[7, 4, 5]),
        (8, &[]),
        (9, &[]),
    ]
    {
        let whole = in_pieces(&mut Fake::new(&objects, 3), first, &[]);
        for one in 0..whole
        {
            // One loss, and a second at every later pause.
            for two in one..whole * 2
            {
                let mut fake = Fake::new(&objects, 3);
                in_pieces(&mut fake, first, &[one, two]);
                let lost = format!("object {first}, lost at {one} and {two}");
                assert!(fake.stack.is_empty(), "{lost}");
                assert_eq!(fake.objects[&first].waits, 0, "{lost}");
                for (&at, object) in &fake.objects
                {
                    assert_eq!(object.freed, freed.contains(&at), "{lost}: {at}");
                    let frees = fake.times(Made::Free(at)) + fake.times(Made::FreeThread(at));
                    assert_eq!(frees, usize::from(object.freed), "{lost}: {at}");
                }
                let kept = fake.objects[&first].refs;
                assert_eq!(kept, usize::from(freed.is_empty()), "{lost}");
            }
        }
    }
}

// Guards: a thread that deletes a capability it was sent, and pays for the
// endpoint and what that held; and a pause where a small object needs none.
#[test]
fn an_object_goes_in_the_steps_its_kind_owes()
{
    let mut bare = model(Kind::Waited, 0, &[]);
    bare.storage = false;
    let objects = [
        (1, model(Kind::Ended, 1, &[2])),
        (2, model(Kind::Plain, 1, &[])),
        (3, bare),
    ];
    let mut fake = Fake::new(&objects, 2);
    let mut place = Place::sent_receivers(Object(address(1)));
    assert_eq!(place.step(&mut fake), Step::More);
    assert_eq!(place.step(&mut fake), Step::Done);
    let made = [Made::Receivers(1), Made::Receivers(1), Made::Sent(1)];
    assert_eq!(fake.made, made);
    assert_eq!(fake.stack, [] as [usize; 0]);

    let mut fake = Fake::new(&objects, 1);
    assert_eq!(in_pieces(&mut fake, 3, &[]), 1);
    assert_eq!(fake.made, [Made::Waiters(3), Made::Free(3)]);
}

// Guards: a sort that drops, repeats or misplaces a kept page, so that its
// donation's cut frees it or keeps another; and one whose work between two
// pauses grows with the pages.
#[test]
fn kept_pages_are_sorted_in_bounded_steps()
{
    for count in [0usize, 1, 2, 3, 7, 64, 257, 1030, 4096]
    {
        // A bijection on the residues of a prime above every count.
        let pages: Vec<usize> = (1..=count).map(|i| (i * 2654) % 4099 * 4096).collect();
        let mut owner = model(Kind::ReleasedCSpace, 0, &[]);
        let alone = vec![4099 * 4096];
        owner.donations = vec![vec![pages.clone(), vec![], alone.clone()]];
        let fake = Fake::new(&[(1, owner)], 1);
        let mut future = pin!(teardown(fake, Object(address(1))));
        let mut pauses = 0u32;
        let done = loop
        {
            match future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(done) => break done,
                Poll::Pending => pauses += 1,
            }
        };
        let mut sorted = pages;
        sorted.sort_unstable();
        assert!(
            done.objects[&1].donations[0] == [sorted, vec![], alone],
            "{count} pages are out of order"
        );
        // Each pass over n pages takes 2n steps, and there are about log2 n.
        let reads = done.link_reads.load(Ordering::Relaxed);
        let log2 = count.checked_ilog2().unwrap_or(0) as usize;
        assert!(
            reads <= 2 * (count + 1) * (log2 + 2),
            "{count} pages: {reads}"
        );
        assert!(
            u64::from(pauses) + 1 >= reads as u64 / u64::from(SORT_BATCH),
            "{count} pages: {pauses} pauses for {reads} steps"
        );
    }
}

// Guards: a count of the sort's steps that starts again with each donation, so
// that a group of many donations, each with few kept pages, is sorted in one poll.
#[test]
fn the_sorts_of_a_group_share_one_bound_a_poll()
{
    const DONATIONS: usize = 126;
    const KEPT: usize = 20;
    let mut owner = model(Kind::ReleasedCSpace, 0, &[]);
    let kept = |donation: usize| (1..=KEPT).rev().map(move |i| (donation * 64 + i) * 4096);
    owner.donations = vec![(0..DONATIONS).map(|d| kept(d).collect()).collect()];
    let fake = Fake::new(&[(1, owner)], 1);
    let reads = Arc::clone(&fake.link_reads);
    let mut future = pin!(teardown(fake, Object(address(1))));
    let mut polls = Vec::new();
    while future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending()
    {
        polls.push(reads.swap(0, Ordering::Relaxed));
    }
    let most = polls.iter().copied().max().unwrap();
    assert!(
        most <= SORT_BATCH as usize,
        "{most} steps of the sort in one poll"
    );
    // The sort of one donation's pages ends well within one poll's bound.
    let all: usize = polls.iter().sum();
    assert!(all / DONATIONS < SORT_BATCH as usize && all > 8 * SORT_BATCH as usize);
}

/// Poll the future of the type `f` returns at `at`.
///
/// # Safety
/// `at` holds one, which never moves.
unsafe fn poll_at<F: Future>(_: fn(Fake, Object) -> F, at: *mut F) -> Poll<F::Output>
{
    // SAFETY: caller contract.
    let future = unsafe { &mut *at };
    // SAFETY: as above.
    unsafe { Pin::new_unchecked(future) }.poll(&mut Context::from_waker(Waker::noop()))
}

/// Drop the future of the type `f` returns at `at`.
///
/// # Safety
/// `at` holds one, which is not used again.
unsafe fn drop_at<F>(_: fn(Fake, Object) -> F, at: *mut F)
{
    // SAFETY: caller contract.
    unsafe { core::ptr::drop_in_place(at) };
}

// Guards: a pause at which the state depends on who polls: the future lies in
// memory of its own, each poll comes from the thread whose turn it is, and the
// memory goes back after the last one, once the future is dropped in place.
#[test]
fn a_teardown_ends_the_same_whoever_polls_it_and_frees_its_memory_last()
{
    use core::mem::MaybeUninit;
    use std::sync::Mutex;

    /// The future's place, reached by whoever has the lock.
    struct Place<F>(NonNull<MaybeUninit<F>>);
    // SAFETY: the model holds plain data, and one thread at a time reaches it.
    unsafe impl<F> Send for Place<F> {}

    let objects = [
        (1, model(Kind::CSpace, 0, &[2, 3])),
        (2, model(Kind::CSpace, 1, &[4])),
        (3, model(Kind::Thread, 1, &[])),
        (4, model(Kind::Waited, 1, &[])),
    ];
    let (alone, pauses) = run(Fake::new(&objects, 3), 1, || {});
    // Which thread makes a step: each in turn, or one from a given step on.
    for change in 0..=pauses + 1
    {
        let future = teardown(Fake::new(&objects, 3), Object(address(1)));
        let place = NonNull::from(Box::leak(Box::new(MaybeUninit::new(future))));
        let shared = Mutex::new((Some(Place(place)), 0usize, None));
        let drive = |mine: fn(usize, usize) -> bool| {
            loop
            {
                let mut turn = shared.lock().unwrap();
                let (place, step, done) = &mut *turn;
                let Some(Place(at)) = place
                else
                {
                    return;
                };
                if !mine(*step, change)
                {
                    drop(turn);
                    std::thread::yield_now();
                    continue;
                }
                *step += 1;
                let future = at.as_ptr().cast();
                // SAFETY: the future lies at `at` until it is dropped below, and
                // never moves.
                let polled = unsafe { poll_at(teardown::<Fake>, future) };
                if let Poll::Ready(fake) = polled
                {
                    // SAFETY: over, and polled no more.
                    unsafe { drop_at(teardown::<Fake>, future) };
                    // SAFETY: leaked from a Box above; nothing is left in it.
                    drop(unsafe { Box::from_raw(at.as_ptr()) });
                    *place = None;
                    *done = Some(fake);
                }
            }
        };
        std::thread::scope(|threads| {
            threads.spawn(|| drive(|step, change| step < change && step % 2 == 0));
            threads.spawn(|| drive(|step, change| step >= change || step % 2 == 1));
        });
        let (_, steps, done) = shared.into_inner().unwrap();
        assert_eq!(steps, pauses + 1);
        assert_eq!(done.unwrap().made, alone.made);
    }
}
