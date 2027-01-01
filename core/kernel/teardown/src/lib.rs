// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/teardown/src/lib.rs

//! The order in which the kernel tears down an object whose last reference is
//! gone, and everything that leaves unreferenced, as one future
//! ([`teardown`]) that pauses between two bounded steps.
//!
//! Every step is the kernel's, a method of [`Steps`]: it takes and returns
//! plain values, holds no lock past its return, and does work no client
//! chooses the length of. This crate holds only their order and the pauses, so
//! it can name no kernel lock and no hold can be kept across a pause. The
//! kernel polls the future one step at a time and does what it likes between
//! two polls (core/kernel/docs/capability-internals.md § Teardown). A pause
//! registers no waker: whoever drives the future polls it again.
//!
//! The future neither allocates nor recurses: an object another's teardown
//! leaves unreferenced goes on the kernel's stack of such objects
//! ([`Steps::next`]) and is torn down by the same loop, a capability space
//! held in a capability space among them.
//!
//! An object to which no thread is bound needs no future: where its teardown
//! stands is a [`Place`] of a few words, which the kernel keeps where it likes
//! and takes on a step at a time ([`Place::step`]). The future goes through the
//! same places, so their order is written once.

#![cfg_attr(not(test), no_std)]

use core::future::Future;
use core::pin::{Pin, pin};
use core::ptr::NonNull;
use core::task::{Context, Poll};

#[cfg(test)]
mod tests;

/// An object at refcount 0, or an endpoint that a reference the teardown gives
/// up still holds ([`Kind::Ended`], [`Kind::Unreceived`]), by its address. The
/// crate only hands it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object(pub NonNull<()>);

/// An arena page a dead capability space keeps, by its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page(pub NonNull<()>);

/// How an object is torn down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind
{
    /// A capability space with its slots.
    CSpace,
    /// A capability space whose slots are released, with its memory left.
    ReleasedCSpace,
    /// An address space.
    AddressSpace,
    /// A thread.
    Thread,
    /// An object with waiters or storage its maker sized: an event queue, a
    /// wait set, a notification.
    Waited,
    /// An object freed in one step.
    Plain,
    /// An endpoint that is still referenced and can still be received on, whose
    /// receives a cut ended.
    Ended,
    /// An endpoint that is still referenced and that no thread can receive on
    /// again.
    Unreceived,
}

/// Whether a walk has a batch left. One that returned [`Self::Done`] starts
/// from its beginning when it is called again.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    More,
    Done,
}

/// What one batch of a capability space's slots left to do.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released
{
    More,
    Done,
    /// The slot just released held the last capability that could receive on
    /// this endpoint. Its reference is still held, for the release of the
    /// endpoint's waiters; slots are left.
    Unreceived(Object),
}

/// What became of a thread under teardown.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped
{
    /// It runs no more, and nothing observes its death.
    Yes,
    /// It runs no more, and its death observers are to be released
    /// ([`Objects::release_thread_observers`]).
    Observed,
    /// The kernel left its teardown to another: it is the running thread, or the
    /// running thread was itself stopped while it waited for this one.
    GivenAway,
}

/// The kernel's steps for the objects to which no thread is bound. Each does a
/// bounded part of a teardown and holds nothing when it returns. A walk keeps its
/// place in the `at` it is given, which is 0 when it begins, or in the object.
///
/// A teardown that is begun again on an object that an earlier one left at a
/// pause ends it the same way: a walk finds what is left of what it walks, and a
/// step that was made finds nothing to do.
pub trait Objects
{
    /// Stop `thread` and take it out of every wait.
    fn stop_thread(&mut self, thread: Object) -> Stopped;
    /// Release a batch of the observers of `thread`, which is stopped.
    fn release_thread_observers(&mut self, thread: Object) -> Step;
    /// Free `thread`, whose observers are released.
    fn free_thread(&mut self, thread: Object);

    /// Wake a batch of the receivers whose receives on `endpoint` had been ended
    /// when the walk began.
    fn wake_receivers(&mut self, endpoint: Object, at: &mut u64) -> Step;
    /// Release a batch of `source`'s waiters, and of its members. A batch can
    /// find none and still not be the last.
    fn release_waiters(&mut self, source: Object, at: &mut u64) -> Step;
    /// Release the teardown's reference on `endpoint`; returns whether it was the
    /// last.
    fn release_reference(&mut self, endpoint: Object) -> bool;
    /// Release the teardown's reference on `endpoint`, whose capability had been
    /// sent and whose ended receivers are woken. When no thread can receive on it
    /// again, its other waiters are the kernel's to release first. When the
    /// reference was the last, the endpoint and what it leaves unreferenced
    /// are the kernel's to tear down, for a thread that did not make them.
    fn release_sent(&mut self, endpoint: Object);
    /// Whether `source` has storage that is cleared before its free.
    fn has_storage(&self, source: Object) -> bool;
    /// Clear a batch of the storage of `source`, which nothing uses any more.
    fn clear_storage(&mut self, source: Object, at: &mut u64) -> Step;
    /// Free an object in one step.
    fn free(&mut self, object: Object);
}

/// What the next step of an object's teardown is, in the order of the steps.
///
/// Two things are over before the first of them, and so before the first pause at
/// which a delete can leave the rest to others: the receives made through a freed
/// capability are cut, so that no call is given to one, and what a revoke waits
/// for is no longer counted (core/kernel/docs/capability-internals.md § What a
/// Leaving Capability Owes). What is left is only the wakes of those receivers,
/// the release of the waiters, and the teardown. A device object is never torn
/// down here while a mapping or a binding made through it is left: that goes with
/// its capability, inside the count, without a pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase
{
    /// Wake the receivers whose receives were ended, then release the endpoint's
    /// reference.
    Receivers,
    /// [`Self::Receivers`], of an endpoint whose capability had been sent.
    SentReceivers,
    /// Release the waiters of an endpoint nobody can receive on, then its
    /// reference.
    Unreceived,
    Stop,
    Observers,
    FreeThread,
    Waiters,
    Storage,
    Free,
}

/// Where the teardown of one object stands between two steps.
///
/// It can be dropped at any pause: a teardown that starts from the object, at its
/// first phase ([`Self::first`]), goes on with what is left.
#[derive(Debug, PartialEq, Eq)]
pub struct Place
{
    object: Object,
    /// The place of the walk under way; 0 when none is.
    at: u64,
    phase: Phase,
}

impl Place
{
    const fn at(object: Object, phase: Phase) -> Self
    {
        Self {
            object,
            at: 0,
            phase,
        }
    }

    /// The first place of the teardown of `object`, which is of `kind`; `None` for
    /// a capability space and an address space, whose teardown needs the future
    /// ([`teardown`]).
    #[must_use]
    pub const fn first(object: Object, kind: Kind) -> Option<Self>
    {
        let phase = match kind
        {
            Kind::CSpace | Kind::ReleasedCSpace | Kind::AddressSpace => return None,
            Kind::Thread => Phase::Stop,
            Kind::Waited => Phase::Waiters,
            Kind::Plain => Phase::Free,
            Kind::Ended => Phase::Receivers,
            Kind::Unreceived => Phase::Unreceived,
        };
        Some(Self::at(object, phase))
    }

    /// The place at which the receivers of `endpoint` are to be woken whose
    /// receives the free of a sent capability ended.
    #[must_use]
    pub const fn sent_receivers(endpoint: Object) -> Self
    {
        Self::at(endpoint, Phase::SentReceivers)
    }

    /// The object under teardown.
    #[must_use]
    pub const fn object(&self) -> Object
    {
        self.object
    }

    /// Make the next step. After [`Step::Done`] the object is gone, or its
    /// reference is, and the place is not used again.
    pub fn step<S: Objects>(&mut self, s: &mut S) -> Step
    {
        let object = self.object;
        let next = match self.phase
        {
            Phase::Receivers | Phase::SentReceivers =>
            {
                if s.wake_receivers(object, &mut self.at) == Step::More
                {
                    return Step::More;
                }
                if self.phase == Phase::SentReceivers
                {
                    s.release_sent(object);
                }
                else if s.release_reference(object)
                {
                    s.free(object);
                }
                return Step::Done;
            }
            Phase::Unreceived =>
            {
                if s.release_waiters(object, &mut self.at) == Step::More
                {
                    return Step::More;
                }
                if s.release_reference(object)
                {
                    s.free(object);
                }
                return Step::Done;
            }
            Phase::Stop => match s.stop_thread(object)
            {
                Stopped::Yes => Phase::FreeThread,
                Stopped::Observed => Phase::Observers,
                Stopped::GivenAway => return Step::Done,
            },
            Phase::Observers =>
            {
                if s.release_thread_observers(object) == Step::More
                {
                    return Step::More;
                }
                Phase::FreeThread
            }
            Phase::FreeThread =>
            {
                s.free_thread(object);
                return Step::Done;
            }
            Phase::Waiters =>
            {
                if s.release_waiters(object, &mut self.at) == Step::More
                {
                    return Step::More;
                }
                if !s.has_storage(object)
                {
                    s.free(object);
                    return Step::Done;
                }
                Phase::Storage
            }
            Phase::Storage =>
            {
                if s.clear_storage(object, &mut self.at) == Step::More
                {
                    return Step::More;
                }
                Phase::Free
            }
            Phase::Free =>
            {
                s.free(object);
                return Step::Done;
            }
        };
        *self = Self::at(object, next);
        Step::More
    }
}

/// The kernel's steps for a capability or address space, and for everything it
/// leaves unreferenced. Each does a bounded part of a teardown, holds nothing
/// when it returns, and keeps its own place in a walk until the walk is done.
pub trait Steps
{
    /// What a teardown leaves to whoever makes its last step.
    type Left;
    /// The steps for the other objects.
    type Objects: Objects;

    fn objects(&mut self) -> &mut Self::Objects;

    /// Take the object left unreferenced most recently off the stack.
    fn next(&mut self) -> Option<Object>;
    fn kind(&self, object: Object) -> Kind;

    /// Stop the threads bound to a capability or address space, and wait until
    /// none is on a CPU. [`Step::More`] also when the running thread was
    /// stopped itself, and so cannot wait: whoever polls next goes on.
    fn stop_bound(&mut self, space: Object) -> Step;

    /// Free the port-binding tables the threads bound to `cspace` hold.
    fn free_port_tables(&mut self, cspace: Object) -> Step;
    /// Free the next slot that holds a device capability, and its object.
    fn free_device_slot(&mut self, cspace: Object) -> Step;
    /// Take a batch of slots out of the derivation forest; with the last one
    /// the space leaves the registry.
    fn drain(&mut self, cspace: Object) -> Step;
    /// Put `cspace` back on the stack, a [`Kind::ReleasedCSpace`] from here
    /// on, beneath what its slots leave unreferenced.
    fn requeue(&mut self, cspace: Object);
    /// Release a batch of the slots' references.
    fn release_slots(&mut self, cspace: Object) -> Released;
    /// Drop the slots' directory and give its id back.
    fn drop_slots(&mut self, cspace: Object);
    /// Part a batch of the arena's pages from the space, listing with its
    /// donation each page that a live body keeps.
    fn part_pages(&mut self, cspace: Object) -> Step;
    /// Release the teardown's hold on a batch of the kept pages.
    fn release_kept(&mut self) -> Step;

    /// Wait until no CPU has the address space loaded and give its tag back.
    /// [`Step::More`] as for [`Self::stop_bound`].
    fn unload(&mut self, aspace: Object) -> Step;
    /// Lower the map counts of a batch of the frames it maps.
    fn release_frames(&mut self, aspace: Object) -> Step;
    /// Drop the address space, whose tables go with its donations, and take
    /// its death observers.
    fn drop_aspace(&mut self, aspace: Object);

    /// Release a batch of the observers taken last.
    fn release_observers(&mut self) -> Step;

    /// Go on to the next group of the donations `owner` was funded by, those
    /// that share a Memory object; `false` once every group has gone back.
    /// The one that holds `owner` is the last.
    fn next_donations(&mut self, owner: Object) -> bool;
    /// The kept pages of the group's donation number `at`, or `None` past the
    /// last donation.
    fn kept_pages(&mut self, at: usize) -> Option<Option<Page>>;
    fn set_kept_pages(&mut self, at: usize, first: Option<Page>);
    fn page_after(&self, page: Page) -> Option<Page>;
    fn set_page_after(&mut self, page: Page, next: Option<Page>);
    /// Give a batch of the group's kept pages a lease of their own on the
    /// Memory object.
    fn lease_kept(&mut self) -> Step;
    /// Clear a batch of what the group gives back.
    fn clear_donations(&mut self) -> Step;
    /// Give a batch of the group's page runs back.
    fn free_donations(&mut self) -> Step;
    /// Release the references the group's donations held.
    fn release_donations(&mut self);

    /// Give out what is left to do once every object is torn down. Called once,
    /// last.
    fn left(&mut self) -> Self::Left;
}

/// Steps of the sort of kept pages between two pauses. A step reads one or two
/// pages' links and writes one.
pub const SORT_BATCH: u32 = 256;

/// Pauses before every step but the first, so that a teardown of one step
/// never pauses and each poll makes one step.
struct Pace(bool);

impl Pace
{
    fn next(&mut self) -> Pause
    {
        Pause(!core::mem::replace(&mut self.0, true))
    }
}

/// Pending once, unless it holds `true`.
struct Pause(bool);

impl Future for Pause
{
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()>
    {
        if core::mem::replace(&mut self.0, true)
        {
            Poll::Ready(())
        }
        else
        {
            Poll::Pending
        }
    }
}

/// Repeat a step until it is done, each time after a pause.
macro_rules! walk {
    ($pace:expr, $step:expr) => {
        loop
        {
            $pace.next().await;
            if $step == Step::Done
            {
                break;
            }
        }
    };
}

/// The future at `.0`, polled in a stack frame of its own, so that the frames
/// of a poll are each as large as one function's part.
struct Apart<'a, F>(Pin<&'a mut F>);

impl<F: Future> Future for Apart<'_, F>
{
    type Output = F::Output;

    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output>
    {
        self.0.as_mut().poll(cx)
    }
}

/// Tear down `first` and every object that leaves unreferenced, one step a
/// poll, and return what the steps leave ([`Steps::left`]).
///
/// `steps` stays at one address from the first poll to the end.
#[expect(
    clippy::manual_async_fn,
    reason = "an async fn's future holds a by-value argument twice"
)]
pub fn teardown<S: Steps>(mut steps: S, first: Object) -> impl Future<Output = S::Left>
{
    async move {
        let s = &mut steps;
        let mut pace = Pace(false);
        let mut object = first;
        loop
        {
            match s.kind(object)
            {
                Kind::CSpace => Apart(pin!(cspace(s, &mut pace, object))).await,
                Kind::ReleasedCSpace =>
                {
                    walk!(pace, s.part_pages(object));
                    Apart(pin!(donations(s, &mut pace, object))).await;
                    walk!(pace, s.release_kept());
                }
                Kind::AddressSpace =>
                {
                    walk!(pace, s.stop_bound(object));
                    walk!(pace, s.unload(object));
                    walk!(pace, s.release_frames(object));
                    pace.next().await;
                    s.drop_aspace(object);
                    walk!(pace, s.release_observers());
                    Apart(pin!(donations(s, &mut pace, object))).await;
                }
                kind @ (Kind::Thread
                | Kind::Waited
                | Kind::Plain
                | Kind::Ended
                | Kind::Unreceived) =>
                {
                    if let Some(mut place) = Place::first(object, kind)
                    {
                        walk!(pace, place.step(s.objects()));
                    }
                }
            }
            let Some(next) = s.next()
            else
            {
                return s.left();
            };
            object = next;
        }
    }
}

/// A capability space up to the release of its slots; its memory goes back
/// once what they held is torn down ([`Steps::requeue`]).
async fn cspace<S: Steps>(s: &mut S, pace: &mut Pace, cspace: Object)
{
    walk!(pace, s.stop_bound(cspace));
    walk!(pace, s.free_port_tables(cspace));
    // While they are in the forest: a revoke of an ancestor reaches the
    // device capabilities until each has gone with its mappings and bindings.
    walk!(pace, s.free_device_slot(cspace));
    walk!(pace, s.drain(cspace));
    s.requeue(cspace);
    loop
    {
        pace.next().await;
        match s.release_slots(cspace)
        {
            Released::More =>
            {}
            Released::Done => break,
            Released::Unreceived(endpoint) =>
            {
                let mut waiters = Place::at(endpoint, Phase::Unreceived);
                walk!(pace, waiters.step(s.objects()));
            }
        }
    }
    s.drop_slots(cspace);
}

/// Every donation `owner` was funded by, group by group, but for the pages
/// that live bodies keep.
async fn donations<S: Steps>(s: &mut S, pace: &mut Pace, owner: Object)
{
    loop
    {
        pace.next().await;
        if !s.next_donations(owner)
        {
            return;
        }
        let mut at = 0;
        // Over the sorts of the group: many short ones pause as one long one does.
        let mut steps = 0;
        while let Some(kept) = s.kept_pages(at)
        {
            if let Some(kept) = kept
            {
                let sorted = Apart(pin!(sort(s, pace, &mut steps, kept))).await;
                s.set_kept_pages(at, Some(sorted));
            }
            at = at.saturating_add(1);
        }
        walk!(pace, s.lease_kept());
        walk!(pace, s.clear_donations());
        walk!(pace, s.free_donations());
        s.release_donations();
    }
}

/// Sort the list that starts at `first` by address, ascending, and return its
/// new first page: a merge of ever longer sorted runs, in place. `steps` counts
/// the steps since the last pause.
async fn sort<S: Steps>(s: &mut S, pace: &mut Pace, steps: &mut u32, first: Page) -> Page
{
    let mut first = first;
    let mut run = 1usize;
    loop
    {
        let mut tail: Option<Page> = None;
        let mut rest = Some(first);
        let mut merges = 0usize;
        while let Some(start) = rest
        {
            merges = merges.saturating_add(1);
            // `left` is a run of at most `run` pages from `start`, `right` the
            // one after it.
            let mut left = Some(start);
            let mut right = Some(start);
            let mut left_pages = 0usize;
            while left_pages < run
                && let Some(page) = right
            {
                paced(pace, steps).await;
                right = s.page_after(page);
                left_pages = left_pages.saturating_add(1);
            }
            let mut right_pages = run;
            loop
            {
                let from_left = left.filter(|_| left_pages != 0);
                let from_right = right.filter(|_| right_pages != 0);
                let lower = match (from_left, from_right)
                {
                    (None, None) => break,
                    (Some(l), Some(r)) if r.0 < l.0 => r,
                    (Some(l), _) => l,
                    (None, Some(r)) => r,
                };
                paced(pace, steps).await;
                if from_left == Some(lower)
                {
                    left = s.page_after(lower);
                    left_pages = left_pages.saturating_sub(1);
                }
                else
                {
                    right = s.page_after(lower);
                    right_pages = right_pages.saturating_sub(1);
                }
                match tail.replace(lower)
                {
                    Some(last) => s.set_page_after(last, Some(lower)),
                    None => first = lower,
                }
            }
            rest = right;
        }
        if let Some(last) = tail
        {
            s.set_page_after(last, None);
        }
        if merges <= 1
        {
            return first;
        }
        run = run.saturating_mul(2);
    }
}

/// Count a step of the sort, after a pause when a batch is full.
async fn paced(pace: &mut Pace, steps: &mut u32)
{
    if *steps == SORT_BATCH
    {
        pace.next().await;
        *steps = 0;
    }
    *steps = steps.saturating_add(1);
}
