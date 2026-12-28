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

#![cfg_attr(not(test), no_std)]

use core::future::Future;
use core::pin::{Pin, pin};
use core::ptr::NonNull;
use core::task::{Context, Poll};

#[cfg(test)]
mod tests;

/// An object at refcount 0, or an endpoint a reference still holds
/// ([`Released::Unreceived`]), by its address. The crate only hands it back.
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
    /// It runs no more, and its death observers are taken
    /// ([`Steps::release_observers`]).
    Yes,
    /// The kernel left its teardown to another: it is the running thread, or the
    /// running thread was itself stopped while it waited for this one.
    GivenAway,
}

/// The kernel's steps. Each does a bounded part of a teardown, holds nothing
/// when it returns, and keeps its own place in a walk until the walk is done.
pub trait Steps
{
    /// What a teardown leaves to whoever makes its last step.
    type Left;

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

    /// Stop `thread` and take it out of every wait.
    fn stop_thread(&mut self, thread: Object) -> Stopped;
    /// Free `thread`, whose observers are released.
    fn free_thread(&mut self, thread: Object);
    /// Release a batch of the observers taken last.
    fn release_observers(&mut self) -> Step;

    /// Release a batch of `source`'s waiters, and of its members.
    fn release_waiters(&mut self, source: Object) -> Step;
    /// Release the reference that came with [`Released::Unreceived`].
    fn release_reference(&mut self, endpoint: Object);
    /// Clear a batch of the storage of `source`, which nothing uses any more.
    fn clear_storage(&mut self, source: Object) -> Step;
    /// Free an object in one step.
    fn free(&mut self, object: Object);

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
                Kind::Thread =>
                {
                    pace.next().await;
                    if s.stop_thread(object) == Stopped::Yes
                    {
                        walk!(pace, s.release_observers());
                        pace.next().await;
                        s.free_thread(object);
                    }
                }
                Kind::Waited =>
                {
                    walk!(pace, s.release_waiters(object));
                    walk!(pace, s.clear_storage(object));
                    pace.next().await;
                    s.free(object);
                }
                Kind::Plain =>
                {
                    pace.next().await;
                    s.free(object);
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
                walk!(pace, s.release_waiters(endpoint));
                s.release_reference(endpoint);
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
        while let Some(kept) = s.kept_pages(at)
        {
            if let Some(kept) = kept
            {
                let sorted = Apart(pin!(sort(s, pace, kept))).await;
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
/// new first page: a merge of ever longer sorted runs, in place.
async fn sort<S: Steps>(s: &mut S, pace: &mut Pace, first: Page) -> Page
{
    let mut first = first;
    let mut steps = 0u32;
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
                steps = paced(pace, steps).await;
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
                steps = paced(pace, steps).await;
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
async fn paced(pace: &mut Pace, steps: u32) -> u32
{
    if steps < SORT_BATCH
    {
        return steps.saturating_add(1);
    }
    pace.next().await;
    1
}
