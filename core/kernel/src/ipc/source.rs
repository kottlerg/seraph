// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/source.rs

//! What the objects a thread waits on share.
//!
//! An endpoint, a notification, an event queue and a wait set each start with
//! a [`SourceHeader`]: the lock that serialises the object and the queue of
//! the threads blocked on it. A pointer to any of the four states is a pointer
//! to its header, so a thread's binding (`blocked_on_object`) reaches the lock
//! and the queue with no knowledge of the type.
//!
//! The three that can be a member of a wait set also hold a [`WaitSetLink`]
//! and a level, a counter or bitmask that is non-zero while the object is
//! ready. Where the two lie differs by type, because the endpoint keeps the
//! fields of its call path in one cache line and the states keep their retype
//! sizes; a [`SourceShape`] states both offsets, each type's is a constant of
//! its [`WaitSource`] implementation, and a [`Source`] is a header with its
//! shape. The wait set works on those alone.

use crate::sync::atomic::{AtomicU8, AtomicU32, AtomicU64};
use core::sync::atomic::Ordering;

use crate::ipc::WaitQueue;
use crate::ipc::wait_set::WaitSetState;
use crate::sync::Spinlock;

/// The first field of every object a thread waits on.
#[repr(C)]
pub struct SourceHeader
{
    /// Serialises the object: its queues, its link, and every other field that
    /// changes after construction and is not atomic.
    pub lock: Spinlock,
    /// The threads blocked on the object, in arrival order: an endpoint's
    /// senders (its receivers wait in `EndpointState::recv`), and every
    /// waiter of the others. Protected by `lock`.
    pub waiters: WaitQueue,
}

impl SourceHeader
{
    /// A free lock and an empty queue.
    pub const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            waiters: WaitQueue::new(),
        }
    }
}

/// An object's registration with the wait set it is a member of, if any.
///
/// Packed to four bytes, so that a state can place a 32-bit field after it in
/// the same 16 bytes.
#[repr(C, packed(4))]
pub struct WaitSetLink
{
    /// The wait set, or null. Protected by the object's `lock`, and changed
    /// only with the set's member, under both locks.
    set: *mut WaitSetState,
    /// Index of the object's entry in the set's members. Protected as `set`.
    member: u16,
    /// Non-zero when a waiter or a wait set is registered. A notification's
    /// sender reads it without the lock (`notification_send`), and no other
    /// type's code does. Written under `lock`.
    pub observed: AtomicU8,
}

impl WaitSetLink
{
    /// The link of an object in no wait set.
    pub const fn new() -> Self
    {
        Self {
            set: core::ptr::null_mut(),
            member: 0,
            observed: AtomicU8::new(0),
        }
    }

    /// The wait set the object is a member of, and its index there. The caller
    /// holds the object's lock.
    pub fn get(&self) -> Option<(*mut WaitSetState, u16)>
    {
        let set = self.set;
        (!set.is_null()).then_some((set, self.member))
    }

    /// Republish `observed`: set while the object is in a wait set, or while
    /// it has a waiter (`waiting`). The caller holds the object's lock.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`waiting` is data: whether the object's waiter queue holds a thread"
    )]
    pub fn refresh_observed(&self, waiting: bool)
    {
        self.observed
            .store(u8::from(waiting || self.get().is_some()), Ordering::Relaxed);
    }
}

/// The width of a source's level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LevelWidth
{
    /// An `AtomicU32`.
    U32,
    /// An `AtomicU64`.
    U64,
}

/// Where a type's link and level lie, in bytes from its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceShape
{
    /// Offset of the [`WaitSetLink`].
    link: u8,
    /// Offset of the level.
    level: u8,
    /// The atomic the level is.
    width: LevelWidth,
}

impl SourceShape
{
    /// The shape of a vacant member, which names no object.
    pub const NONE: Self = Self::new(0, 0, LevelWidth::U32);

    /// The shape of a type whose link is at `link` and whose level is at
    /// `level`, an atomic of `width`. Evaluated at compile time, where an
    /// offset past 255 fails the build.
    pub const fn new(link: usize, level: usize, width: LevelWidth) -> Self
    {
        assert!(link <= u8::MAX as usize && level <= u8::MAX as usize);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "both offsets are at most 255, asserted above"
        )]
        Self {
            link: link as u8,
            level: level as u8,
            width,
        }
    }
}

/// An object that can be a member of a wait set.
///
/// # Safety
/// The type is `repr(C)` and starts with a [`SourceHeader`]. `SHAPE` names the
/// offsets of a `WaitSetLink` and of an atomic of the stated width, both
/// inside the type.
pub unsafe trait WaitSource
{
    /// Where the type's link and level lie.
    const SHAPE: SourceShape;
}

/// An object that can be a member of a wait set, its type erased.
#[derive(Clone, Copy, Debug)]
pub struct Source
{
    header: *mut SourceHeader,
    shape: SourceShape,
}

impl PartialEq for Source
{
    /// Two sources are the same object when their headers are.
    fn eq(&self, other: &Self) -> bool
    {
        core::ptr::eq(self.header, other.header)
    }
}

impl Source
{
    /// The source `state` is.
    pub const fn of<T: WaitSource>(state: *mut T) -> Self
    {
        Self {
            header: state.cast(),
            shape: T::SHAPE,
        }
    }

    /// The source a wait-set member recorded as its header and shape.
    pub const fn from_parts(header: *mut SourceHeader, shape: SourceShape) -> Self
    {
        Self { header, shape }
    }

    /// The header and the shape, as a wait-set member records them.
    pub const fn parts(self) -> (*mut SourceHeader, SourceShape)
    {
        (self.header, self.shape)
    }

    /// This source when `mask` is all ones, and one with a null header when it
    /// is zero, selected as data, so that a mispredicted path past a check
    /// reaches null (core/kernel/docs/transient-execution.md).
    pub fn select(self, mask: usize) -> Self
    {
        Self {
            header: crate::arch::nospec::select_ptr(mask, self.header, core::ptr::null_mut()),
            shape: self.shape,
        }
    }

    /// The object's lock.
    ///
    /// # Safety
    /// The object is live for `'a`.
    pub unsafe fn lock<'a>(self) -> &'a Spinlock
    {
        // SAFETY: header is the live object's (contract).
        unsafe { &(*self.header).lock }
    }

    fn link_ptr(self) -> *mut WaitSetLink
    {
        self.header
            .wrapping_byte_add(usize::from(self.shape.link))
            .cast()
    }

    /// Whether the object has something for a waiter: an endpoint a queued
    /// sender, a notification a bit, an event queue an entry. Takes no lock:
    /// the Acquire load pairs with the Release stores of the level
    /// (core/kernel/docs/scheduling-internals.md § Atomic Ordering
    /// Invariants).
    ///
    /// # Safety
    /// The object is live.
    pub unsafe fn is_ready(self) -> bool
    {
        let level = self.header.wrapping_byte_add(usize::from(self.shape.level));
        if self.shape.width == LevelWidth::U64
        {
            // SAFETY: a live object's level is an AtomicU64 at this offset
            // (WaitSource's contract).
            unsafe { (*level.cast::<AtomicU64>()).load(Ordering::Acquire) != 0 }
        }
        else
        {
            // SAFETY: as above, an AtomicU32.
            unsafe { (*level.cast::<AtomicU32>()).load(Ordering::Acquire) != 0 }
        }
    }

    /// The wait set the object is a member of, and its index there.
    ///
    /// # Safety
    /// The object is live and the caller holds its lock.
    pub unsafe fn link(self) -> Option<(*mut WaitSetState, u16)>
    {
        // SAFETY: a live object's link is at this offset (WaitSource's
        // contract), and its held lock serialises it.
        unsafe { (*self.link_ptr()).get() }
    }

    /// Record that the object is member `member` of `set`.
    ///
    /// # Safety
    /// As [`link`][Self::link], and the caller has installed the member.
    pub unsafe fn set_link(self, set: *mut WaitSetState, member: u16)
    {
        let link = self.link_ptr();
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "both writes are to the link, which the held lock serialises"
        )]
        // SAFETY: as in link.
        unsafe {
            (*link).set = set;
            (*link).member = member;
        }
    }

    /// Record that the object is in no wait set, so its arrivals notify none.
    ///
    /// # Safety
    /// As [`link`][Self::link].
    pub unsafe fn clear_link(self)
    {
        // SAFETY: this function's contract.
        unsafe { self.set_link(core::ptr::null_mut(), 0) };
        // SAFETY: this function's contract.
        unsafe { self.refresh_observed() };
    }

    /// Announce a registration in progress: a send that starts after this
    /// takes the object's lock, and so waits for the registration to end,
    /// and a level raised before it is seen by a [`is_ready`][Self::is_ready]
    /// after it (the Dekker pair of core/kernel/docs/scheduling-internals.md
    /// § Atomic Ordering Invariants). Ended by
    /// [`set_link`][Self::set_link], or by
    /// [`refresh_observed`][Self::refresh_observed] when no member was
    /// installed.
    ///
    /// # Safety
    /// As [`link`][Self::link].
    pub unsafe fn announce(self)
    {
        // SAFETY: as in link; `observed` is an atomic byte.
        unsafe { (*self.link_ptr()).observed.store(1, Ordering::Relaxed) };
        core::sync::atomic::fence(Ordering::SeqCst);
    }

    /// Republish `observed` from the waiters and the link.
    ///
    /// # Safety
    /// As [`link`][Self::link].
    pub unsafe fn refresh_observed(self)
    {
        // SAFETY: the object is live, and its held lock serialises the queue.
        let waiting = unsafe { !(*self.header).waiters.is_empty() };
        // SAFETY: as in link.
        unsafe { (*self.link_ptr()).refresh_observed(waiting) };
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::ipc::endpoint::EndpointState;
    use crate::ipc::event_queue::EventQueueState;
    use crate::ipc::notification::NotificationState;

    /// Drive every operation of a `Source` over `state`, whose level `raise`
    /// makes non-zero, and check each through the type's own fields.
    fn check<T: WaitSource>(
        mut state: T,
        raise: impl Fn(&T),
        link: impl Fn(&T) -> &WaitSetLink,
        lock: impl Fn(&T) -> &Spinlock,
    )
    {
        let source = Source::of(&raw mut state);
        let mut set = 0u64;
        let set = (&raw mut set).cast::<WaitSetState>();
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "each operation relies on the one invariant the comment states"
        )]
        // SAFETY: state outlives source, and no other thread reaches it.
        unsafe {
            assert!(core::ptr::eq(source.lock(), lock(&state)));
            assert!(!source.is_ready());
            raise(&state);
            assert!(source.is_ready());

            assert_eq!(source.link(), None);
            source.announce();
            assert_eq!(link(&state).observed.load(Ordering::Relaxed), 1);
            source.refresh_observed();
            assert_eq!(link(&state).observed.load(Ordering::Relaxed), 0);
            source.set_link(set, 7);
            assert_eq!(link(&state).get(), Some((set, 7)));
            source.refresh_observed();
            assert_eq!(link(&state).observed.load(Ordering::Relaxed), 1);
            source.clear_link();
            assert_eq!(link(&state).get(), None);
            assert_eq!(link(&state).observed.load(Ordering::Relaxed), 0);
            assert!(source.is_ready(), "the link's writes reached the level");
        }
    }

    // Defect caught: a shape that names another field than the type's link or
    // level, so a wait set reads or writes the wrong one.
    #[test]
    fn a_source_reaches_the_fields_of_its_type()
    {
        check(
            EndpointState::new(),
            |s| s.send_nonempty.store(1, Ordering::Release),
            |s| &s.link,
            |s| &s.header.lock,
        );
        // A bit above the low 32, which a level read as 32 bits misses.
        check(
            NotificationState::new(),
            |s| s.bits.store(1 << 40, Ordering::Release),
            |s| &s.link,
            |s| &s.header.lock,
        );
        check(
            // SAFETY: a queue of capacity 0 whose ring no test operation reads.
            unsafe { EventQueueState::new(0, core::ptr::dangling_mut()) },
            |s| s.count.store(1, Ordering::Release),
            |s| &s.link,
            |s| &s.header.lock,
        );
    }
}
