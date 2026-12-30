// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/hosted.rs

//! Who runs a teardown that a delete began and that outlives one entry of it.
//!
//! A delete runs the teardown it owes a step at a time and gives up its CPU
//! between two steps (`syscall::long_call`). The teardown's state needs no
//! memory of its own and no thread. That of a `CSpace` or an address space lies
//! in the dying object's page. That of anything else is a few words
//! ([`Rest`]), which the thread keeps in its TCB while its delete is stopped.
//! Whenever the delete stops, it offers the teardown to the reaper on the list
//! here, and takes it back when its thread runs again. Meanwhile the reaper
//! takes it on by a step whenever its turn comes, so it ends whether or not that
//! thread ever runs again.
//!
//! A [`Node`] is the teardown's part of the protocol, an [`OwedDelete`] its
//! thread's. Either can go first, the thread with its TCB or the teardown with
//! the page it lies in, and each names the other, so both names are written
//! only under the list's lock, and each is cut before what it names is freed.
//! The one write outside the lock is the last of a teardown whose page is back
//! ([`Ending::settle`]).
//!
//! That lock is one for the whole machine, so who has no business on the list
//! takes no part in it, and who waits waits elsewhere: the end of a thread that
//! owes no delete reads its record alone ([`List::forget`]), and a wait for a
//! step of the reaper's or for the end of a teardown reads the record until the
//! other side has written it. Its waiters do not queue ([`BargingLock`]).
//!
//! A [`Rest`] goes with the thread, whose end must not wait for a step of the
//! reaper: that step can be the stop of a thread that waits, in turn, for the
//! one that ends. The reaper therefore takes the words out of the record for its
//! step and gives them back after it. A thread that ends meanwhile cuts the
//! record off ([`List::forget`]), and the reaper is left with the words
//! ([`List::give_back`]).
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md)
//! § Teardown.

use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use kernel_teardown::Place;

use super::object::CascadeStack;
use crate::sync::BargingLock;

/// What is left of a teardown that keeps no state in the object: where that of
/// one object stands, and the objects left unreferenced so far.
///
/// One owner has it at a time. The place can be dropped, since a teardown begun
/// again at the object goes on with what is left ([`Place`]), but the objects
/// cannot: whoever has it and does not go on hands it over
/// (`cap::reaper::hand_over_rest`).
#[must_use = "the objects in it are leaked unless they are torn down"]
#[derive(Debug, PartialEq, Eq)]
pub struct Rest
{
    pub place: Place,
    pub stack: CascadeStack,
}

/// Who has a teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holder
{
    /// The delete that runs it.
    Deleter,
    /// Nobody: it is on the list.
    List,
    /// The reaper, for one step.
    Reaper,
}

/// A teardown under way, as the list links it.
pub struct Node
{
    state: UnsafeCell<NodeState>,
    /// The record of the thread whose delete goes on with it; null when none
    /// does. Written under the list's lock, a name only by the one who has the
    /// teardown and gives it up (`offer`, `offer_rest`).
    owner: AtomicPtr<OwedDelete>,
}

struct NodeState
{
    prev: Option<NonNull<Node>>,
    next: Option<NonNull<Node>>,
    holder: Holder,
}

impl Node
{
    /// A teardown just begun, held by the delete that began it.
    pub const fn new() -> Self
    {
        Self {
            state: UnsafeCell::new(NodeState {
                prev: None,
                next: None,
                holder: Holder::Deleter,
            }),
            owner: AtomicPtr::new(core::ptr::null_mut()),
        }
    }
}

/// The value of [`OwedDelete::node`] while the teardown's last page goes back:
/// the teardown is over, and whoever ends it still writes the record.
const ENDING: *mut Node = core::ptr::without_provenance_mut(1);

/// The value of [`OwedDelete::node`] while its thread waits for the reaper's step
/// to end: the reaper writes the node back with the teardown, which is the
/// thread's then.
const AWAITED: *mut Node = core::ptr::without_provenance_mut(2);

/// A thread's record of the delete it has not finished.
///
/// One a thread: a delete made between two entries of another (in an upcall
/// handler) finds it taken, and leaves its own teardown to the reaper when it
/// has to stop.
///
/// [`Self::node`] names either the node in the page of a dying `CSpace` or
/// address space, or [`Self::own`], for a teardown whose state is
/// [`Self::rest`].
pub struct OwedDelete
{
    /// The handle the delete was called with; 0, which names no slot, when the
    /// thread owes none. Written by the thread itself. It stays until the call
    /// with this handle returns, so that the call finds out that the teardown
    /// ended without it.
    handle: AtomicU64,
    /// The teardown; null when the thread owes none, [`ENDING`] and [`AWAITED`]
    /// meanwhile. Written under the list's lock, but for the null that ends
    /// `ENDING`. Whoever writes null does not touch the record again, unless it is
    /// the record's thread: the record's memory can be freed from then on.
    node: AtomicPtr<Node>,
    /// The node of the teardown in `rest`.
    own: Node,
    /// The teardown that `own` stands for, while nobody runs it. Read and written
    /// under the list's lock.
    rest: UnsafeCell<Option<Rest>>,
}

impl OwedDelete
{
    pub const fn new() -> Self
    {
        Self {
            handle: AtomicU64::new(0),
            node: AtomicPtr::new(core::ptr::null_mut()),
            own: Node::new(),
            rest: UnsafeCell::new(None),
        }
    }

    /// The record's own node.
    fn own(&self) -> NonNull<Node>
    {
        NonNull::from(&self.own)
    }

    /// Take the teardown out of the record, or put `rest` there.
    ///
    /// # Safety
    /// The list's lock is held.
    unsafe fn swap(&self, rest: Option<Rest>) -> Option<Rest>
    {
        // SAFETY: the field is reached only here, under the lock (contract).
        core::mem::replace(unsafe { &mut *self.rest.get() }, rest)
    }

    /// Whether the running thread, whose record this is, has a delete of
    /// `handle`, which is not 0, to go on with.
    #[cfg(not(test))]
    pub fn owes(&self, handle: u64) -> bool
    {
        self.handle.load(Ordering::Relaxed) == handle
    }

    /// The delete recorded has ended, for its thread, whose record this is.
    pub fn settle(&self)
    {
        self.handle.store(0, Ordering::Relaxed);
    }
}

/// What [`List::reclaim`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Reclaimed
{
    /// The caller has the teardown.
    Held(NonNull<Node>),
    /// The caller has the teardown, which its record no longer holds.
    Rest(Rest),
    /// The teardown is over, and its memory is back; the record is free again.
    Over,
    /// The caller's thread was stopped while it waited; the reaper keeps the
    /// teardown.
    Stopped,
}

/// Which entry of a delete offers its words ([`List::offer_rest`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry
{
    First,
    /// One that took them back from the record, which is still its delete's.
    Later,
}

/// What [`List::offer`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offered
{
    /// The caller's record names the teardown: a later entry goes on with it.
    pub owned: bool,
    /// The list was empty, so the reaper may be waiting.
    pub first: bool,
}

/// What [`List::take`] gives the reaper for one step.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken
{
    /// A teardown whose state lies in its object's page
    /// ([`List::put_back`], [`List::end`]).
    Hosted(NonNull<Node>),
    /// One whose state is these words ([`List::give_back`], [`List::finish`]).
    Rest(Rest),
}

/// The ends of the list.
struct Ends
{
    head: Option<NonNull<Node>>,
    tail: Option<NonNull<Node>>,
    /// The record whose teardown the reaper has taken out ([`Taken::Rest`]); null
    /// when it has none, or the thread of the record is gone.
    lent: *const OwedDelete,
}

/// The teardowns nobody runs at the moment, in the order they are to be taken
/// on.
pub struct List
{
    /// A leaf lock: nothing is taken under it.
    lock: BargingLock,
    ends: UnsafeCell<Ends>,
}

// SAFETY: the ends, every listed or held node's state and every record's `rest`
// are read and written only under `lock`; a record's `node` is atomic.
unsafe impl Sync for List {}

/// The kernel's one list.
#[cfg(not(test))]
pub static LIST: List = List::new();

impl List
{
    pub const fn new() -> Self
    {
        Self {
            lock: BargingLock::new(),
            ends: UnsafeCell::new(Ends {
                head: None,
                tail: None,
                lent: core::ptr::null(),
            }),
        }
    }

    /// Run `f` on the list's ends under the lock.
    fn with<T>(&self, f: impl FnOnce(&mut Ends) -> T) -> T
    {
        // SAFETY: the lock is held, so this is the ends' only reference.
        self.lock.with(|| f(unsafe { &mut *self.ends.get() }))
    }

    /// The state of `node`.
    ///
    /// # Safety
    /// `node` is live, the lock is held, and no other reference to its state is.
    unsafe fn state<'a>(node: NonNull<Node>) -> &'a mut NodeState
    {
        // SAFETY: caller contract.
        let state = unsafe { node.as_ref() }.state.get();
        // SAFETY: as above.
        unsafe { &mut *state }
    }

    /// Put `node` at the end of the list; returns whether it was empty.
    ///
    /// # Safety
    /// The lock is held; `node` is live and on no list.
    unsafe fn link(ends: &mut Ends, node: NonNull<Node>) -> bool
    {
        let last = ends.tail.replace(node);
        // SAFETY: contract.
        let state = unsafe { Self::state(node) };
        state.holder = Holder::List;
        state.prev = last;
        state.next = None;
        match last
        {
            // SAFETY: on the list, so live, and not `node`.
            Some(last) => unsafe { Self::state(last) }.next = Some(node),
            None => ends.head = Some(node),
        }
        last.is_none()
    }

    /// Take `node` off the list, for `holder`.
    ///
    /// # Safety
    /// The lock is held; `node` is on the list.
    unsafe fn unlink(ends: &mut Ends, node: NonNull<Node>, holder: Holder)
    {
        // SAFETY: contract.
        let state = unsafe { Self::state(node) };
        let (prev, next) = (state.prev.take(), state.next.take());
        state.holder = holder;
        match prev
        {
            // SAFETY: on the list, so live, and not `node`.
            Some(prev) => unsafe { Self::state(prev) }.next = next,
            None => ends.head = next,
        }
        match next
        {
            // SAFETY: as above.
            Some(next) => unsafe { Self::state(next) }.prev = prev,
            None => ends.tail = prev,
        }
    }

    /// Give up `node`, which the caller's delete holds, to whoever takes it
    /// first: the reaper, or that delete's next entry when `record`, its
    /// thread's, names it. The record is given the teardown, with the handle the
    /// delete was called with, unless it names another.
    ///
    /// # Safety
    /// The caller holds `node`, which is not used after this call. `record`, if
    /// any, is the running thread's own, and its thread calls [`Self::forget`]
    /// before it goes.
    pub unsafe fn offer(&self, node: NonNull<Node>, record: Option<(&OwedDelete, u64)>) -> Offered
    {
        self.with(|ends| {
            // SAFETY: held by the caller, so live; the lock is held.
            let holder = unsafe { Self::state(node) }.holder;
            debug_assert_eq!(holder, Holder::Deleter, "offer: not held");
            // SAFETY: as above.
            let name = unsafe { &node.as_ref().owner };
            if name.load(Ordering::Relaxed).is_null()
                && let Some((record, handle)) = record
                && record.handle.load(Ordering::Relaxed) == 0
            {
                name.store(core::ptr::from_ref(record).cast_mut(), Ordering::Relaxed);
                record.handle.store(handle, Ordering::Relaxed);
                record.node.store(node.as_ptr(), Ordering::Relaxed);
            }
            let owned = !name.load(Ordering::Relaxed).is_null();
            // SAFETY: as above; a held node is on no list.
            let first = unsafe { Self::link(ends, node) };
            Offered { owned, first }
        })
    }

    /// Give up `rest`, which the delete of `handle` by the thread of `record`
    /// holds, to whoever takes it first: the reaper, or that delete's next entry.
    /// Returns whether the list was empty, so that the reaper may be waiting, or
    /// `rest` when `entry` is the first and the record is another delete's.
    ///
    /// # Safety
    /// `record` is the running thread's own, and its thread calls
    /// [`Self::forget`] before it goes.
    pub unsafe fn offer_rest(
        &self,
        rest: Rest,
        record: &OwedDelete,
        handle: u64,
        entry: Entry,
    ) -> Result<bool, Rest>
    {
        self.with(|ends| {
            if entry == Entry::First && record.handle.load(Ordering::Relaxed) != 0
            {
                return Err(rest);
            }
            debug_assert!(
                record.node.load(Ordering::Relaxed).is_null(),
                "offer_rest: the record names a teardown"
            );
            record.handle.store(handle, Ordering::Relaxed);
            // SAFETY: the lock is held.
            let none = unsafe { record.swap(Some(rest)) };
            debug_assert!(none.is_none(), "offer_rest: the record holds a teardown");
            let own = record.own();
            record.node.store(own.as_ptr(), Ordering::Relaxed);
            let name = core::ptr::from_ref(record).cast_mut();
            record.own.owner.store(name, Ordering::Relaxed);
            // SAFETY: the record is live until its thread forgets the teardown; the
            // lock is held, and the record named no teardown, so its node is on no
            // list.
            Ok(unsafe { Self::link(ends, own) })
        })
    }

    /// Take the teardown `record` names back, for its thread's next step. While
    /// the reaper has it, wait for that step to end: until `stopped` says that
    /// the thread was stopped, since the step may be waiting for it to leave its
    /// CPU.
    ///
    /// The wait reads the record and holds the lock for no turn of it: the lock is
    /// taken once before a wait and once after it, and there are at most two, for
    /// a step and for the end of the teardown in it.
    ///
    /// # Safety
    /// `record` is the running thread's own.
    pub unsafe fn reclaim(
        &self,
        record: &OwedDelete,
        mut stopped: impl FnMut() -> bool,
    ) -> Reclaimed
    {
        let mut awaited = core::ptr::null_mut();
        // Read before the lock is taken, under which the answer is used: a
        // teardown the reaper has just handed over is not left without a holder.
        let mut gives_up = stopped();
        loop
        {
            let found = self.with(|ends| {
                let named = record.node.load(Ordering::Acquire);
                if named == AWAITED
                {
                    // The thread was stopped before the step ended.
                    record.node.store(awaited, Ordering::Relaxed);
                    return Ok(Reclaimed::Stopped);
                }
                if named == ENDING
                {
                    return gives_up.then_some(Reclaimed::Stopped).ok_or(ENDING);
                }
                let Some(node) = NonNull::new(named)
                else
                {
                    record.settle();
                    return Ok(Reclaimed::Over);
                };
                // SAFETY: a teardown a record names is live until the name is
                // cut, under this lock.
                match unsafe { Self::state(node) }.holder
                {
                    Holder::List =>
                    {
                        // SAFETY: on the list.
                        unsafe { Self::unlink(ends, node, Holder::Deleter) };
                    }
                    // The reaper handed it over.
                    Holder::Deleter =>
                    {}
                    Holder::Reaper if gives_up => return Ok(Reclaimed::Stopped),
                    Holder::Reaper =>
                    {
                        awaited = named;
                        record.node.store(AWAITED, Ordering::Relaxed);
                        return Err(AWAITED);
                    }
                }
                if node == record.own()
                {
                    record.node.store(core::ptr::null_mut(), Ordering::Relaxed);
                    // SAFETY: the lock is held.
                    let rest = unsafe { record.swap(None) };
                    debug_assert!(rest.is_some(), "reclaim: the words are gone");
                    return Ok(rest.map_or(Reclaimed::Over, Reclaimed::Rest));
                }
                Ok(Reclaimed::Held(node))
            });
            let mark = match found
            {
                Ok(found) => return found,
                Err(mark) => mark,
            };
            loop
            {
                gives_up = stopped();
                if gives_up || record.node.load(Ordering::Relaxed) != mark
                {
                    break;
                }
                core::hint::spin_loop();
            }
        }
    }

    /// Give up `node`, which the reaper has, to the delete of `record` when that
    /// waits for it, else to the end of the list.
    ///
    /// # Safety
    /// The lock is held. `node` is live and on no list, and `record`, if any, is
    /// the live one that goes with it.
    unsafe fn release(ends: &mut Ends, node: NonNull<Node>, record: Option<&OwedDelete>)
    {
        if let Some(record) = record
            && record.node.load(Ordering::Relaxed) == AWAITED
        {
            // SAFETY: contract.
            unsafe { Self::state(node) }.holder = Holder::Deleter;
            record.node.store(node.as_ptr(), Ordering::Relaxed);
            return;
        }
        // SAFETY: contract.
        unsafe { Self::link(ends, node) };
    }

    /// Take the first teardown of the list, for the reaper's next step.
    pub fn take(&self) -> Option<Taken>
    {
        self.with(|ends| {
            let node = ends.head?;
            // SAFETY: on the list.
            unsafe { Self::unlink(ends, node, Holder::Reaper) };
            // SAFETY: as above, so live.
            let owner = unsafe { node.as_ref() }.owner.load(Ordering::Relaxed);
            // SAFETY: an owner is live until its thread forgets the teardown, under
            // this lock.
            if let Some(record) = unsafe { owner.as_ref() }
                && record.own() == node
            {
                ends.lent = owner;
                // SAFETY: the lock is held.
                let rest = unsafe { record.swap(None) };
                debug_assert!(rest.is_some(), "take: the words are gone");
                return rest.map(Taken::Rest);
            }
            Some(Taken::Hosted(node))
        })
    }

    /// Give up `rest`, of [`Taken::Rest`], after a step of the reaper's: to the
    /// delete that waits for it, or to the end of the list. Returns it when its
    /// thread is gone, whose record held it: it is the reaper's from here on.
    ///
    /// # Safety
    /// The caller is the reaper, and `rest` is what [`Self::take`] gave it last.
    pub unsafe fn give_back(&self, rest: Rest) -> Option<Rest>
    {
        self.with(|ends| {
            let lent = core::mem::replace(&mut ends.lent, core::ptr::null());
            // SAFETY: a record is live until `forget` has cut it from `lent`, under
            // this lock.
            let Some(record) = (unsafe { lent.as_ref() })
            else
            {
                return Some(rest);
            };
            // SAFETY: the lock is held.
            let none = unsafe { record.swap(Some(rest)) };
            debug_assert!(none.is_none(), "give_back: the record holds a teardown");
            // SAFETY: the node in the live record; the reaper's is on no list, and
            // the lock is held.
            unsafe { Self::release(ends, record.own(), Some(record)) };
            None
        })
    }

    /// The teardown of [`Taken::Rest`] is over: its record names none any more.
    ///
    /// # Safety
    /// The caller is the reaper, and ended what [`Self::take`] gave it last.
    pub unsafe fn finish(&self)
    {
        self.with(|ends| {
            let lent = core::mem::replace(&mut ends.lent, core::ptr::null());
            // SAFETY: as in `give_back`.
            if let Some(record) = unsafe { lent.as_ref() }
            {
                // The last access to the record, which its thread's dealloc may
                // free from here on, the lock being held or not.
                record.node.store(core::ptr::null_mut(), Ordering::Release);
            }
        });
    }

    /// Give up `node`, of [`Taken::Hosted`], after a step of the reaper's: to the
    /// delete that waits for it, or to the end of the list.
    ///
    /// # Safety
    /// The caller is the reaper and has `node` from [`Self::take`]; it is not
    /// used after this call.
    pub unsafe fn put_back(&self, node: NonNull<Node>)
    {
        self.with(|ends| {
            // SAFETY: the caller's, so live.
            let owner = unsafe { node.as_ref() }.owner.load(Ordering::Relaxed);
            // SAFETY: an owner is live until its thread forgets the teardown,
            // under this lock.
            let record = unsafe { owner.as_ref() };
            // SAFETY: the reaper's node is on no list; the lock is held.
            unsafe { Self::release(ends, node, record) };
        });
    }

    /// The teardown of `node` is over but for the page it lies in: cut its
    /// record's name of it. Returns the record, which stays valid until
    /// [`Ending::settle`].
    ///
    /// # Safety
    /// The caller has `node`, and frees nothing before this returns.
    pub unsafe fn end(&self, node: NonNull<Node>) -> Ending
    {
        // SAFETY: the caller's, so live.
        let owner = unsafe { &node.as_ref().owner };
        // The teardown of a delete that never stopped, or whose thread is gone. It
        // stays so without the lock: only who has the teardown names an owner. The
        // load acquires the store of a `forget` that cut it, which leaves the node
        // alone after that, so the caller can free the page.
        if owner.load(Ordering::Acquire).is_null()
        {
            return Ending(core::ptr::null());
        }
        self.with(|_| {
            // Read again: its thread may have forgotten it since.
            let owner = owner.load(Ordering::Relaxed);
            // SAFETY: an owner is live until its thread forgets the teardown,
            // under this lock.
            if let Some(owner) = unsafe { owner.as_ref() }
            {
                owner.node.store(ENDING, Ordering::Relaxed);
            }
            Ending(owner)
        })
    }

    /// The thread of `record` is gone: cut its teardown's name of it, or wait
    /// until the teardown that is ending has cut it. Returns the teardown when
    /// the record held it, which is the caller's to hand over.
    ///
    /// Every thread's dealloc calls this, and few threads owe a delete: one that
    /// owes none takes no lock and writes nothing. The wait is for the free of one
    /// page. A step of the reaper's is never waited for: when the reaper has the
    /// teardown of the record, it is told that the record is gone and keeps it
    /// ([`Self::give_back`]).
    ///
    /// # Safety
    /// The thread runs on no CPU and never does again, and the caller has seen
    /// that it left its CPU: what the thread wrote before is visible here.
    #[must_use = "a teardown whose thread is gone is handed over"]
    pub unsafe fn forget(&self, record: &OwedDelete) -> Option<Rest>
    {
        loop
        {
            // Null is final here, and enough without the lock. Only the record's
            // own thread writes a teardown's name over a null (`offer`,
            // `offer_rest`). It does so inside its delete, before it leaves its
            // CPU, so a delete that puts its teardown on the list is either seen
            // here or was never made. Everyone else writes over a name, and the
            // one who writes the null (`finish`, `Ending::settle`) does it as its
            // last access to the record, which this load acquires: the caller can
            // free the record.
            let named = record.node.load(Ordering::Acquire);
            if named.is_null()
            {
                return None;
            }
            if named != ENDING
            {
                let mut left = None;
                // SAFETY: contract.
                if self.with(|ends| unsafe { Self::cut(ends, record, &mut left) })
                {
                    return left;
                }
            }
            core::hint::spin_loop();
        }
    }

    /// Cut the teardown that `record` names off it, whose thread is gone, and put
    /// it in `left` when the record holds it. Returns `false`, with nothing done,
    /// when the teardown has begun to end meanwhile.
    ///
    /// # Safety
    /// As for [`Self::forget`], with the lock held.
    unsafe fn cut(ends: &mut Ends, record: &OwedDelete, left: &mut Option<Rest>) -> bool
    {
        let named = record.node.load(Ordering::Relaxed);
        if named == ENDING
        {
            return false;
        }
        // A thread waits for no step once it has left its CPU.
        debug_assert!(named != AWAITED, "a dead thread waits for its teardown");
        let Some(node) = NonNull::new(named)
        else
        {
            return false;
        };
        // SAFETY: live while a record names it; the lock is held.
        let holder = unsafe { Self::state(node) }.holder;
        // A thread leaves its CPU only after it offered what it held.
        debug_assert!(
            holder != Holder::Deleter,
            "a dead thread still holds a teardown"
        );
        // SAFETY: as above.
        let owner = unsafe { &node.as_ref().owner };
        // The last access to a node that lies in a page (`List::end`). The record's
        // own goes with the record.
        owner.store(core::ptr::null_mut(), Ordering::Release);
        record.node.store(core::ptr::null_mut(), Ordering::Relaxed);
        if node == record.own()
        {
            if holder == Holder::Reaper
            {
                ends.lent = core::ptr::null();
            }
            else
            {
                // SAFETY: on the list, since the thread does not hold it (above).
                unsafe { Self::unlink(ends, node, Holder::Deleter) };
                // SAFETY: the lock is held.
                *left = unsafe { record.swap(None) };
            }
        }
        true
    }
}

/// The record of the thread that owed a delete whose teardown is over
/// ([`List::end`]).
#[must_use = "a thread's dealloc waits until its record is settled"]
pub struct Ending(*const OwedDelete);

impl Ending
{
    /// The page of the teardown that ended is back: cut the record's mark. It
    /// needs no lock: nobody else writes a record that is `ENDING`.
    pub fn settle(self)
    {
        // SAFETY: `List::forget` waits for a record that is `ENDING`, so the owner
        // is live until this store.
        if let Some(owner) = unsafe { self.0.as_ref() }
        {
            // The last access to the record, as in `List::finish`. Whoever reads
            // it also finds the page freed.
            owner.node.store(core::ptr::null_mut(), Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests
{
    use core::sync::atomic::{AtomicBool, AtomicU32};

    use super::*;

    const NEVER: fn() -> bool = || false;

    fn at(node: &Node) -> NonNull<Node>
    {
        NonNull::from(node)
    }

    fn hosted(node: &Node) -> Taken
    {
        Taken::Hosted(at(node))
    }

    /// The words of a teardown that stands at `object`.
    fn rest_of(object: kernel_teardown::Object) -> Rest
    {
        Rest {
            place: Place::first(object, kernel_teardown::Kind::Plain).unwrap(),
            stack: CascadeStack::new(),
        }
    }

    /// [`rest_of`] an object that is only compared.
    fn rest(object: &Node) -> Rest
    {
        rest_of(kernel_teardown::Object(at(object).cast()))
    }

    /// [`List::offer_rest`], of a record that is the calling test's, which
    /// forgets it or takes the words back before it goes.
    fn offer(
        list: &List,
        rest: Rest,
        record: &OwedDelete,
        handle: u64,
        entry: Entry,
    ) -> Result<bool, Rest>
    {
        // SAFETY: as above.
        unsafe { list.offer_rest(rest, record, handle, entry) }
    }

    /// [`List::give_back`], by a test that plays the reaper, of what it took last.
    fn give_back(list: &List, rest: Rest) -> Option<Rest>
    {
        // SAFETY: as above.
        unsafe { list.give_back(rest) }
    }

    // Guards: a teardown that a stopped delete leaves is lost, taken by both, or
    // taken out of order; and one the deleter takes back from the middle of the
    // list breaks the links of the others.
    #[test]
    fn an_offered_teardown_is_taken_once_by_the_reaper_or_by_its_delete()
    {
        let list = List::new();
        let nodes = [Node::new(), Node::new(), Node::new()];
        let records = [OwedDelete::new(), OwedDelete::new(), OwedDelete::new()];
        for back in 0..nodes.len()
        {
            for (i, (node, record)) in nodes.iter().zip(&records).enumerate()
            {
                // SAFETY: live, held by this test; the record is its own.
                let offered = unsafe { list.offer(at(node), Some((record, 7))) };
                assert_eq!(
                    offered,
                    Offered {
                        owned: true,
                        first: i == 0
                    }
                );
            }
            // SAFETY: the record is this test's.
            let mine = unsafe { list.reclaim(&records[back], NEVER) };
            assert_eq!(mine, Reclaimed::Held(at(&nodes[back])));
            let others: Vec<_> = (0..nodes.len()).filter(|&i| i != back).collect();
            for &i in &others
            {
                assert_eq!(
                    list.take(),
                    Some(hosted(&nodes[i])),
                    "the others keep their order"
                );
            }
            for i in others
            {
                // SAFETY: taken above.
                unsafe { list.put_back(at(&nodes[i])) };
                // SAFETY: as above.
                let mine = unsafe { list.reclaim(&records[i], NEVER) };
                assert_eq!(mine, Reclaimed::Held(at(&nodes[i])));
            }
            assert_eq!(list.take(), None);
        }
    }

    // Guards: a delete made between two entries of another takes over that
    // other's record, so the first call goes on with the wrong teardown.
    #[test]
    fn a_record_that_names_a_teardown_is_not_given_another()
    {
        let list = List::new();
        let (first, second) = (Node::new(), Node::new());
        let record = OwedDelete::new();
        // SAFETY: live, held by this test; the record is its own.
        assert!(unsafe { list.offer(at(&first), Some((&record, 7))) }.owned);
        // SAFETY: as above.
        assert!(!unsafe { list.offer(at(&second), Some((&record, 9))) }.owned);
        assert_eq!(record.handle.load(Ordering::Relaxed), 7);
        // SAFETY: the record is this test's.
        let mine = unsafe { list.reclaim(&record, NEVER) };
        assert_eq!(mine, Reclaimed::Held(at(&first)));
        // Offered again, it keeps its record.
        // SAFETY: as above.
        assert!(unsafe { list.offer(at(&first), Some((&record, 7))) }.owned);
        assert_eq!(list.take(), Some(hosted(&second)));
        assert_eq!(list.take(), Some(hosted(&first)));
    }

    // Guards: a delete that comes back while the reaper is in a step takes the
    // teardown at the same time, or never gets it; one whose thread was stopped
    // waits for a step that waits for it; and one that gave up is handed the
    // teardown all the same, which then has a holder that never runs again.
    #[test]
    fn a_delete_that_finds_the_reaper_in_a_step_waits_for_its_end()
    {
        let list = List::new();
        let node = Node::new();
        let record = OwedDelete::new();
        // SAFETY: live, held by this test; the record is its own.
        let _ = unsafe { list.offer(at(&node), Some((&record, 7))) };
        assert_eq!(list.take(), Some(hosted(&node)));
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            if asked == 3
            {
                // SAFETY: the reaper's part, played here, took it.
                unsafe { list.put_back(at(&node)) };
            }
            false
        };
        // SAFETY: the record is this test's.
        let mine = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(mine, Reclaimed::Held(at(&node)));
        assert_eq!(list.take(), None, "it is on no list as well");

        // SAFETY: as above.
        let _ = unsafe { list.offer(at(&node), Some((&record, 7))) };
        assert_eq!(list.take(), Some(hosted(&node)));
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            asked == 3
        };
        // SAFETY: as above.
        let left = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(left, Reclaimed::Stopped);
        // SAFETY: taken above.
        unsafe { list.put_back(at(&node)) };
        assert_eq!(list.take(), Some(hosted(&node)), "it is back on the list");

        // Handed over in the moment its thread is stopped, it has a holder.
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            if asked == 2
            {
                // SAFETY: the reaper's part, played here, took it.
                unsafe { list.put_back(at(&node)) };
            }
            asked == 2
        };
        // SAFETY: as above.
        let mine = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(mine, Reclaimed::Held(at(&node)));
    }

    // Guards: a call whose teardown ended without it goes on with freed memory,
    // or returns before the last page is back; and a dead thread's record is
    // written after its TCB is freed.
    #[test]
    fn a_teardown_that_ends_and_a_thread_that_ends_cut_each_others_names()
    {
        let list = List::new();
        let record = Box::new(OwedDelete::new());
        let ended = Box::new(Node::new());
        // SAFETY: live, held by this test; the record is its own.
        let _ = unsafe { list.offer(at(&ended), Some((&*record, 7))) };
        assert_eq!(list.take(), Some(hosted(&ended)));
        // SAFETY: taken above.
        let mut ending = Some(unsafe { list.end(at(&ended)) });
        drop(ended);
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            if asked == 3
            {
                ending.take().unwrap().settle();
            }
            false
        };
        // SAFETY: the record is this test's.
        let over = unsafe { list.reclaim(&record, stopped) };
        assert_eq!((over, asked), (Reclaimed::Over, 3));
        assert_eq!(record.handle.load(Ordering::Relaxed), 0, "free again");

        let left = Node::new();
        // SAFETY: as above.
        let _ = unsafe { list.offer(at(&left), Some((&*record, 9))) };
        // SAFETY: no thread of this record runs again.
        assert_eq!(unsafe { list.forget(&record) }, None);
        drop(record);
        assert_eq!(list.take(), Some(hosted(&left)));
        // SAFETY: taken above.
        let ending = unsafe { list.end(at(&left)) };
        assert!(ending.0.is_null(), "it names no record");
        ending.settle();
    }

    // Guards: the words of a teardown that a stopped delete leaves are lost, taken by
    // both, or left in a record that seems to name none; and a delete made between
    // two entries of another writes over them.
    #[test]
    fn words_offered_are_taken_once_by_the_reaper_or_by_their_delete()
    {
        let list = List::new();
        let (first, second, page) = (Node::new(), Node::new(), Node::new());
        let (record, other) = (OwedDelete::new(), OwedDelete::new());
        for by_reaper in [false, true]
        {
            assert_eq!(
                offer(&list, rest(&first), &record, 7, Entry::First),
                Ok(true)
            );
            // SAFETY: live, held by this test; the record is its own.
            assert!(!unsafe { list.offer(at(&page), Some((&other, 7))) }.first);
            let refused = offer(&list, rest(&second), &record, 9, Entry::First);
            assert_eq!(refused, Err(rest(&second)), "the record is taken");
            if by_reaper
            {
                // The reaper's steps, between which the list turns.
                for _ in 0..2
                {
                    assert_eq!(list.take(), Some(Taken::Rest(rest(&first))));
                    assert_eq!(give_back(&list, rest(&first)), None);
                    assert_eq!(list.take(), Some(hosted(&page)));
                    // SAFETY: taken above.
                    unsafe { list.put_back(at(&page)) };
                }
            }
            // SAFETY: the record is this test's.
            let mine = unsafe { list.reclaim(&record, NEVER) };
            assert_eq!(mine, Reclaimed::Rest(rest(&first)));
            // The same delete stops again.
            assert_eq!(
                offer(&list, rest(&first), &record, 7, Entry::Later),
                Ok(false)
            );
            // SAFETY: as above.
            let mine = unsafe { list.reclaim(&record, NEVER) };
            assert_eq!(mine, Reclaimed::Rest(rest(&first)));
            record.settle();
            // SAFETY: as above.
            let mine = unsafe { list.reclaim(&other, NEVER) };
            assert_eq!(mine, Reclaimed::Held(at(&page)));
            other.settle();
            assert_eq!(list.take(), None);
        }
    }

    // Guards: a delete that comes back during a step of the reaper's takes words that
    // are not there, or waits for ever: for words given back, for a teardown that
    // ended in that step, and in a thread that is stopped meanwhile.
    #[test]
    fn a_delete_waits_for_words_the_reaper_has()
    {
        let list = List::new();
        let object = Node::new();
        let record = OwedDelete::new();
        assert_eq!(
            offer(&list, rest(&object), &record, 7, Entry::First),
            Ok(true)
        );
        assert_eq!(list.take(), Some(Taken::Rest(rest(&object))));
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            if asked == 3
            {
                assert_eq!(give_back(&list, rest(&object)), None);
            }
            false
        };
        // SAFETY: the record is this test's.
        let mine = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(mine, Reclaimed::Rest(rest(&object)));
        assert_eq!(list.take(), None, "it is on no list as well");

        assert_eq!(
            offer(&list, rest(&object), &record, 7, Entry::Later),
            Ok(true)
        );
        assert_eq!(list.take(), Some(Taken::Rest(rest(&object))));
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            asked == 2
        };
        // SAFETY: as above.
        let left = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(left, Reclaimed::Stopped);
        assert_eq!(give_back(&list, rest(&object)), None);
        assert_eq!(
            list.take(),
            Some(Taken::Rest(rest(&object))),
            "it is on the list"
        );

        let mut asked = 0;
        let stopped = || {
            asked += 1;
            if asked == 3
            {
                // SAFETY: the reaper's part, played here, took it.
                unsafe { list.finish() };
            }
            false
        };
        // SAFETY: as above.
        let over = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(over, Reclaimed::Over);
        assert_eq!(record.handle.load(Ordering::Relaxed), 0, "free again");
        assert_eq!(
            offer(&list, rest(&object), &record, 9, Entry::First),
            Ok(true)
        );
        // SAFETY: as above.
        let mine = unsafe { list.reclaim(&record, NEVER) };
        assert_eq!(mine, Reclaimed::Rest(rest(&object)), "nobody else waits");
    }

    // Guards: a lock of the whole machine taken by the free of every thread, on which
    // the CPUs that free threads at once then wait for each other. A record that
    // names no teardown is forgotten without the list's lock, whatever its thread
    // deleted before: nothing, or a teardown that it ended or that the reaper did.
    #[test]
    fn a_thread_that_owes_no_delete_ends_without_the_lock()
    {
        /// The holds of the list's lock that forgetting `record` makes.
        fn holds(list: &List, record: &OwedDelete) -> u32
        {
            let before = list.lock.holds();
            // SAFETY: no thread of this record runs again.
            assert_eq!(unsafe { list.forget(record) }, None);
            list.lock.holds() - before
        }

        let list = List::new();
        let object = Node::new();
        let record = OwedDelete::new();
        assert_eq!(holds(&list, &record), 0, "it never deleted");

        assert_eq!(
            offer(&list, rest(&object), &record, 7, Entry::First),
            Ok(true)
        );
        // SAFETY: the record is this test's.
        let mine = unsafe { list.reclaim(&record, NEVER) };
        assert_eq!(mine, Reclaimed::Rest(rest(&object)));
        record.settle();
        assert_eq!(holds(&list, &record), 0, "it ended its delete");

        assert_eq!(
            offer(&list, rest(&object), &record, 7, Entry::First),
            Ok(true)
        );
        assert_eq!(list.take(), Some(Taken::Rest(rest(&object))));
        // SAFETY: taken above.
        unsafe { list.finish() };
        assert_eq!(holds(&list, &record), 0, "the reaper ended it");

        let (record, page) = (OwedDelete::new(), Node::new());
        // SAFETY: live, held by this test; the record is its own.
        assert!(unsafe { list.offer(at(&page), Some((&record, 7))) }.owned);
        assert_eq!(list.take(), Some(hosted(&page)));
        // SAFETY: taken above.
        unsafe { list.end(at(&page)) }.settle();
        assert_eq!(holds(&list, &record), 0, "the reaper ended the space");

        // And the end of a teardown whose delete never stopped.
        let before = list.lock.holds();
        // SAFETY: held by this test.
        unsafe { list.end(at(&Node::new())) }.settle();
        assert_eq!(list.lock.holds(), before, "no delete is to be told");
    }

    // Guards: a delete that takes the list's lock over and over while it waits for a
    // step of the reaper's or for the page to go back, so that many at once keep the
    // reaper from the lock.
    #[test]
    fn a_delete_that_waits_leaves_the_lock_alone()
    {
        const TURNS: u32 = 1000;
        let list = List::new();
        let (record, page) = (OwedDelete::new(), Node::new());
        // SAFETY: live, held by this test; the record is its own.
        assert!(unsafe { list.offer(at(&page), Some((&record, 7))) }.owned);
        assert_eq!(list.take(), Some(hosted(&page)));
        let before = list.lock.holds();
        let (mut asked, mut ending) = (0, None);
        let stopped = || {
            asked += 1;
            if asked == TURNS
            {
                // SAFETY: the reaper's part, played here, took it.
                ending = Some(unsafe { list.end(at(&page)) });
            }
            if asked == 2 * TURNS
            {
                Option::take(&mut ending).unwrap().settle();
            }
            false
        };
        // SAFETY: the record is this test's.
        let over = unsafe { list.reclaim(&record, stopped) };
        assert_eq!(over, Reclaimed::Over);
        // The reaper's one, and the delete's before, between and after its waits.
        assert_eq!(list.lock.holds() - before, 4);
        assert!(asked >= 2 * TURNS);
    }

    // Guards: the end of a thread that waits for a step of the reaper's, which can
    // be the stop of a thread that waits for this one (it would hang here); the
    // words lost with the TCB, or torn down by both; and a step that writes the
    // record of a thread whose TCB is freed.
    #[test]
    fn a_thread_that_ends_during_a_step_leaves_the_words_to_the_reaper()
    {
        let list = List::new();
        let object = Node::new();
        let own = || {
            let record = Box::new(OwedDelete::new());
            let offered = offer(&list, rest(&object), &record, 7, Entry::First);
            assert_eq!(offered, Ok(true));
            record
        };
        // On the list, they are the ending thread's to hand over.
        let record = own();
        // SAFETY: no thread of this record runs again.
        assert_eq!(unsafe { list.forget(&record) }, Some(rest(&object)));
        drop(record);
        assert_eq!(list.take(), None);

        // Inside a step that leaves something, and inside the last one.
        let record = own();
        assert_eq!(list.take(), Some(Taken::Rest(rest(&object))));
        // SAFETY: as above.
        assert_eq!(unsafe { list.forget(&record) }, None);
        drop(record);
        assert_eq!(give_back(&list, rest(&object)), Some(rest(&object)));
        assert_eq!(list.take(), None);
        let record = own();
        assert_eq!(list.take(), Some(Taken::Rest(rest(&object))));
        // SAFETY: as above.
        assert_eq!(unsafe { list.forget(&record) }, None);
        drop(record);
        // SAFETY: taken above.
        unsafe { list.finish() };

        // After the step.
        let record = own();
        assert_eq!(list.take(), Some(Taken::Rest(rest(&object))));
        assert_eq!(give_back(&list, rest(&object)), None);
        // SAFETY: as above.
        assert_eq!(unsafe { list.forget(&record) }, Some(rest(&object)));
        drop(record);
        assert_eq!(list.take(), None);
    }

    /// A teardown of a few steps, whose state lies in its page (`node`) or in
    /// words that name it.
    #[repr(C)]
    struct Model
    {
        node: Node,
        running: AtomicBool,
        steps: AtomicU32,
    }

    const STEPS: u32 = 6;

    struct Shared
    {
        list: List,
        ended: AtomicU32,
        over: AtomicBool,
    }

    /// One step of the model, which nobody else makes meanwhile. Returns whether
    /// it was the last.
    fn alone(model: NonNull<Model>) -> bool
    {
        // SAFETY: a live model, which the caller has.
        let model = unsafe { model.as_ref() };
        assert!(!model.running.swap(true, Ordering::Acquire), "two run it");
        let ended = model.steps.fetch_add(1, Ordering::Relaxed) + 1 == STEPS;
        model.running.store(false, Ordering::Release);
        ended
    }

    fn step(node: NonNull<Node>, shared: &Shared) -> bool
    {
        // A node starts its model.
        let ended = alone(node.cast::<Model>());
        if ended
        {
            // SAFETY: the caller has the node.
            let ending = unsafe { shared.list.end(node) };
            // SAFETY: the last reference to the model, boxed by the test.
            drop(unsafe { Box::from_raw(node.as_ptr().cast::<Model>()) });
            ending.settle();
            shared.ended.fetch_add(1, Ordering::Relaxed);
        }
        ended
    }

    fn step_rest(rest: &Rest, shared: &Shared) -> bool
    {
        let model = rest.place.object().0.cast::<Model>();
        let ended = alone(model);
        if ended
        {
            // SAFETY: the last reference to the model, boxed by the test.
            drop(unsafe { Box::from_raw(model.as_ptr()) });
            shared.ended.fetch_add(1, Ordering::Relaxed);
        }
        ended
    }

    /// The reaper's part, until nobody offers anything any more.
    fn reap(shared: &Shared)
    {
        loop
        {
            // Read first: what was offered before it is still taken.
            let over = shared.over.load(Ordering::Acquire);
            match shared.list.take()
            {
                Some(Taken::Hosted(node)) =>
                {
                    if !step(node, shared)
                    {
                        // SAFETY: taken above.
                        unsafe { shared.list.put_back(node) };
                    }
                }
                Some(Taken::Rest(rest)) =>
                {
                    if step_rest(&rest, shared)
                    {
                        // SAFETY: taken above.
                        unsafe { shared.list.finish() };
                    }
                    else if let Some(rest) = give_back(&shared.list, rest)
                    {
                        while !step_rest(&rest, shared)
                        {}
                    }
                }
                None if over => break,
                None => std::thread::yield_now(),
            }
        }
    }

    /// The part of a thread that deletes `model`, whose state lies in its page:
    /// it dies after `entries` entries, or finishes its call.
    fn delete_page(model: NonNull<Model>, entries: u32, shared: &Shared)
    {
        let record = Box::new(OwedDelete::new());
        let mut held = Some(model.cast::<Node>());
        for _ in 0..entries
        {
            let Some(node) = held.take()
            else
            {
                break;
            };
            if step(node, shared)
            {
                break;
            }
            // SAFETY: held; the record is this thread's.
            let _ = unsafe { shared.list.offer(node, Some((&record, 7))) };
            // SAFETY: the record is this thread's.
            held = match unsafe { shared.list.reclaim(&record, NEVER) }
            {
                Reclaimed::Held(node) => Some(node),
                Reclaimed::Over => None,
                Reclaimed::Rest(_) | Reclaimed::Stopped =>
                {
                    unreachable!("nobody stops it, and its state is in its page")
                }
            };
        }
        if let Some(node) = held
        {
            // SAFETY: held; the record is this thread's.
            let _ = unsafe { shared.list.offer(node, Some((&record, 7))) };
        }
        // SAFETY: nothing of this record's thread runs again.
        assert_eq!(unsafe { shared.list.forget(&record) }, None);
    }

    /// [`delete_page`], of a teardown whose state is words.
    fn delete_words(model: NonNull<Model>, entries: u32, shared: &Shared)
    {
        let record = Box::new(OwedDelete::new());
        let mut held = Some(rest_of(kernel_teardown::Object(model.cast())));
        let mut entry = Entry::First;
        for _ in 0..entries
        {
            let Some(rest) = held.take()
            else
            {
                break;
            };
            if step_rest(&rest, shared)
            {
                break;
            }
            let offered = offer(&shared.list, rest, &record, 7, entry);
            assert!(offered.is_ok(), "its own record");
            entry = Entry::Later;
            // SAFETY: the record is this thread's.
            held = match unsafe { shared.list.reclaim(&record, NEVER) }
            {
                Reclaimed::Rest(rest) => Some(rest),
                Reclaimed::Over => None,
                Reclaimed::Held(_) | Reclaimed::Stopped =>
                {
                    unreachable!("nobody stops it, and its state is in its record")
                }
            };
        }
        if let Some(rest) = held
        {
            let offered = offer(&shared.list, rest, &record, 7, entry);
            assert!(offered.is_ok(), "its own record");
        }
        // SAFETY: nothing of this record's thread runs again.
        if let Some(rest) = unsafe { shared.list.forget(&record) }
        {
            while !step_rest(&rest, shared)
            {}
        }
    }

    // Guards: any order of a delete's entries, the reaper's steps and the
    // thread's death that runs a step twice at once, loses the teardown, or
    // frees what the other side still names. Two threads take on many teardowns
    // of a few steps each, whose state lies in the object and in the record by
    // turns; a step checks that it is alone.
    #[test]
    fn a_delete_and_the_reaper_never_run_one_teardown_at_once()
    {
        let rounds = if cfg!(miri) { 40 } else { 4000 };
        let shared = Shared {
            list: List::new(),
            ended: AtomicU32::new(0),
            over: AtomicBool::new(false),
        };
        std::thread::scope(|threads| {
            threads.spawn(|| reap(&shared));
            for round in 0..rounds
            {
                let model = NonNull::from(Box::leak(Box::new(Model {
                    node: Node::new(),
                    running: AtomicBool::new(false),
                    steps: AtomicU32::new(0),
                })));
                let delete = if round % 16 < 8
                {
                    delete_page
                }
                else
                {
                    delete_words
                };
                delete(model, round % 8, &shared);
            }
            shared.over.store(true, Ordering::Release);
        });
        assert_eq!(shared.ended.load(Ordering::Relaxed), rounds);
    }
}
