// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/hosted.rs

//! Who runs a teardown that a delete began and that outlives one entry of it.
//!
//! The delete of a `CSpace` or an address space runs its teardown a step at a
//! time and gives up its CPU between two steps (`syscall::long_call`). The
//! teardown's state lies in the dying object's own page, so it needs no memory
//! and no thread: whenever the delete stops, it offers the teardown to the
//! reaper on the list here, and takes it back when its thread runs again.
//! Meanwhile the reaper takes it on by a step whenever its turn comes, so it
//! ends whether or not that thread ever runs again.
//!
//! A [`Node`] is the teardown's part of the protocol, an [`OwedDelete`] its
//! thread's. Either can go first, the thread with its TCB or the teardown with
//! the page it lies in, and each names the other, so both names are written
//! only under the list's lock, and each is cut before what it names is freed.
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md)
//! § Teardown.

use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::sync::Spinlock;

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
pub struct Node(UnsafeCell<NodeState>);

struct NodeState
{
    prev: Option<NonNull<Node>>,
    next: Option<NonNull<Node>>,
    holder: Holder,
    /// The delete waits for the reaper's step to end, and has the teardown
    /// then.
    wanted: bool,
    /// The record of the thread whose delete goes on with it; null when none
    /// does.
    owner: *const OwedDelete,
}

impl Node
{
    /// A teardown just begun, held by the delete that began it.
    pub const fn new() -> Self
    {
        Self(UnsafeCell::new(NodeState {
            prev: None,
            next: None,
            holder: Holder::Deleter,
            wanted: false,
            owner: core::ptr::null(),
        }))
    }
}

/// The value of [`OwedDelete::node`] while the teardown's last page goes back:
/// the teardown is over, and whoever ends it still writes the record.
const ENDING: *mut Node = core::ptr::without_provenance_mut(1);

/// A thread's record of the delete it has not finished.
///
/// One a thread: a delete made between two entries of another (in an upcall
/// handler) finds it taken, and leaves its own teardown to the reaper when it
/// has to stop.
pub struct OwedDelete
{
    /// The handle the delete was called with; 0, which names no slot, when the
    /// thread owes none. Written by the thread itself. It stays until the call
    /// with this handle returns, so that the call finds out that the teardown
    /// ended without it.
    handle: AtomicU64,
    /// The teardown; null once it is over. Read and written under the list's
    /// lock.
    node: AtomicPtr<Node>,
}

impl OwedDelete
{
    pub const fn new() -> Self
    {
        Self {
            handle: AtomicU64::new(0),
            node: AtomicPtr::new(core::ptr::null_mut()),
        }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reclaimed
{
    /// The caller has the teardown.
    Held(NonNull<Node>),
    /// The teardown is over, and its memory is back; the record is free again.
    Over,
    /// The caller's thread was stopped while it waited; the reaper keeps the
    /// teardown.
    Stopped,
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

/// The ends of the list.
struct Ends
{
    head: Option<NonNull<Node>>,
    tail: Option<NonNull<Node>>,
}

/// The teardowns nobody runs at the moment, in the order they are to be taken
/// on.
pub struct List
{
    /// A leaf lock: nothing is taken under it.
    lock: Spinlock,
    ends: UnsafeCell<Ends>,
}

// SAFETY: the ends, every listed or held node's state and every record's `node`
// are read and written only under `lock`.
unsafe impl Sync for List {}

/// The kernel's one list.
#[cfg(not(test))]
pub static LIST: List = List::new();

impl List
{
    pub const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            ends: UnsafeCell::new(Ends {
                head: None,
                tail: None,
            }),
        }
    }

    /// Run `f` on the list's ends under the lock.
    fn with<T>(&self, f: impl FnOnce(&mut Ends) -> T) -> T
    {
        // SAFETY: paired with the unlock_raw below; the lock is a leaf, which
        // no caller holds.
        let saved = unsafe { self.lock.lock_raw() };
        // SAFETY: the lock is held, so this is the ends' only reference.
        let out = f(unsafe { &mut *self.ends.get() });
        // SAFETY: `saved` is this hold's.
        unsafe { self.lock.unlock_raw(saved) };
        out
    }

    /// The state of `node`.
    ///
    /// # Safety
    /// `node` is live, the lock is held, and no other reference to its state is.
    unsafe fn state<'a>(node: NonNull<Node>) -> &'a mut NodeState
    {
        // SAFETY: caller contract.
        let state = unsafe { node.as_ref() }.0.get();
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
            let state = unsafe { Self::state(node) };
            debug_assert_eq!(state.holder, Holder::Deleter, "offer: not held");
            if state.owner.is_null()
                && let Some((record, handle)) = record
                && record.handle.load(Ordering::Relaxed) == 0
            {
                state.owner = record;
                record.handle.store(handle, Ordering::Relaxed);
                record.node.store(node.as_ptr(), Ordering::Relaxed);
            }
            let owned = !state.owner.is_null();
            // SAFETY: as above; a held node is on no list.
            let first = unsafe { Self::link(ends, node) };
            Offered { owned, first }
        })
    }

    /// Take the teardown `record` names back, for its thread's next step. While
    /// the reaper has it, wait for that step to end: until `stopped` says that
    /// the thread was stopped, since the step may be waiting for it to leave its
    /// CPU.
    ///
    /// # Safety
    /// `record` is the running thread's own.
    pub unsafe fn reclaim(
        &self,
        record: &OwedDelete,
        mut stopped: impl FnMut() -> bool,
    ) -> Reclaimed
    {
        loop
        {
            // Read before the lock is taken, under which the answer is used: a
            // teardown the reaper has just handed over is not left without a
            // holder.
            let gives_up = stopped();
            let found = self.with(|ends| {
                let node = record.node.load(Ordering::Relaxed);
                if node == ENDING
                {
                    return gives_up.then_some(Reclaimed::Stopped);
                }
                let Some(node) = NonNull::new(node)
                else
                {
                    record.settle();
                    return Some(Reclaimed::Over);
                };
                // SAFETY: a teardown a record names is live until the name is
                // cut, under this lock.
                let state = unsafe { Self::state(node) };
                match state.holder
                {
                    Holder::List =>
                    {
                        // SAFETY: on the list.
                        unsafe { Self::unlink(ends, node, Holder::Deleter) };
                    }
                    // The reaper handed it over.
                    Holder::Deleter =>
                    {}
                    Holder::Reaper =>
                    {
                        state.wanted = !gives_up;
                        return gives_up.then_some(Reclaimed::Stopped);
                    }
                }
                Some(Reclaimed::Held(node))
            });
            if let Some(found) = found
            {
                return found;
            }
            core::hint::spin_loop();
        }
    }

    /// Take the first teardown of the list, for the reaper's next step.
    pub fn take(&self) -> Option<NonNull<Node>>
    {
        self.with(|ends| {
            let node = ends.head?;
            // SAFETY: on the list.
            unsafe { Self::unlink(ends, node, Holder::Reaper) };
            Some(node)
        })
    }

    /// Give up `node` after a step of the reaper's: to the delete that waits
    /// for it, or to the end of the list.
    ///
    /// # Safety
    /// The caller is the reaper and has `node` from [`Self::take`]; it is not
    /// used after this call.
    pub unsafe fn put_back(&self, node: NonNull<Node>)
    {
        self.with(|ends| {
            // SAFETY: the caller's, so live; the lock is held.
            let state = unsafe { Self::state(node) };
            if core::mem::take(&mut state.wanted)
            {
                state.holder = Holder::Deleter;
            }
            else
            {
                // SAFETY: as above; the reaper's node is on no list.
                unsafe { Self::link(ends, node) };
            }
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
        self.with(|_| {
            // SAFETY: the caller's, so live; the lock is held.
            let owner = unsafe { Self::state(node) }.owner;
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
    /// until the teardown that is ending has cut it.
    ///
    /// # Safety
    /// The thread runs on no CPU and never does again.
    pub unsafe fn forget(&self, record: &OwedDelete)
    {
        while !self.with(|_| {
            let node = record.node.load(Ordering::Relaxed);
            if node == ENDING
            {
                return false;
            }
            if let Some(node) = NonNull::new(node)
            {
                // SAFETY: live while a record names it; the lock is held.
                let state = unsafe { Self::state(node) };
                // A thread leaves its CPU only after it offered what it held.
                debug_assert!(
                    state.holder != Holder::Deleter && !state.wanted,
                    "a dead thread still holds a teardown"
                );
                state.owner = core::ptr::null();
                record.node.store(core::ptr::null_mut(), Ordering::Relaxed);
            }
            true
        })
        {
            core::hint::spin_loop();
        }
    }
}

/// The record of the thread that owed a delete whose teardown is over
/// ([`List::end`]).
#[must_use = "a thread's dealloc waits until its record is settled"]
pub struct Ending(*const OwedDelete);

impl Ending
{
    /// The page of the teardown that ended is back: cut the record's mark, under
    /// the lock of `list`, on which the teardown was.
    pub fn settle(self, list: &List)
    {
        list.with(|_| {
            // SAFETY: `List::forget` waits for a record that is `ENDING`, so the
            // owner is live until this store.
            if let Some(owner) = unsafe { self.0.as_ref() }
            {
                owner.node.store(core::ptr::null_mut(), Ordering::Relaxed);
            }
        });
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const NEVER: fn() -> bool = || false;

    fn at(node: &Node) -> NonNull<Node>
    {
        NonNull::from(node)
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
            let rest: Vec<_> = core::iter::from_fn(|| list.take()).collect();
            let others: Vec<_> = (0..nodes.len())
                .filter(|&i| i != back)
                .map(|i| at(&nodes[i]))
                .collect();
            assert_eq!(rest, others, "the others keep their order");
            for (i, taken) in (0..nodes.len()).filter(|&i| i != back).zip(rest)
            {
                // SAFETY: taken above.
                unsafe { list.put_back(taken) };
                // SAFETY: as above.
                let mine = unsafe { list.reclaim(&records[i], NEVER) };
                assert_eq!(mine, Reclaimed::Held(taken));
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
        assert_eq!(list.take(), Some(at(&second)));
        assert_eq!(list.take(), Some(at(&first)));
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
        assert_eq!(list.take(), Some(at(&node)));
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
        assert_eq!(list.take(), Some(at(&node)));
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
        assert_eq!(list.take(), Some(at(&node)), "it is back on the list");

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
        assert_eq!(list.take(), Some(at(&ended)));
        // SAFETY: taken above.
        let mut ending = Some(unsafe { list.end(at(&ended)) });
        drop(ended);
        let mut asked = 0;
        let stopped = || {
            asked += 1;
            if asked == 3
            {
                ending.take().unwrap().settle(&list);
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
        unsafe { list.forget(&record) };
        drop(record);
        assert_eq!(list.take(), Some(at(&left)));
        // SAFETY: taken above.
        let ending = unsafe { list.end(at(&left)) };
        assert!(ending.0.is_null(), "it names no record");
        ending.settle(&list);
    }

    // Guards: any order of a delete's entries, the reaper's steps and the
    // thread's death that runs a step twice at once, loses the teardown, or
    // frees what the other side still names. Two threads take on many teardowns
    // of a few steps each; a step checks that it is alone.
    #[test]
    fn a_delete_and_the_reaper_never_run_one_teardown_at_once()
    {
        use core::sync::atomic::{AtomicBool, AtomicU32};
        const STEPS: u32 = 6;
        #[repr(C)]
        struct Model
        {
            node: Node,
            running: AtomicBool,
            steps: AtomicU32,
        }
        struct Shared
        {
            list: List,
            ended: AtomicU32,
            over: AtomicBool,
        }
        fn step(node: NonNull<Node>, shared: &Shared) -> bool
        {
            // SAFETY: a node starts a live model, which the caller has.
            let model = unsafe { node.cast::<Model>().as_ref() };
            assert!(!model.running.swap(true, Ordering::Acquire), "two run it");
            let ended = model.steps.fetch_add(1, Ordering::Relaxed) + 1 == STEPS;
            model.running.store(false, Ordering::Release);
            if ended
            {
                // SAFETY: the caller has the node.
                let ending = unsafe { shared.list.end(node) };
                // SAFETY: the last reference to the model, boxed below.
                drop(unsafe { Box::from_raw(node.as_ptr().cast::<Model>()) });
                ending.settle(&shared.list);
                shared.ended.fetch_add(1, Ordering::Relaxed);
            }
            ended
        }
        let rounds = if cfg!(miri) { 40 } else { 4000 };
        let shared = Shared {
            list: List::new(),
            ended: AtomicU32::new(0),
            over: AtomicBool::new(false),
        };
        std::thread::scope(|threads| {
            threads.spawn(|| {
                loop
                {
                    // Read first: what was offered before it is still taken.
                    let over = shared.over.load(Ordering::Acquire);
                    match shared.list.take()
                    {
                        Some(node) =>
                        {
                            if !step(node, &shared)
                            {
                                // SAFETY: taken above.
                                unsafe { shared.list.put_back(node) };
                            }
                        }
                        None if over => break,
                        None => std::thread::yield_now(),
                    }
                }
            });
            for round in 0..rounds
            {
                let record = Box::new(OwedDelete::new());
                let model = Box::new(Model {
                    node: Node::new(),
                    running: AtomicBool::new(false),
                    steps: AtomicU32::new(0),
                });
                let mut held = Some(NonNull::from(Box::leak(model)).cast::<Node>());
                // The thread dies after so many entries, or finishes its call.
                for _ in 0..round % 8
                {
                    let Some(node) = held.take()
                    else
                    {
                        break;
                    };
                    if step(node, &shared)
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
                        Reclaimed::Stopped => unreachable!("nobody stops it"),
                    };
                }
                if let Some(node) = held
                {
                    // SAFETY: held; the record is this thread's.
                    let _ = unsafe { shared.list.offer(node, Some((&record, 7))) };
                }
                // SAFETY: nothing of this record's thread runs again.
                unsafe { shared.list.forget(&record) };
            }
            shared.over.store(true, Ordering::Release);
        });
        assert_eq!(shared.ended.load(Ordering::Relaxed), rounds);
    }
}
