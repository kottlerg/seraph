// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/split_registry.rs

//! A registry split into one list and lock per CPU — the live-thread
//! registry's mechanism (`sched::thread_registry`).
//!
//! A node is linked on the list of the CPU that made it and stays on that list
//! until it is removed, so nodes made on different CPUs are linked and removed
//! under different locks, and no lock of the registry is shared by every
//! create and delete of the machine.
//!
//! A walk takes the lists in order, one lock at a time, and locks every list,
//! an empty one too. A node linked before the walk took its list's lock is
//! therefore visited (unless it is removed first), and the CPU that links one
//! after that acquires the lock from the walk, so it sees everything the
//! walker did before the walk began. Within a list the walk's guarantees are
//! [`registry_list`](super::registry_list)'s: every node linked for the
//! walk's whole span is visited exactly once, and none after its removal.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use super::registry_list::{BatchEnd, Cursor, RegistryList, RegistryNode};
use crate::sync::Spinlock;

/// A node type a [`SplitRegistry`] can link.
pub trait SplitNode: RegistryNode
{
    /// The CPU whose list `node` is linked on, the same for the node's whole
    /// life.
    ///
    /// # Safety
    /// `node` is a valid node.
    unsafe fn home(node: *mut Self) -> usize;
}

/// One CPU's list and its lock, on cache lines of its own.
#[repr(align(64))]
pub struct CpuList<T>
{
    /// Serialises every access to `list`, to the links of the nodes on it and
    /// to the cursors attached to it. At most one CPU's list lock is held at a
    /// time.
    lock: Spinlock,
    /// Reached only under `lock`.
    list: UnsafeCell<RegistryList<T>>,
}

// SAFETY: `list` is reached only under `lock`.
unsafe impl<T> Sync for CpuList<T> {}

impl<T: RegistryNode> CpuList<T>
{
    /// An empty list.
    pub const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            list: UnsafeCell::new(RegistryList::new()),
        }
    }

    /// Run `f` on the list under its lock.
    fn with<R>(&self, f: impl FnOnce(&mut RegistryList<T>) -> R) -> R
    {
        // SAFETY: released below, after `f`, which cannot retain the list.
        let saved = unsafe { self.lock.lock_raw() };
        // SAFETY: the lock is held, so this is the list's only reference.
        let r = f(unsafe { &mut *self.list.get() });
        // SAFETY: paired with the acquisition above.
        unsafe { self.lock.unlock_raw(saved) };
        r
    }
}

/// The place of a walk that resumes across calls of
/// [`SplitRegistry::walk_batch`], each made by whoever has the walk then. Its
/// cursor stays attached between calls, so it stays in place until the walk has
/// ended.
pub struct Walk<T>
{
    /// The list the walk is on or will begin next.
    at: usize,
    /// The walk's place on that list, reached by a removal too, under the
    /// list's lock.
    cursor: Cursor<T>,
    /// Whether `cursor` is attached to that list.
    attached: bool,
}

impl<T> Walk<T>
{
    /// A walk that has not begun.
    pub const fn new() -> Self
    {
        Self {
            at: 0,
            cursor: Cursor::new(),
            attached: false,
        }
    }

    /// Whether the walk has begun and has not ended.
    pub fn has_begun(&self) -> bool
    {
        self.attached || self.at != 0
    }
}

/// The place of a walk that resumes across calls of
/// [`SplitRegistry::try_walk_batch`]. Its cursor stays attached between calls,
/// so it lives in static storage.
pub struct TryWalk<T>
{
    /// The list the walk is on or will begin next. Reached only by the holder
    /// of `busy`, as the next two fields are.
    list: UnsafeCell<usize>,
    /// The walk's place on that list. Reached under the list's lock too.
    cursor: UnsafeCell<Cursor<T>>,
    /// Whether `cursor` is attached to that list.
    attached: UnsafeCell<bool>,
    /// Set while a call owns the walk, so two CPUs never move one cursor.
    busy: AtomicBool,
}

// SAFETY: every other field is reached only by the call that holds `busy`,
// `cursor` also by a removal under the lock of the list it is attached to,
// which the call holds whenever it reaches the cursor.
unsafe impl<T> Sync for TryWalk<T> {}

impl<T> TryWalk<T>
{
    /// A walk that has not begun.
    pub const fn new() -> Self
    {
        Self {
            list: UnsafeCell::new(0),
            cursor: UnsafeCell::new(Cursor::new()),
            attached: UnsafeCell::new(false),
            busy: AtomicBool::new(false),
        }
    }
}

/// How one call of [`SplitRegistry::try_walk_batch`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryBatch
{
    /// The lock of the list the walk stands on was held, or another CPU's call
    /// owned the walk: the call visited nothing and moved on no list.
    Contended,
    /// The batch spent its budget, or met a held lock after it had moved on,
    /// before the walk's end: the next call resumes.
    More,
    /// The walk passed the last list; the next call begins a new walk. A list
    /// corrupted into a cycle ends early, silently, and the walk goes on with
    /// the next.
    Done,
}

/// The registry: one [`CpuList`] per CPU, indexed by [`SplitNode::home`].
pub struct SplitRegistry<'a, T>
{
    lists: &'a [CpuList<T>],
}

impl<'a, T: SplitNode> SplitRegistry<'a, T>
{
    /// The registry held in `lists`.
    pub const fn new(lists: &'a [CpuList<T>]) -> Self
    {
        Self { lists }
    }

    /// The list `node` is linked on.
    ///
    /// # Safety
    /// `node` is a valid node.
    ///
    /// # Panics
    /// Halts via `crate::fatal` when `node`'s home names no CPU of the
    /// registry.
    unsafe fn list_of(&self, node: *mut T) -> &'a CpuList<T>
    {
        // SAFETY: caller contract.
        let home = unsafe { T::home(node) };
        self.lists
            .get(home)
            .unwrap_or_else(|| crate::fatal("registry: a node's home names no CPU"))
    }

    /// Link `node`, behind every walk that stands on its list.
    ///
    /// # Safety
    /// `node` is a valid node on no list, and stays valid until it is removed.
    pub unsafe fn insert(&self, node: *mut T)
    {
        // SAFETY: caller contract.
        unsafe { self.list_of(node) }.with(|list| {
            // SAFETY: caller contract.
            unsafe { list.push_front(node) };
        });
    }

    /// Unlink `node`, moving every walk that would visit it next on to the
    /// node after it. Returns `false`, changing nothing, for a node on no list.
    ///
    /// # Safety
    /// `node` is a valid node, linked by [`Self::insert`] or on no list.
    pub unsafe fn remove(&self, node: *mut T) -> bool
    {
        // SAFETY: caller contract.
        unsafe { self.list_of(node) }.with(|list| {
            // SAFETY: a node is linked on its home's list or on none.
            unsafe { list.remove(node) }
        })
    }

    /// Take `walk` on by one batch: visit nodes linked for the walk's whole
    /// span, waiting for each list's lock. `f` returns what its visit cost; the
    /// batch ends once the visits and the lists taken, one unit each, have cost
    /// `budget`. No lock is held between two batches, where the walk stays
    /// attached to its list: a removal moves it off the node it unlinks. A walk
    /// that ended starts again at the first list.
    ///
    /// # Safety
    /// No lock ordered after a list's is held. `f` neither links nor removes a
    /// node, keeps no node pointer past its return, and waits for no other CPU.
    /// `walk` is valid, stays in place until it ends
    /// ([`BatchEnd::End`] or [`BatchEnd::Cycle`]), and is taken on by one call
    /// at a time.
    pub unsafe fn walk_batch(
        &self,
        walk: *mut Walk<T>,
        budget: u32,
        mut f: impl FnMut(*mut T) -> u32,
    ) -> BatchEnd
    {
        // SAFETY: caller contract; the two fields are reached by the calls on
        // the walk alone, a removal reaches only the cursor.
        let at = unsafe { &mut (*walk).at };
        // SAFETY: as above.
        let attached = unsafe { &mut (*walk).attached };
        // SAFETY: caller contract.
        let cursor = unsafe { &raw mut (*walk).cursor };
        let mut spent = 0u32;
        while let Some(cpu_list) = self.lists.get(*at)
        {
            if spent >= budget
            {
                return BatchEnd::More;
            }
            // SAFETY: released below; caller contract.
            let saved = unsafe { cpu_list.lock.lock_raw() };
            // SAFETY: the lock is held, so this is the list's only reference.
            let list = unsafe { &mut *cpu_list.list.get() };
            if !*attached
            {
                spent = spent.saturating_add(1);
                // SAFETY: the lock is held, the cursor is on no list, and it
                // stays in place until its detach below (contract).
                unsafe { list.attach(cursor) };
                *attached = true;
            }
            // SAFETY: the lock is held for the batch and the cursor is attached
            // to the list; `f` links and removes nothing.
            let end = unsafe { walk_on(cursor, budget, &mut spent, &mut f) };
            if end != BatchEnd::More
            {
                // SAFETY: the lock is held and the cursor attached to this list.
                unsafe { list.detach(cursor) };
                *attached = false;
                *at = at.saturating_add(1);
            }
            // SAFETY: paired with the lock_raw above.
            unsafe { cpu_list.lock.unlock_raw(saved) };
            match end
            {
                BatchEnd::More => return BatchEnd::More,
                BatchEnd::Cycle =>
                {
                    *at = 0;
                    return BatchEnd::Cycle;
                }
                BatchEnd::End =>
                {}
            }
        }
        *at = 0;
        BatchEnd::End
    }

    /// Take `walk` on by one batch of `budget`, counted as
    /// [`Self::walk_batch`] counts it, without ever waiting for a lock.
    ///
    /// # Safety
    /// As [`Self::walk_batch`], and every call with `walk` is made on this
    /// registry, whose lists live as long as `walk`.
    pub unsafe fn try_walk_batch(
        &self,
        walk: &'static TryWalk<T>,
        budget: u32,
        mut f: impl FnMut(*mut T) -> u32,
    ) -> TryBatch
    {
        if walk.busy.swap(true, Ordering::Acquire)
        {
            return TryBatch::Contended;
        }
        // SAFETY: `busy` is this call's; caller contract.
        let result = unsafe { self.walk_owned(walk, budget, &mut f) };
        walk.busy.store(false, Ordering::Release);
        result
    }

    /// [`Self::try_walk_batch`] once the call owns `walk`.
    ///
    /// # Safety
    /// As [`Self::try_walk_batch`], and the caller holds `walk.busy`.
    unsafe fn walk_owned(
        &self,
        walk: &TryWalk<T>,
        budget: u32,
        f: &mut impl FnMut(*mut T) -> u32,
    ) -> TryBatch
    {
        // SAFETY: `busy` makes this call the field's only user.
        let at = unsafe { &mut *walk.list.get() };
        // SAFETY: as above.
        let attached = unsafe { &mut *walk.attached.get() };
        let cursor = walk.cursor.get();
        let mut spent = 0u32;
        while let Some(cpu_list) = self.lists.get(*at)
        {
            if spent >= budget
            {
                return TryBatch::More;
            }
            // SAFETY: released below on every path.
            let Some(saved) = (unsafe { cpu_list.lock.try_lock_raw() })
            else
            {
                return if spent == 0
                {
                    TryBatch::Contended
                }
                else
                {
                    TryBatch::More
                };
            };
            // SAFETY: the lock is held, so this is the list's only reference.
            let list = unsafe { &mut *cpu_list.list.get() };
            if !*attached
            {
                // SAFETY: the cursor is detached, and stays in place until its
                // detach (it is in static storage).
                unsafe { list.attach(cursor) };
                *attached = true;
            }
            spent = spent.saturating_add(1);
            // SAFETY: the lock is held for the batch and the cursor is
            // attached to the list; `f` links and removes nothing.
            let end = unsafe { walk_on(cursor, budget, &mut spent, f) };
            if end != BatchEnd::More
            {
                // SAFETY: the cursor is attached to this list.
                unsafe { list.detach(cursor) };
                *attached = false;
                *at = at.saturating_add(1);
            }
            // SAFETY: paired with the try_lock_raw above.
            unsafe { cpu_list.lock.unlock_raw(saved) };
            if end == BatchEnd::More
            {
                return TryBatch::More;
            }
        }
        *at = 0;
        TryBatch::Done
    }
}

/// Take the walk of `cursor` on until its visits bring `spent` to `budget`
/// with a node left, or its list ends.
///
/// # Safety
/// As [`RegistryList::walk_batch`].
unsafe fn walk_on<T: RegistryNode>(
    cursor: *mut Cursor<T>,
    budget: u32,
    spent: &mut u32,
    f: &mut impl FnMut(*mut T) -> u32,
) -> BatchEnd
{
    let left = budget.saturating_sub(*spent);
    // SAFETY: caller contract.
    unsafe {
        RegistryList::walk_batch(cursor, left, |node| {
            let cost = f(node);
            *spent = spent.saturating_add(cost);
            cost
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::sched::registry_list::RegistryLinks;

    struct Node
    {
        id: usize,
        home: usize,
        links: RegistryLinks<Node>,
    }

    impl RegistryNode for Node
    {
        unsafe fn links(node: *mut Self) -> *mut RegistryLinks<Self>
        {
            // SAFETY: node is valid (contract).
            unsafe { &raw mut (*node).links }
        }
    }

    impl SplitNode for Node
    {
        unsafe fn home(node: *mut Self) -> usize
        {
            // SAFETY: node is valid (contract).
            unsafe { (*node).home }
        }
    }

    /// Leaked nodes, node `i` at home on CPU `homes[i]`.
    fn nodes(homes: &[usize]) -> Vec<*mut Node>
    {
        homes
            .iter()
            .enumerate()
            .map(|(id, &home)| {
                Box::into_raw(Box::new(Node {
                    id,
                    home,
                    links: RegistryLinks::new(),
                }))
            })
            .collect()
    }

    fn lists(cpus: usize) -> Vec<CpuList<Node>>
    {
        (0..cpus).map(|_| CpuList::new()).collect()
    }

    fn id(node: *mut Node) -> usize
    {
        // SAFETY: the tests' nodes are never freed.
        unsafe { (*node).id }
    }

    fn insert_all(registry: &SplitRegistry<'_, Node>, nodes: &[*mut Node])
    {
        for &n in nodes
        {
            // SAFETY: a leaked node on no list.
            unsafe { registry.insert(n) };
        }
    }

    // The defect caught: a create or delete that waits for another CPU's
    // list. Every one of them would then queue machine-wide. With CPU 0's
    // lock held here, such a call never returns.
    #[test]
    fn a_node_is_linked_and_removed_under_its_own_cpus_lock_alone()
    {
        let lists = lists(3);
        let registry = SplitRegistry::new(&lists);
        let ns = nodes(&[1, 2]);
        lists[0].with(|_| {
            insert_all(&registry, &ns);
            for &n in &ns
            {
                // SAFETY: a leaked node, linked above.
                assert!(unsafe { registry.remove(n) });
                // SAFETY: as above, on no list now.
                assert!(!unsafe { registry.remove(n) });
            }
        });
    }

    /// Walk `registry` to the end, with `window` between two batches of
    /// `budget`; returns whether no list was found in a cycle.
    ///
    /// # Safety
    /// As for [`SplitRegistry::walk_batch`], whose walk is this call's own.
    unsafe fn walk_all<T: SplitNode>(
        registry: &SplitRegistry<'_, T>,
        budget: u32,
        mut f: impl FnMut(*mut T) -> u32,
        mut window: impl FnMut(),
    ) -> bool
    {
        let mut walk = Walk::new();
        let walk: *mut Walk<T> = &raw mut walk;
        loop
        {
            // SAFETY: caller contract; the walk stays on this frame until it
            // has ended.
            match unsafe { registry.walk_batch(walk, budget, &mut f) }
            {
                BatchEnd::More => window(),
                BatchEnd::End => return true,
                BatchEnd::Cycle => return false,
            }
        }
    }

    // The defects caught: a walk that skips a CPU's list or visits one twice,
    // that runs past its budget with a lock held, or that visits a node
    // removed in a window.
    #[test]
    fn a_walk_visits_every_list_once_in_bounded_batches()
    {
        const BUDGET: u32 = 4;
        let lists = lists(6);
        let registry = SplitRegistry::new(&lists);
        let homes = [0, 0, 0, 0, 0, 2, 2, 5, 5, 5];
        let ns = nodes(&homes);
        insert_all(&registry, &ns);
        let batch = core::cell::Cell::new(0u32);
        let mut seen = Vec::new();
        let visit = |n| {
            seen.push(id(n));
            batch.set(batch.get() + 1);
            assert!(batch.get() <= BUDGET, "a batch ran past its budget");
            1
        };
        let window = || {
            batch.set(0);
            // Node 9 is the first of the last list, and goes before the walk
            // gets there.
            // SAFETY: a leaked node, linked or on no list.
            let _ = unsafe { registry.remove(ns[9]) };
        };
        // SAFETY: no lock is held; the visit links and removes nothing.
        assert!(unsafe { walk_all(&registry, BUDGET, visit, window) });
        assert_eq!(seen, [4, 3, 2, 1, 0, 6, 5, 8, 7]);
    }

    // The defect caught: a walk that passes an empty list without its lock. A
    // node linked there afterwards would not see what the walker did before
    // the walk, so its creator could miss a revocation the walk missed it for.
    #[test]
    fn a_walk_takes_the_lock_of_an_empty_list()
    {
        let lists = lists(2);
        let registry = SplitRegistry::new(&lists);
        // SAFETY: no lock is held.
        assert!(unsafe { walk_all(&registry, 64, |_| 1, || {}) });
        for l in &lists
        {
            assert_eq!(l.lock.tickets_taken(), 1);
        }
    }

    // The defects caught: a resumed walk that loses its list, repeats or skips
    // a node, waits for a held lock, or reports a walk cut by one as finished.
    #[test]
    fn a_resumed_walk_goes_on_from_its_list_and_never_waits()
    {
        static WALK: TryWalk<Node> = TryWalk::new();
        let lists: &'static [CpuList<Node>] = lists(3).leak();
        let registry = SplitRegistry::new(lists);
        let ns = nodes(&[0, 0, 0, 1, 2]);
        insert_all(&registry, &ns);
        let mut seen = Vec::new();
        let call = |seen: &mut Vec<usize>| {
            // SAFETY: the visit links and removes nothing, and the lists are
            // static.
            unsafe {
                registry.try_walk_batch(&WALK, 3, |n| {
                    seen.push(id(n));
                    1
                })
            }
        };
        assert_eq!(call(&mut seen), TryBatch::More);
        assert_eq!(seen, [2, 1]);
        // List 0 held: nothing moves.
        lists[0].with(|_| assert_eq!(call(&mut seen), TryBatch::Contended));
        // List 1 held: the walk ends list 0 and stops there.
        lists[1].with(|_| {
            assert_eq!(call(&mut seen), TryBatch::More);
            assert_eq!(call(&mut seen), TryBatch::Contended);
        });
        assert_eq!(seen, [2, 1, 0]);
        assert_eq!(call(&mut seen), TryBatch::More);
        assert_eq!(call(&mut seen), TryBatch::Done);
        assert_eq!(seen, [2, 1, 0, 3, 4]);
        // The next call begins again.
        assert_eq!(call(&mut seen), TryBatch::More);
        assert_eq!(seen, [2, 1, 0, 3, 4, 2, 1]);
    }
}
