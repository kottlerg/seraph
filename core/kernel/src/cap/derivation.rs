// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/derivation.rs

//! Global derivation tree lock and tree manipulation.
//!
//! The derivation tree tracks parent/child relationships between capability
//! slots across all `CSpace`s. Every walk and edit holds the write lock;
//! the read side is unused (core/kernel/docs/capability-internals.md
//! § Global Derivation Lock).
//!
//! The lock is a global spin reader-writer lock that serialises
//! derivation-tree edits across CPUs; the contexts that take it and its
//! place in the lock order are defined in
//! core/kernel/docs/capability-internals.md § Global Derivation Lock.
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md) § Derivation Tree.
//!
//! ## State encoding
//!
//! - `state == 0`: unlocked
//! - `0 < state < u32::MAX`: that many concurrent readers hold the lock
//! - `state == u32::MAX`: one writer holds the lock
//!
//! ## Tree structure
//!
//! A slot's children form a doubly linked list. Only the two ends of the list
//! name the parent:
//!
//! - `deriv_first_child`, `deriv_last_child`: the ends of this slot's own
//!   child list, both `None` when it has no children;
//! - `deriv_prev`: the sibling before this slot, or its parent when this slot
//!   is the first child;
//! - `deriv_next`: the sibling after this slot, or its parent when this slot
//!   is the last child.
//!
//! So a slot's children are reached from two links whatever their number, and
//! a delete or a move of a slot edits a fixed number of links
//! ([`splice_out`], [`replace`]). A parent is told from a sibling by the link
//! with which the slot at the other end names this one back ([`forward_link`],
//! [`backward_link`]): no link carries a mark of its kind.
//!
//! A slot between two siblings cannot tell its parent, nor whether it has one:
//! the children of a deleted root stay linked to each other, a list with no
//! parent whose ends name nothing. No path asks. A revoke walks down from its
//! root, and a split and a merge take only Memory capabilities that no other
//! slot shares an object with, which have no links (core/kernel/docs/capability-internals.md
//! § Derivation Tree).
//!
//! On a Null slot `deriv_last_child` links the stack of recycled slots
//! (core/kernel/docs/capability-internals.md § Free Slot Tracking); do not
//! read derivation fields on Null slots: every derivation-field access here
//! resolves through the occupancy gate in `resolve_slot`.
//!
//! ## Adding new operations
//!
//! All functions here assume `DERIVATION_LOCK` write lock is held by the caller.
//! Resolve `SlotId`s via `resolve_slot`, which applies the occupancy
//! gate on top of [`crate::cap::lookup_cspace`].

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use super::cspace::CSpace;
use super::freed_ref::FreedRef;
use super::slot::{CapabilitySlot, SlotId, SlotLink};

const WRITE_LOCKED: u32 = u32::MAX;

/// Shared derivation tree lock.
///
/// Acquire for writing before reading or modifying the `deriv_*` fields of
/// any occupied slot, in any `CSpace`, and before freeing one (see the
/// lock-domain split on `CSpace` and
/// core/kernel/docs/capability-internals.md § Global Derivation Lock).
pub static DERIVATION_LOCK: DerivationLock = DerivationLock::new();

/// Spin-based reader/writer lock protecting the capability derivation tree.
///
/// The `holder_*` fields are diagnostic only, read by the softlockup
/// watchdog dump: `holder` names the CPU while the write lock is held, and
/// the others describe the most recent acquisition (they stay set after the
/// release, so a hold the watchdog finds without a live holder still names
/// its origin).
pub struct DerivationLock
{
    /// `0`, a reader count, or `WRITE_LOCKED`. A holder is never descheduled
    /// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy), so readers
    /// are at most one per CPU and the count never reaches `WRITE_LOCKED`.
    state: AtomicU32,
    /// Holder CPU plus one while the write lock is held; 0 otherwise.
    holder: AtomicU32,
    /// Thread id of the most recent write holder (0 before the scheduler has
    /// dispatched a thread; the idle thread carries an ordinary id).
    holder_tid: AtomicU32,
    /// Syscall number the most recent write holder was executing
    /// (`u64::MAX` outside a syscall).
    holder_nr: AtomicU64,
    /// Source location of the most recent acquiring `write_lock` call.
    holder_site: AtomicPtr<core::panic::Location<'static>>,
}

/// Snapshot of a [`DerivationLock`] for the softlockup watchdog dump.
#[derive(Clone, Copy)]
pub struct DerivationLockSnapshot
{
    /// Raw state word: 0, a reader count, or `u32::MAX` for a held write lock.
    pub state: u32,
    /// Write holder's CPU plus one; 0 when unheld.
    pub holder: u32,
    /// Thread id of the most recent write holder.
    pub tid: u32,
    /// Syscall number of the most recent write holder.
    pub syscall_nr: u64,
    /// Acquiring call site of the most recent write holder.
    pub site: Option<&'static core::panic::Location<'static>>,
}

impl DerivationLock
{
    /// Construct an unlocked `DerivationLock`. Const for static initialisation.
    pub const fn new() -> Self
    {
        Self {
            state: AtomicU32::new(0),
            holder: AtomicU32::new(0),
            holder_tid: AtomicU32::new(0),
            holder_nr: AtomicU64::new(u64::MAX),
            holder_site: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Acquire a shared read lock. Spins while a writer holds the lock.
    ///
    /// Multiple readers may hold the lock simultaneously. Blocks writers.
    ///
    /// Unused outside the host tests: every derivation path takes the write
    /// lock, and lock-free readers resolve one slot by handle without
    /// traversing the tree (core/kernel/docs/capability-internals.md § Global
    /// Derivation Lock).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only the host tests take the read side and no kernel path does, so the lint \
                      fires in non-test kernel builds alone"
        )
    )]
    pub fn read_lock(&self)
    {
        loop
        {
            let cur = self.state.load(Ordering::Relaxed);
            // Refuse to increment if a writer holds the lock: `WRITE_LOCKED`
            // is `u32::MAX`, the one count with no successor.
            if let Some(next) = cur.checked_add(1)
                && self
                    .state
                    .compare_exchange_weak(cur, next, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
            core::hint::spin_loop();
        }
    }

    /// Release a shared read lock previously acquired with [`read_lock`].
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only the host tests take the read side and no kernel path does, so the lint \
                      fires in non-test kernel builds alone"
        )
    )]
    pub fn read_unlock(&self)
    {
        self.state.fetch_sub(1, Ordering::Release);
    }

    /// Acquire the write lock. Spins until no readers or writers hold it.
    ///
    /// A contended wait is recorded in the calling CPU's lock-wait
    /// breadcrumb for the softlockup watchdog; the uncontended path
    /// records nothing. The acquisition stamps the holder fields.
    #[track_caller]
    pub fn write_lock(&self)
    {
        let site = core::panic::Location::caller();
        crate::sched::check_lock_hold_preemptible(crate::sched::LockKind::Derivation, site);
        // The uncontended probe is a strong CAS: a spurious weak failure
        // would divert an uncontended acquisition into the breadcrumb path.
        if self
            .state
            .compare_exchange(0, WRITE_LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::sched::lock_wait_enter(
                crate::sched::LockKind::Derivation,
                core::ptr::from_ref(&self.state).expose_provenance(),
            );
            loop
            {
                // Read before the compare: a failed one still takes the
                // word's cache line for writing, so waiters that only
                // compare pass it among themselves, and the holder's stamps
                // and its release, on the same line, wait for it.
                if self.state.load(Ordering::Relaxed) == 0
                    && self
                        .state
                        .compare_exchange_weak(
                            0,
                            WRITE_LOCKED,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    break;
                }
                core::hint::spin_loop();
            }
            crate::sched::lock_wait_exit();
        }
        let (tid, nr) = crate::sched::holder_info();
        self.holder_tid.store(tid, Ordering::Relaxed);
        self.holder_nr.store(nr, Ordering::Relaxed);
        self.holder_site
            .store(core::ptr::from_ref(site).cast_mut(), Ordering::Relaxed);
        self.holder
            .store(crate::sched::cpu_stamp(), Ordering::Relaxed);
    }

    /// Release the write lock previously acquired with [`write_lock`].
    pub fn write_unlock(&self)
    {
        self.holder.store(0, Ordering::Relaxed);
        self.state.store(0, Ordering::Release);
    }

    /// Release the write lock between two batches of a loop whose batch count
    /// a caller sizes, then take the interrupts pending on this CPU
    /// ([`interrupt_window`](crate::cap::object::interrupt_window)) before
    /// the next batch takes the lock again, so that the loop masks interrupts
    /// for one batch at a time. Every such loop releases the lock this way
    /// between its batches, and with [`write_unlock`](Self::write_unlock)
    /// after its last (core/kernel/docs/capability-internals.md § Global
    /// Derivation Lock).
    ///
    /// The caller holds no other lock and runs where an interrupt window may
    /// open: syscall context, or the deferred reclaim of a syscall epilogue
    /// or of the idle thread. The window keeps preemption disabled, so the
    /// caller stays on its CPU; what other CPUs change meanwhile is what they
    /// could change at any release, which the next batch revalidates.
    pub fn write_unlock_between_batches(&self)
    {
        self.write_unlock();
        #[cfg(not(test))]
        crate::cap::object::interrupt_window();
    }

    /// Snapshot the lock for the softlockup watchdog dump.
    pub fn debug_snapshot(&self) -> DerivationLockSnapshot
    {
        let site = self.holder_site.load(Ordering::Relaxed);
        DerivationLockSnapshot {
            state: self.state.load(Ordering::Relaxed),
            holder: self.holder.load(Ordering::Relaxed),
            tid: self.holder_tid.load(Ordering::Relaxed),
            syscall_nr: self.holder_nr.load(Ordering::Relaxed),
            // SAFETY: the pointer is null or a `Location::caller()` result,
            // which is `'static` program data.
            site: unsafe { site.cast_const().as_ref() },
        }
    }
}

// ── Tree manipulation ─────────────────────────────────────────────────────────

/// Resolve a [`SlotId`] to a slot reference.
///
/// Returns `None` if the `CSpace` is not registered, the index is invalid,
/// or the slot is Null (freed — see the occupancy gate below).
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` (write lock). The returned reference
/// is valid only while the lock is held and the `CSpace` is live.
pub(crate) unsafe fn resolve_slot(id: SlotId) -> Option<&'static CapabilitySlot>
{
    // SAFETY: the caller's contract is this function's.
    unsafe { resolve_in(id) }.map(|(_, slot)| slot)
}

/// [`resolve_slot`], with the `CSpace` the slot is in.
///
/// # Safety
///
/// As for [`resolve_slot`].
unsafe fn resolve_in(id: SlotId) -> Option<(&'static CSpace, &'static CapabilitySlot)>
{
    let cs_ptr = crate::cap::lookup_cspace(id.cspace_id, id.epoch)?;
    // SAFETY: cspace registry lookup validated; CSpace pointer lives as long as the registry entry.
    let cs = unsafe { &*cs_ptr };
    let slot = cs.slot(id.index.get())?;
    // Occupancy gate: a Null slot is not a derivation node — its `deriv_*`
    // fields hold free-slot links (core/kernel/docs/capability-internals.md
    // § Free Slot Tracking), which a derivation-side write would corrupt
    // into handing out an occupied slot. A stale `SlotId` naming a freed
    // slot resolves to `None` and the caller skips the edit. The gate is
    // stable under `DERIVATION_LOCK` because every occupied-to-free
    // transition holds it (core/kernel/docs/capability-internals.md § Global
    // Derivation Lock).
    if slot.is_null()
    {
        return None;
    }
    Some((cs, slot))
}

/// The link by which `at` names `node` as what comes after it: the first-child
/// link when `at` is `node`'s parent, the next link when it is the sibling
/// before `node`. `None` when `at` names `node` by neither, so an edit never
/// writes into a slot that is not `node`'s neighbour, whatever stale link led
/// to it.
///
/// Called for what `node`'s previous link names, and, for `node` a parent, for
/// its last child, whose next link names it.
fn forward_link(at: &CapabilitySlot, node: SlotId) -> Option<&SlotLink>
{
    [&at.deriv_first_child, &at.deriv_next]
        .into_iter()
        .find(|link| link.get() == Some(node))
}

/// The mirror of [`forward_link`]: the link by which `at` names `node` as what
/// comes before it, the last-child link of `node`'s parent or the previous
/// link of the sibling after `node`, or of `node`'s first child.
fn backward_link(at: &CapabilitySlot, node: SlotId) -> Option<&SlotLink>
{
    [&at.deriv_last_child, &at.deriv_prev]
        .into_iter()
        .find(|link| link.get() == Some(node))
}

/// A slot next to a node in the tree, with the link of that slot that names
/// the node back.
#[derive(Clone, Copy)]
struct Neighbour
{
    id: SlotId,
    back: &'static SlotLink,
}

/// A node's place in the tree: the at most four slots that name it.
struct Place
{
    /// The sibling before the node, or the parent of a first child.
    prev: Option<Neighbour>,
    /// The sibling after the node, or the parent of a last child.
    next: Option<Neighbour>,
    /// The node's first and last child, which are one slot when it has one.
    children: Option<(Neighbour, Neighbour)>,
    /// Whether every link of the node led to a slot that names it back.
    sound: bool,
}

impl Place
{
    /// Read the place of `node`, whose slot is `slot`, and clear its links.
    ///
    /// A neighbour that does not resolve or does not name `node` back is left
    /// out, and logged: only corruption produces one (see
    /// [`truncate_dead_link`]), and its index may since hold an unrelated
    /// capability. A child list with such an end is dropped whole. A stale
    /// sibling or parent link can also name an index that a child of `node` has
    /// since taken, and that slot names `node` back as its parent, so an end of
    /// the child list is never a neighbour too.
    ///
    /// # Safety
    ///
    /// Caller must hold `DERIVATION_LOCK` write lock, for as long as it uses
    /// the place.
    unsafe fn take(node: SlotId, slot: &CapabilitySlot) -> Self
    {
        // SAFETY: DERIVATION_LOCK held (caller contract).
        let find = |at: Option<SlotId>| at.and_then(|id| unsafe { resolve_slot(id) });
        // Both ends of a pair are one slot for an only child, whose parent is
        // on both sides of it, and for the parent of one: found once.
        let find_pair = |a: Option<SlotId>, b: Option<SlotId>| {
            let at_a = find(a);
            (at_a, if b == a { at_a } else { find(b) })
        };
        let ahead = |id: Option<SlotId>, at: Option<&'static CapabilitySlot>| {
            Some(Neighbour {
                id: id?,
                back: forward_link(at?, node)?,
            })
        };
        let behind = |id: Option<SlotId>, at: Option<&'static CapabilitySlot>| {
            Some(Neighbour {
                id: id?,
                back: backward_link(at?, node)?,
            })
        };
        let before = slot.deriv_prev.get();
        let after = slot.deriv_next.get();
        let first = slot.deriv_first_child.get();
        let last = slot.deriv_last_child.get();
        let (at_before, at_after) = find_pair(before, after);
        let children = first.zip(last).and_then(|_| {
            let (at_first, at_last) = find_pair(first, last);
            behind(first, at_first).zip(ahead(last, at_last))
        });
        let is_child =
            |id: SlotId| children.is_some_and(|(first, last)| id == first.id || id == last.id);
        let prev = ahead(before, at_before).filter(|n| !is_child(n.id));
        let next = behind(after, at_after).filter(|n| !is_child(n.id));
        let missing = |link: Option<SlotId>, found: bool| if found { None } else { link };
        let dead = missing(before, prev.is_some())
            .or(missing(after, next.is_some()))
            .or(missing(first.or(last), children.is_some()));
        if let Some(dead) = dead
        {
            log_dead_link(dead, "splice");
        }
        let place = Self {
            prev,
            next,
            children,
            sound: dead.is_none(),
        };
        slot.clear_links();
        place
    }
}

/// Link `child`, which carries no links, as the first child of `parent`.
///
/// The link is all-or-nothing: if either end fails to resolve (gone, or
/// freed; see the occupancy gate in `resolve_slot`), neither slot is
/// mutated and `false` is returned. A one-sided write in either direction
/// would leave a live slot holding a dangling `SlotId` that a later recycle
/// of the index could alias onto an unrelated live slot. The callers link a
/// slot filled under the same hold beneath one they revalidated under it, so
/// for them a dropped link is an invariant violation, which they assert on.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` write lock.
#[must_use]
pub unsafe fn link_child(parent: SlotId, child: SlotId) -> bool
{
    // SAFETY: DERIVATION_LOCK held (caller contract).
    let Some(child_slot) = (unsafe { resolve_slot(child) })
    else
    {
        return false;
    };
    // SAFETY: as above.
    let Some(parent_slot) = (unsafe { resolve_slot(parent) })
    else
    {
        return false;
    };
    let old_first = parent_slot.deriv_first_child.get();
    // SAFETY: as above.
    let first_slot = old_first.and_then(|first| unsafe { resolve_slot(first) });
    if let Some(back) = first_slot.and_then(|first| backward_link(first, parent))
    {
        back.set(Some(child));
    }
    parent_slot.deriv_first_child.set(Some(child));
    if old_first.is_none()
    {
        parent_slot.deriv_last_child.set(Some(child));
    }
    child_slot.deriv_prev.set(Some(parent));
    child_slot.deriv_next.set(Some(old_first.unwrap_or(parent)));
    true
}

/// Take `node`, whose slot is `slot`, out of the tree and put its children in
/// its place in the list it was on, so they stay below every ancestor of
/// `node`. The children of a root become a list without a parent. A fixed
/// number of link edits, however many children there are.
///
/// Returns `false` when a link of `node` was dead, which only corruption
/// produces: what it led to is out of the tree (see [`truncate_dead_link`]).
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` write lock. `slot` is the occupied slot
/// `node` names.
pub unsafe fn splice_out(node: SlotId, slot: &CapabilitySlot) -> bool
{
    // SAFETY: DERIVATION_LOCK held (caller contract), to the end of this
    // function.
    let place = unsafe { Place::take(node, slot) };
    let prev = place.prev.map(|n| n.id);
    let next = place.next.map(|n| n.id);
    let (after_prev, before_next) = match place.children
    {
        Some((first, last)) =>
        {
            first.back.set(prev);
            last.back.set(next);
            (Some(first.id), Some(last.id))
        }
        // An only child: its parent is on both sides, and has no child left.
        None if prev == next => (None, None),
        None => (next, prev),
    };
    if let Some(n) = place.prev
    {
        n.back.set(after_prev);
    }
    if let Some(n) = place.next
    {
        n.back.set(before_next);
    }
    place.sound
}

/// Give `new`, which carries no links, the place of `old` in the tree: its
/// position in the list it is on, and its children. `old` is then out of the
/// tree. A fixed number of link edits, however many children there are. Does
/// nothing when either does not resolve.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` write lock.
pub unsafe fn replace(old: SlotId, new: SlotId)
{
    // SAFETY: DERIVATION_LOCK held (caller contract).
    let Some(old_slot) = (unsafe { resolve_slot(old) })
    else
    {
        return;
    };
    // SAFETY: as above.
    let Some(new_slot) = (unsafe { resolve_slot(new) })
    else
    {
        return;
    };
    // SAFETY: as above.
    let place = unsafe { Place::take(old, old_slot) };
    let (first, last) = place.children.unzip();
    for (link, neighbour) in [
        (&new_slot.deriv_prev, place.prev),
        (&new_slot.deriv_next, place.next),
        (&new_slot.deriv_first_child, first),
        (&new_slot.deriv_last_child, last),
    ]
    {
        link.set(neighbour.map(|n| n.id));
        if let Some(n) = neighbour
        {
            n.back.set(Some(new));
        }
    }
}

/// Maximum number of slots a single [`revoke_subtree_batch`] call frees, each
/// with one splice: the revoke batch size.
///
/// It also bounds the BSS dealloc-output
/// buffer (`MAX_REVOKE_EDITS` entries × 8 bytes = 2 KiB). The caller copies
/// the output buffer to an array of the same bound in its CPU's syscall
/// scratch buffer (`syscall::scratch`, so the DERIVATION write lock can be
/// released before the dealloc loop), which is sized for it. Subtrees larger
/// than one batch are handled by calling [`revoke_subtree_batch`] repeatedly
/// until it reports no more work; the batch size bounds lock hold time and
/// the snapshot's size, not the revocable subtree size.
pub const MAX_REVOKE_EDITS: usize = 256;

/// Output buffer for [`revoke_subtree_batch`]. `static mut` because the
/// surrounding `DERIVATION_LOCK` write lock guarantees a single in-flight
/// caller across all CPUs.
static mut REVOKE_OBJECTS: [Option<FreedRef>; MAX_REVOKE_EDITS] = [None; MAX_REVOKE_EDITS];

/// How a [`revoke_subtree_batch`] call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchStatus
{
    /// The root has no children left; the subtree is fully cleared.
    Cleared,
    /// The edit budget ran out with work remaining; call again after
    /// releasing the lock, deallocating the collected objects, and
    /// revalidating the root.
    MoreWork,
    /// A derivation link failed to resolve, which only corruption produces
    /// (core/kernel/docs/capability-internals.md § Revocation Algorithm). The
    /// dangling chain was truncated for containment; the caller must surface
    /// an error rather than report a clean revoke.
    DeadLink,
}

/// Free at most [`MAX_REVOKE_EDITS`] descendants of `root`, returning the
/// references the freed slots held, for the caller to release outside the
/// lock, and how the batch ended.
///
/// The root slot itself is NOT touched. On [`BatchStatus::MoreWork`] the
/// caller must call again, re-acquiring the lock and revalidating the root
/// in between. The edit algorithm, its O(N) termination bound, and why the
/// syscall pins the root across batches (`CapabilitySlot::pinned`) are
/// defined in core/kernel/docs/capability-internals.md § Revocation
/// Algorithm.
///
/// The returned slice borrows from [`REVOKE_OBJECTS`]; the caller must
/// finish consuming it before any other call. The `DERIVATION_LOCK` held
/// across this call enforces that exclusivity.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` write lock. Derivation links
/// reachable from a live slot resolve, save for corruption
/// (core/kernel/docs/capability-internals.md § Revocation Algorithm); a link
/// that fails to resolve is contained: the walk truncates the chain hanging
/// from it, logs it, and reports [`BatchStatus::DeadLink`].
pub unsafe fn revoke_subtree_batch(root: SlotId) -> (&'static [Option<FreedRef>], BatchStatus)
{
    // SAFETY: the caller's contract is this function's.
    unsafe { revoke_batch(root, MAX_REVOKE_EDITS) }
}

/// [`revoke_subtree_batch`] with an edit budget of `budget` (clamped to
/// 1..=[`MAX_REVOKE_EDITS`]), so a host test can end a revoke's batches
/// between any two frees.
///
/// # Safety
///
/// As [`revoke_subtree_batch`].
#[cfg(test)]
pub(crate) unsafe fn revoke_subtree_batch_with_budget(
    root: SlotId,
    budget: usize,
) -> (&'static [Option<FreedRef>], BatchStatus)
{
    // SAFETY: the caller's contract is this function's.
    unsafe { revoke_batch(root, budget.clamp(1, MAX_REVOKE_EDITS)) }
}

/// The body of [`revoke_subtree_batch`]: at most `max_edits` frees, which is
/// at most [`MAX_REVOKE_EDITS`], the output buffer's length.
///
/// # Safety
///
/// As [`revoke_subtree_batch`].
unsafe fn revoke_batch(root: SlotId, max_edits: usize)
-> (&'static [Option<FreedRef>], BatchStatus)
{
    // SAFETY: DERIVATION_LOCK held → single-threaded access to the static
    // output buffer. Entries are written before `out_count` advances and
    // callers read only `..out_count`, so stale entries beyond the returned
    // length are never observed.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(REVOKE_OBJECTS) };
    let mut out_count: usize = 0;
    // Slots freed this batch. Distinct from `out_count`: an objectless slot
    // produces no dealloc entry.
    let mut steps: usize = 0;

    // The lock is held across the batch, so the root stays where it is.
    // SAFETY: DERIVATION_LOCK held; ensures exclusive access to the tree.
    let Some(root_slot) = (unsafe { resolve_slot(root) })
    else
    {
        // The caller's per-batch revalidation is what tells a vanished root
        // apart from a cleared subtree.
        return (collected(out, out_count), BatchStatus::Cleared);
    };

    loop
    {
        // Either end tells that children are left: after corruption the list
        // can have lost one.
        let first = root_slot.deriv_first_child.get();
        let Some(head) = first.or(root_slot.deriv_last_child.get())
        else
        {
            return (collected(out, out_count), BatchStatus::Cleared);
        };

        // The first child names root back. A slot that does not is not its
        // child but whatever has taken the index since, and is not freed.
        // SAFETY: DERIVATION_LOCK held; ensures exclusive access to the tree.
        let named_back =
            unsafe { resolve_in(head) }.filter(|(_, slot)| slot.deriv_prev.get() == Some(root));
        let Some((cs, slot)) = named_back
        else
        {
            // SAFETY: DERIVATION_LOCK held (see Safety: corruption path).
            unsafe { truncate_dead_link(root, head) };
            return (collected(out, out_count), BatchStatus::DeadLink);
        };

        // The head's children take its place on root's list, and it is freed,
        // so every step frees a slot and the walk needs no stack.
        // SAFETY: DERIVATION_LOCK held; slot is the live slot head names.
        let sound = unsafe { splice_out(head, slot) };
        let freed = cs.free_found(head.index, slot);
        // At most one object per step, and the batch ends after `max_edits` (at
        // most `MAX_REVOKE_EDITS`) steps, so the buffer always has the entry.
        // Were it full, the object would keep the reference its slot
        // held: leaked, never freed while referenced.
        if let Some(object) = freed
            && let Some(entry) = out.get_mut(out_count)
        {
            *entry = Some(object);
            out_count = out_count.saturating_add(1);
        }
        if !sound
        {
            return (collected(out, out_count), BatchStatus::DeadLink);
        }

        // Below `max_edits`, checked below: does not saturate.
        steps = steps.saturating_add(1);
        if steps >= max_edits
        {
            return (collected(out, out_count), BatchStatus::MoreWork);
        }
    }
}

/// The first `count` entries of the revoke output buffer, the objects one
/// [`revoke_subtree_batch`] call collected. `count` counts the entries
/// written, so it never passes the buffer's end.
fn collected(out: &'static [Option<FreedRef>], count: usize) -> &'static [Option<FreedRef>]
{
    out.get(..count).unwrap_or_default()
}

/// Containment for a dead derivation link: log it and empty `owner`'s child
/// list, abandoning the chain behind `dead`, the head that does not resolve
/// or does not name `owner` back.
///
/// Cutting the whole chain is the tightest containment available: the dead
/// node's links lived in storage reclaimed with its `CSpace`, or were
/// cleared when its slot was freed, so
/// the rest of the chain cannot be located to splice past it. How a revoke
/// reports this, and how a delete, a move and a teardown drain treat a node
/// whose child list has a dead end, is
/// defined in core/kernel/docs/capability-internals.md § Revocation
/// Algorithm.
///
/// An abandoned node keeps its links, the last one's to `owner` among them,
/// so it is outside every ancestor's revoke reach from here on, and
/// once a slot they name is recycled they alias whatever occupies it. Every
/// edit writes a neighbour only through the link by which it names the node
/// back ([`Place::take`]), so the abandoned node's own later delete or move
/// cannot edit the aliased slot's lists.
///
/// # Safety
///
/// Caller must hold `DERIVATION_LOCK` write lock.
unsafe fn truncate_dead_link(owner: SlotId, dead: SlotId)
{
    log_dead_link(dead, "revoke");
    // SAFETY: DERIVATION_LOCK held (caller contract).
    if let Some(owner_slot) = unsafe { resolve_slot(owner) }
    {
        owner_slot.deriv_first_child.set(None);
        owner_slot.deriv_last_child.set(None);
    }
}

/// Log a derivation link that does not lead to a live neighbour.
fn log_dead_link(dead: SlotId, context: &str)
{
    #[cfg(not(test))]
    crate::kprintln!(
        warn: "cap: dead derivation link truncated, cspace={} slot={} context={}",
        dead.cspace_id,
        dead.index.get(),
        context
    );
    #[cfg(test)]
    let _ = (dead, context);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Host-test harness shared by the derivation-tree modules (`derivation`,
/// `transfer`, `drain`, `forest_property`).
///
/// Each test registers heap-backed `CSpaces` in the shared test registry
/// under hard-coded ids unique to that test (the registry is a
/// process-wide static and `cargo test` runs tests concurrently). The
/// ids sit far above any fresh id the host-test registry's `alloc_cspace_id`
/// hands out in this suite and below the recycle test's reserved top id;
/// nothing enforces that — a new direct-registration test must pick an
/// unused id. Leaked Boxes are acceptable — the process exits after the
/// run. The global `DERIVATION_LOCK` is taken for fidelity with the
/// production contract; these tests assert only after `write_unlock`, so
/// a failing assertion unwinds without wedging the other tests on the
/// lock (`free_slot`'s `debug_assert!` on an empty slot, reachable under the
/// hold, guards a condition these tests never provoke).
#[cfg(test)]
pub(crate) mod harness
{
    use super::*;
    use crate::cap::slot::CapTag;
    use core::num::NonZeroU32;

    pub(crate) fn mk_registered_cspace(id: crate::cap::slot::CSpaceId) -> *mut CSpace
    {
        let cs = Box::leak(Box::new(CSpace::new(id)));
        crate::cap::register_cspace(id, cs).expect("register test cspace");
        core::ptr::from_mut(cs)
    }

    /// Populate one slot (Endpoint tag, dangling object pointer — the batch
    /// only collects object pointers, never dereferences them) and return
    /// its stamped `SlotId`.
    pub(crate) fn occupy(cs: *mut CSpace, id: crate::cap::slot::CSpaceId) -> SlotId
    {
        // SAFETY: single-threaded test ownership of the leaked CSpace.
        let cs = unsafe { &*cs };
        let idx = cs
            .insert_cap(
                CapTag::Endpoint,
                crate::cap::slot::Rights::NONE,
                0,
                core::ptr::NonNull::dangling(),
            )
            .expect("insert");
        SlotId::current(id, idx)
    }

    /// [`splice_out`] of the occupied slot `id` names; `false` also when it
    /// names none.
    ///
    /// # Safety
    ///
    /// `DERIVATION_LOCK` must be held.
    pub(crate) unsafe fn splice(id: SlotId) -> bool
    {
        // SAFETY: caller contract.
        unsafe { resolve_slot(id) }.is_some_and(|slot| {
            // SAFETY: caller contract; slot is the one id names.
            unsafe { splice_out(id, slot) }
        })
    }

    /// Derivation links to hand-write into a slot (see [`set_links`]).
    #[derive(Clone, Copy)]
    pub(crate) struct Links
    {
        pub(crate) prev: Option<SlotId>,
        pub(crate) next: Option<SlotId>,
    }

    /// Hand-write `id`'s own place in a list; `false` if the slot does not
    /// resolve. Callers assert on the result after releasing the lock.
    ///
    /// # Safety
    ///
    /// `DERIVATION_LOCK` must be held.
    pub(crate) unsafe fn set_links(id: SlotId, links: Links) -> bool
    {
        // SAFETY: caller contract.
        match unsafe { resolve_slot(id) }
        {
            Some(slot) =>
            {
                slot.deriv_prev.set(links.prev);
                slot.deriv_next.set(links.next);
                true
            }
            None => false,
        }
    }

    /// The most links a helper follows along one list, so that a cyclic one
    /// ends the walk, not the suite.
    const WALK_LIMIT: usize = 100_000;

    /// `id`'s parent, found as no production path finds it: along the list to
    /// the last child, whose next link names the parent. `None` for a root
    /// and for a slot that does not resolve.
    ///
    /// # Safety
    ///
    /// `DERIVATION_LOCK` must be held.
    pub(crate) unsafe fn parent_of(id: SlotId) -> Option<SlotId>
    {
        let mut cur = id;
        for _ in 0..WALK_LIMIT
        {
            // SAFETY: caller contract.
            let next = unsafe { resolve_slot(cur) }?.deriv_next.get()?;
            // SAFETY: caller contract.
            if unsafe { resolve_slot(next) }?.deriv_last_child.get() == Some(cur)
            {
                return Some(next);
            }
            cur = next;
        }
        None
    }

    /// `id`'s children, first to last, when the list is sound: every child
    /// names the one before it back, and both ends name `id`. `None` when it
    /// is not, or `id` does not resolve.
    ///
    /// # Safety
    ///
    /// `DERIVATION_LOCK` must be held.
    pub(crate) unsafe fn children_of(id: SlotId) -> Option<Vec<SlotId>>
    {
        // SAFETY: caller contract.
        let slot = unsafe { resolve_slot(id) }?;
        let last = slot.deriv_last_child.get();
        let mut out = Vec::new();
        let Some(mut cur) = slot.deriv_first_child.get()
        else
        {
            return last.is_none().then_some(out);
        };
        let mut before = id;
        while out.len() < WALK_LIMIT
        {
            // SAFETY: caller contract.
            let child = unsafe { resolve_slot(cur) }?;
            if child.deriv_prev.get() != Some(before)
            {
                return None;
            }
            out.push(cur);
            let next = child.deriv_next.get()?;
            if Some(cur) == last
            {
                return (next == id).then_some(out);
            }
            before = cur;
            cur = next;
        }
        None
    }

    pub(crate) fn count_populated(cs: *mut CSpace) -> usize
    {
        // SAFETY: single-threaded test ownership.
        unsafe { (*cs).populated_count() }
    }

    /// Link pre-occupied `nodes` as a derive chain under `root` (each node
    /// the sole child of the previous). Nodes are allocated by the caller
    /// before locking so no fallible call runs while `DERIVATION_LOCK` is
    /// held. Returns whether every link landed; callers assert on it after
    /// releasing the lock.
    ///
    /// # Safety
    ///
    /// `DERIVATION_LOCK` must be held across the call.
    pub(crate) unsafe fn link_chain(root: SlotId, nodes: &[SlotId]) -> bool
    {
        let mut parent = root;
        let mut linked = true;
        for &child in nodes
        {
            // SAFETY: DERIVATION_LOCK held by caller; both slots live.
            linked &= unsafe { link_child(parent, child) };
            parent = child;
        }
        linked
    }

    /// [`occupy`] `len` slots up front, before the caller takes
    /// `DERIVATION_LOCK` — no fallible allocation may run under the global
    /// lock (a panic there would wedge the whole suite).
    pub(crate) fn occupy_many(
        cs: *mut CSpace,
        id: crate::cap::slot::CSpaceId,
        len: usize,
    ) -> Vec<SlotId>
    {
        (0..len).map(|_| occupy(cs, id)).collect()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn read_lock_unlock()
    {
        let lock = DerivationLock::new();
        lock.read_lock();
        assert_eq!(lock.state.load(Ordering::Relaxed), 1);
        lock.read_unlock();
        assert_eq!(lock.state.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn multiple_readers()
    {
        let lock = DerivationLock::new();
        lock.read_lock();
        lock.read_lock();
        assert_eq!(lock.state.load(Ordering::Relaxed), 2);
        lock.read_unlock();
        lock.read_unlock();
        assert_eq!(lock.state.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn write_lock_unlock()
    {
        let lock = DerivationLock::new();
        lock.write_lock();
        assert_eq!(lock.state.load(Ordering::Relaxed), WRITE_LOCKED);
        lock.write_unlock();
        assert_eq!(lock.state.load(Ordering::Relaxed), 0);
    }

    // The host stub stamps cpu 1 (`cpu_stamp() == 1`); the site is this test.
    #[test]
    fn write_unlock_between_batches_releases_the_lock()
    {
        let lock = DerivationLock::new();
        lock.write_lock();
        lock.write_unlock_between_batches();
        let snap = lock.debug_snapshot();
        assert_eq!(snap.state, 0, "the lock is free after the release");
        assert_eq!(snap.holder, 0, "no holder is recorded after the release");
        lock.write_lock();
        lock.write_unlock();
    }

    #[test]
    fn write_lock_stamps_holder_and_unlock_clears_it()
    {
        let lock = DerivationLock::new();
        let before = lock.debug_snapshot();
        assert_eq!((before.state, before.holder), (0, 0));
        assert!(before.site.is_none());

        lock.write_lock();
        let held = lock.debug_snapshot();
        assert_eq!((held.state, held.holder), (WRITE_LOCKED, 1));
        assert_eq!(held.site.map(std::panic::Location::file), Some(file!()));

        lock.write_unlock();
        let released = lock.debug_snapshot();
        assert_eq!((released.state, released.holder), (0, 0));
        assert!(released.site.is_some(), "the last acquisition stays named");
    }

    use super::harness::*;
    use crate::cap::slot::CapTag;

    #[test]
    fn revoke_batch_clears_mixed_tree_and_preserves_root()
    {
        const ID: crate::cap::slot::CSpaceId = 3101;
        let cs = mk_registered_cspace(ID);
        let root = occupy(cs, ID);
        // Allocate before locking — no fallible call under the global lock.
        let children = occupy_many(cs, ID, 3);
        let grandchildren = occupy_many(cs, ID, 12);
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        for (child, chunk) in children.iter().zip(grandchildren.chunks(4))
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(root, *child) };
            for grandchild in chunk
            {
                // SAFETY: as above.
                linked &= unsafe { link_child(*child, *grandchild) };
            }
        }
        // SAFETY: DERIVATION_LOCK held.
        let (objects, status) = unsafe { revoke_subtree_batch(root) };
        let collected = objects.len();
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup links must land");
        assert_eq!(status, BatchStatus::Cleared);
        assert_eq!(
            collected,
            children.len() + grandchildren.len(),
            "every child and grandchild collected"
        );
        assert_eq!(count_populated(cs), 1, "only the root survives");
        // SAFETY: test ownership.
        let root_slot = unsafe { (*cs).slot(root.index.get()) }.expect("root slot");
        assert_eq!(root_slot.tag(), CapTag::Endpoint, "root untouched");
        assert!(root_slot.unlinked(), "root childless");
        crate::cap::unregister_cspace(ID);
    }

    // A step frees one slot, so this chain takes exactly two batches.
    const BUDGET_CHAIN: usize = MAX_REVOKE_EDITS + 44;

    // Defect guarded: a batch that frees more than its bound in one hold, or
    // a step that frees nothing.
    #[test]
    fn revoke_batch_frees_its_budget_then_clears()
    {
        const ID: crate::cap::slot::CSpaceId = 3102;
        let cs = mk_registered_cspace(ID);
        let root = occupy(cs, ID);
        let nodes = occupy_many(cs, ID, BUDGET_CHAIN);
        DERIVATION_LOCK.write_lock();
        // SAFETY: DERIVATION_LOCK held; all nodes live.
        let linked = unsafe { link_chain(root, &nodes) };

        // SAFETY: DERIVATION_LOCK held.
        let (first_objects, first_status) = unsafe { revoke_subtree_batch(root) };
        let first_freed = first_objects.len();
        // SAFETY: DERIVATION_LOCK held.
        let (second_objects, second_status) = unsafe { revoke_subtree_batch(root) };
        let second_freed = second_objects.len();
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup chain must land");
        assert_eq!(first_status, BatchStatus::MoreWork);
        assert_eq!(first_freed, MAX_REVOKE_EDITS);
        assert_eq!(second_status, BatchStatus::Cleared);
        assert_eq!(first_freed + second_freed, BUDGET_CHAIN);
        assert_eq!(count_populated(cs), 1, "only the root survives");
        crate::cap::unregister_cspace(ID);
    }

    // Defect guarded: a survivor of a batch that lost an ancestor still live,
    // which that ancestor's own revoke would then miss.
    #[test]
    fn revoke_batch_leaves_survivors_below_their_live_ancestors()
    {
        const ID: crate::cap::slot::CSpaceId = 3105;
        let cs = mk_registered_cspace(ID);
        let root = occupy(cs, ID);
        let [a, b, a1, a2, a1x] = [(); 5].map(|()| occupy(cs, ID));
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        // A link goes first in its list: root → [a → [a1 → [a1x], a2], b].
        for (parent, child) in [(root, b), (root, a), (a, a2), (a, a1), (a1, a1x)]
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(parent, child) };
        }
        // SAFETY: DERIVATION_LOCK held.
        let (objects, status) = unsafe { revoke_subtree_batch_with_budget(root, 1) };
        let freed = objects.len();
        // SAFETY: DERIVATION_LOCK held.
        let lists = [root, a1].map(|s| unsafe { children_of(s) });
        // SAFETY: DERIVATION_LOCK held.
        let gone = unsafe { resolve_slot(a) }.is_none();
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup links must land");
        assert_eq!((freed, status), (1, BatchStatus::MoreWork));
        assert!(gone, "the first child is freed");
        assert_eq!(
            lists,
            [Some(vec![a1, a2, b]), Some(vec![a1x])],
            "its children take its place, their own below them"
        );
        crate::cap::unregister_cspace(ID);
    }

    #[test]
    fn link_child_dead_child_leaves_parent_untouched()
    {
        const ID_A: crate::cap::slot::CSpaceId = 3106;
        const ID_B: crate::cap::slot::CSpaceId = 3107;
        let cs_a = mk_registered_cspace(ID_A);
        let cs_b = mk_registered_cspace(ID_B);
        let root = occupy(cs_a, ID_A);
        let live_child = occupy(cs_a, ID_A);
        let dead_child = occupy(cs_b, ID_B);
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        // SAFETY: DERIVATION_LOCK held; both slots live.
        linked &= unsafe { link_child(root, live_child) };
        // The child's CSpace vanishes before the (stale) link attempt.
        crate::cap::unregister_cspace(ID_B);
        // SAFETY: DERIVATION_LOCK held; the dead end must be tolerated.
        let dead_linked = unsafe { link_child(root, dead_child) };
        // SAFETY: DERIVATION_LOCK held.
        let root_first = unsafe { resolve_slot(root) }.and_then(|s| s.deriv_first_child.get());
        // SAFETY: DERIVATION_LOCK held.
        let live_prev = unsafe { resolve_slot(live_child) }.map(|s| s.deriv_prev.get());
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup links must land");
        assert!(!dead_linked, "a dead child must not link");
        assert_eq!(
            root_first,
            Some(live_child),
            "parent must not point at the dead child"
        );
        assert_eq!(
            live_prev,
            Some(Some(root)),
            "the first child's prev link must be untouched"
        );
        crate::cap::unregister_cspace(ID_A);
    }

    /// Every shape a splice meets: `node` with `before` siblings before it and
    /// `after` after it, under a parent or (a deleted root's children) under
    /// none, with `kids` children of its own.
    struct Shape
    {
        parent: Option<SlotId>,
        before: Vec<SlotId>,
        node: SlotId,
        after: Vec<SlotId>,
        kids: Vec<SlotId>,
    }

    /// Run `edit` on each shape of up to two siblings a side and three
    /// children, and check the list the node was on afterwards: `expect` names
    /// its members, first to last.
    fn for_each_shape(
        id: crate::cap::slot::CSpaceId,
        edit: impl Fn(*mut crate::cap::cspace::CSpace, &Shape) -> Option<SlotId>,
        expect: impl Fn(&Shape, Option<SlotId>) -> Vec<SlotId>,
    )
    {
        let cs = mk_registered_cspace(id);
        for case in 0..3 * 3 * 4 * 2
        {
            let (before, after) = (case % 3, case / 3 % 3);
            let (kids, rootless) = (case / 9 % 4, case / 36 == 1);
            let root = occupy(cs, id);
            let shape = Shape {
                parent: (!rootless).then_some(root),
                before: occupy_many(cs, id, before),
                node: occupy(cs, id),
                after: occupy_many(cs, id, after),
                kids: occupy_many(cs, id, kids),
            };
            let list = [&shape.before[..], &[shape.node], &shape.after[..]].concat();
            DERIVATION_LOCK.write_lock();
            let mut linked = true;
            for (parent, children) in [(root, &list), (shape.node, &shape.kids)]
            {
                for &child in children.iter().rev()
                {
                    // SAFETY: DERIVATION_LOCK held; both slots live.
                    linked &= unsafe { link_child(parent, child) };
                }
            }
            // SAFETY: DERIVATION_LOCK held.
            let sound = !rootless || unsafe { splice(root) };
            DERIVATION_LOCK.write_unlock();
            assert!(linked && sound, "case {case}: setup");

            let new = edit(cs, &shape);
            let expected = expect(&shape, new);

            DERIVATION_LOCK.write_lock();
            // SAFETY: DERIVATION_LOCK held.
            let node_out = unsafe { resolve_slot(shape.node) }.map(CapabilitySlot::unlinked);
            // SAFETY: DERIVATION_LOCK held.
            let listed = unsafe { children_of(root) };
            let ends: Vec<_> = expected
                .iter()
                .map(|&s| {
                    // SAFETY: DERIVATION_LOCK held.
                    unsafe { resolve_slot(s) }.map(|s| (s.deriv_prev.get(), s.deriv_next.get()))
                })
                .collect();
            // SAFETY: DERIVATION_LOCK held.
            let moved_kids = new.map(|new| unsafe { children_of(new) });
            DERIVATION_LOCK.write_unlock();

            assert_eq!(node_out, Some(true), "case {case}: the node is out");
            let in_root = if rootless
            {
                Vec::new()
            }
            else
            {
                expected.clone()
            };
            assert_eq!(listed, Some(in_root), "case {case}: the parent's list");
            for (i, link) in ends.into_iter().enumerate()
            {
                let before = i.checked_sub(1).map(|i| expected[i]).or(shape.parent);
                let after = expected.get(i + 1).copied().or(shape.parent);
                assert_eq!(link, Some((before, after)), "case {case}: member {i}");
            }
            if let Some(kids) = moved_kids
            {
                assert_eq!(kids, Some(shape.kids.clone()), "case {case}: its children");
            }
        }
        crate::cap::unregister_cspace(id);
    }

    // Defect guarded: a delete that drops, reorders or misplaces the deleted
    // node's children, or leaves an end of a list naming it.
    #[test]
    fn splice_out_puts_the_children_in_the_nodes_place()
    {
        for_each_shape(
            3108,
            |_, shape| {
                DERIVATION_LOCK.write_lock();
                // SAFETY: DERIVATION_LOCK held; the node is live.
                let sound = unsafe { splice(shape.node) };
                DERIVATION_LOCK.write_unlock();
                assert!(sound, "every link of the node is live");
                None
            },
            |shape, _| [&shape.before[..], &shape.kids[..], &shape.after[..]].concat(),
        );
    }

    // Defect guarded: a move that changes the place, or loses a child, of the
    // capability it moves.
    #[test]
    fn replace_gives_the_new_slot_the_place_and_the_children()
    {
        const ID: crate::cap::slot::CSpaceId = 3109;
        for_each_shape(
            ID,
            |cs, shape| {
                let new = occupy(cs, ID);
                DERIVATION_LOCK.write_lock();
                // SAFETY: DERIVATION_LOCK held; both slots are live.
                unsafe { replace(shape.node, new) };
                DERIVATION_LOCK.write_unlock();
                Some(new)
            },
            |shape, new| {
                let new = new.expect("the new slot");
                [&shape.before[..], &[new], &shape.after[..]].concat()
            },
        );
    }

    // Defect guarded: a node abandoned behind a dead link whose own delete
    // edits whatever has taken the index a stale link of it names.
    #[test]
    fn splice_out_leaves_slots_that_do_not_name_the_node_back_untouched()
    {
        const ID: crate::cap::slot::CSpaceId = 3114;
        let cs = mk_registered_cspace(ID);
        let [parent, first, second, orphan] = [(); 4].map(|()| occupy(cs, ID));
        DERIVATION_LOCK.write_lock();
        let mut set = true;
        for child in [second, first]
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            set &= unsafe { link_child(parent, child) };
        }
        let mut sound = Vec::new();
        let mut lists = Vec::new();
        // As a first child, as a last one, and between two siblings.
        for (prev, next) in [(parent, first), (second, parent), (first, second)]
        {
            let links = Links {
                prev: Some(prev),
                next: Some(next),
            };
            // SAFETY: DERIVATION_LOCK held.
            set &= unsafe { set_links(orphan, links) };
            // SAFETY: DERIVATION_LOCK held.
            sound.push(unsafe { splice(orphan) });
            // SAFETY: DERIVATION_LOCK held.
            lists.push(unsafe { children_of(parent) });
        }
        // SAFETY: DERIVATION_LOCK held.
        let out = unsafe { resolve_slot(orphan) }.map(CapabilitySlot::unlinked);
        DERIVATION_LOCK.write_unlock();

        assert!(set, "setup must land");
        assert_eq!(sound, [false; 3], "each dead link is reported");
        assert!(
            lists.iter().all(|l| *l == Some(vec![first, second])),
            "the list the stale links name is as it was: {lists:?}"
        );
        assert_eq!(out, Some(true), "the node itself leaves the tree");
        crate::cap::unregister_cspace(ID);
    }

    // Defect guarded: a stale sibling link whose index a child of the node has
    // taken, which names the node back as its parent: taken for a sibling, the
    // child would be linked to itself.
    #[test]
    fn a_child_at_a_stale_neighbours_index_is_no_neighbour()
    {
        const ID: crate::cap::slot::CSpaceId = 3110;
        let cs = mk_registered_cspace(ID);
        let node = occupy(cs, ID);
        let child = occupy(cs, ID);
        for (prev, next) in [(Some(child), None), (None, Some(child))]
        {
            DERIVATION_LOCK.write_lock();
            // SAFETY: DERIVATION_LOCK held; both slots live.
            let mut set = unsafe { link_child(node, child) };
            // SAFETY: DERIVATION_LOCK held.
            set &= unsafe { set_links(node, Links { prev, next }) };
            // SAFETY: DERIVATION_LOCK held.
            let sound = unsafe { splice(node) };
            // SAFETY: DERIVATION_LOCK held.
            let out = [node, child]
                // SAFETY: DERIVATION_LOCK held.
                .map(|s| unsafe { resolve_slot(s) }.map(CapabilitySlot::unlinked));
            DERIVATION_LOCK.write_unlock();

            assert!(set, "setup must land");
            assert!(!sound, "the stale link is reported");
            assert_eq!(out, [Some(true); 2], "the child is a root alone");
        }
        crate::cap::unregister_cspace(ID);
    }

    // Defect guarded: a child list with a dead end spliced into the parent's,
    // so that the dead link reaches a list that was sound.
    #[test]
    fn splice_out_drops_a_child_list_with_a_dead_end()
    {
        const ID_A: crate::cap::slot::CSpaceId = 3111;
        const ID_B: crate::cap::slot::CSpaceId = 3112;
        let cs_a = mk_registered_cspace(ID_A);
        let [root, front, back] = [(); 3].map(|()| occupy(cs_a, ID_A));
        let cs_b = mk_registered_cspace(ID_B);
        let foreign = occupy_many(cs_b, ID_B, 2);
        let live = occupy_many(cs_a, ID_A, 2);
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        // root → [front → [dead, live], back → [live, dead]].
        for (parent, child) in [
            (root, back),
            (root, front),
            (front, live[0]),
            (front, foreign[0]),
            (back, foreign[1]),
            (back, live[1]),
        ]
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(parent, child) };
        }
        crate::cap::unregister_cspace(ID_B);
        // SAFETY: DERIVATION_LOCK held.
        let sound = [front, back].map(|s| unsafe { splice(s) });
        // SAFETY: DERIVATION_LOCK held.
        let left = unsafe { children_of(root) };
        // The live children were abandoned with their links; each leaves by
        // its own delete, touching nothing.
        // SAFETY: DERIVATION_LOCK held.
        let late = [live[0], live[1]].map(|s| unsafe { splice(s) });
        // SAFETY: DERIVATION_LOCK held.
        let after = unsafe { children_of(root) };
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup links must land");
        assert_eq!(sound, [false; 2], "a dead end is reported, at either end");
        assert_eq!(left, Some(vec![]), "nothing of the dropped lists is linked");
        assert_eq!(late, [false; 2]);
        assert_eq!(after, Some(vec![]));
        crate::cap::unregister_cspace(ID_A);
    }

    // Defect guarded: a revoke that frees the unrelated capability at an index
    // a stale child link names, or that reports a list which lost a member as
    // cleared.
    #[test]
    fn revoke_batch_does_not_free_what_took_a_dead_childs_index()
    {
        const ID: crate::cap::slot::CSpaceId = 3115;
        let cs = mk_registered_cspace(ID);
        let root = occupy(cs, ID);
        let kids = occupy_many(cs, ID, 3);
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        for &child in kids.iter().rev()
        {
            // SAFETY: DERIVATION_LOCK held; both slots live.
            linked &= unsafe { link_child(root, child) };
        }
        // The middle child freed without a splice, and its index taken.
        // SAFETY: single-threaded test ownership.
        unsafe { (*cs).free_slot(kids[1].index.get()) };
        DERIVATION_LOCK.write_unlock();
        let other = occupy(cs, ID);

        let mut results = Vec::new();
        for _ in 0..3
        {
            DERIVATION_LOCK.write_lock();
            // SAFETY: DERIVATION_LOCK held.
            let (objects, status) = unsafe { revoke_subtree_batch(root) };
            results.push((objects.len(), status));
            DERIVATION_LOCK.write_unlock();
        }

        assert!(linked, "setup links must land");
        assert_eq!(other, kids[1], "the index is recycled");
        assert_eq!(
            results,
            [
                (1, BatchStatus::DeadLink),
                (0, BatchStatus::DeadLink),
                (0, BatchStatus::Cleared)
            ],
            "the first child is freed, the lost end reported, then nothing is left"
        );
        assert_eq!(
            count_populated(cs),
            3,
            "the root, the unrelated capability and the abandoned one"
        );
        crate::cap::unregister_cspace(ID);
    }

    #[test]
    fn revoke_batch_null_slot_in_chain_is_dead_link()
    {
        const ID: crate::cap::slot::CSpaceId = 3113;
        let cs = mk_registered_cspace(ID);
        let root = occupy(cs, ID);
        let child = occupy(cs, ID);
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        // SAFETY: DERIVATION_LOCK held; both slots live.
        linked &= unsafe { link_child(root, child) };
        // Simulate the corruption the free-path invariant forbids: the
        // child is freed without being unlinked first.
        // SAFETY: single-threaded test ownership.
        unsafe { (*cs).free_slot(child.index.get()) };
        // SAFETY: DERIVATION_LOCK held.
        let (objects, status) = unsafe { revoke_subtree_batch(root) };
        let collected = objects.len();
        // SAFETY: DERIVATION_LOCK held.
        let root_child = unsafe { resolve_slot(root) }.and_then(|s| s.deriv_first_child.get());
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup links must land");
        assert_eq!(status, BatchStatus::DeadLink);
        assert_eq!(
            collected, 0,
            "a Null slot is never collected (or double-freed)"
        );
        assert_eq!(root_child, None, "the chain through the Null slot is cut");
        assert_eq!(count_populated(cs), 1);
        crate::cap::unregister_cspace(ID);
    }

    #[test]
    fn revoke_batch_dead_link_truncates_and_reports()
    {
        const ID_A: crate::cap::slot::CSpaceId = 3103;
        const ID_B: crate::cap::slot::CSpaceId = 3104;
        let cs_a = mk_registered_cspace(ID_A);
        let cs_b = mk_registered_cspace(ID_B);
        let root = occupy(cs_a, ID_A);
        let foreign_child = occupy(cs_b, ID_B);
        DERIVATION_LOCK.write_lock();
        let mut linked = true;
        // SAFETY: DERIVATION_LOCK held; both slots live.
        linked &= unsafe { link_child(root, foreign_child) };

        // Simulate the corruption the drain invariant forbids: the child's
        // CSpace vanishes without its foreign back-links being spliced.
        crate::cap::unregister_cspace(ID_B);

        // SAFETY: DERIVATION_LOCK held.
        let (objects, status) = unsafe { revoke_subtree_batch(root) };
        let collected = objects.len();
        // No panics while the global lock is held — capture, unlock, assert.
        // SAFETY: DERIVATION_LOCK held.
        let root_state = unsafe { resolve_slot(root) }.map(|s| s.deriv_first_child.get());
        DERIVATION_LOCK.write_unlock();

        assert!(linked, "setup links must land");
        assert_eq!(status, BatchStatus::DeadLink);
        assert_eq!(collected, 0, "nothing collectable behind a dead link");
        // Containment: the dangling chain is cut so a retry cannot spin.
        let root_child = root_state.expect("root must still resolve");
        assert_eq!(root_child, None, "root's child list must be cut");
        crate::cap::unregister_cspace(ID_A);
    }
}
