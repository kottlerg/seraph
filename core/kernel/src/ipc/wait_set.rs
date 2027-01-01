// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/wait_set.rs

//! Wait set — multiplexed blocking on multiple IPC sources.
//!
//! A wait set aggregates up to its creator-chosen capacity of IPC sources
//! (endpoints, notifications, event queues). A caller blocks on the wait set and is woken when
//! any member becomes ready. The caller receives the opaque `badge` it chose
//! at `sys_wait_set_add` time, then reads from the source normally.
//!
//! # Readiness model
//! - **Endpoint**: has at least one pending sender.
//! - **Notification**: has non-zero bits.
//! - **`EventQueue`**: has at least one entry.
//!
//! # Ready ring
//! The ready ring is a circular buffer of member indices, at most one per
//! member. Every arrival of work on a member queues it there unless it is
//! already queued, whether or not the arrival also wakes a waiting thread;
//! `waitset_wait` pops from it, and queues a member it returns again behind
//! the others, so every ready member is queued and ready members are returned
//! in turn. An entry is a hint: one whose source is no longer ready when it
//! is popped is skipped and dropped. The states and invariants are those of
//! core/kernel/docs/ipc-internals.md § Wait Set Readiness Model, which the
//! host tests below check on generated sequences.
//!
//! # One wait set per source
//! A source can be in at most one wait set at a time. `sys_wait_set_add`
//! returns `InvalidArgument` if the source's [`WaitSetLink`] already names a
//! set. This is a design choice, not a capacity bound: each source carries one
//! link (set pointer and member index), a fixed cost per source.
//!
//! [`WaitSetLink`]: super::source::WaitSetLink
//!
//! # Lifetime — members hold no reference
//! A member holds no reference on its source, and a source's back-pointer
//! none on its set: each object lives as long as its own capabilities and
//! pins. Whichever of the two is torn down first detaches the member, the
//! source's teardown through [`detach_dying_source`] and the set's through
//! [`wait_set_drop`], each under both locks, so an occupied member read under
//! the set's lock names a source not yet freed, and a back-pointer read under
//! the source's lock names a set not yet freed
//! (core/kernel/docs/ipc-internals.md § Wait Set Add/Remove).
//!
//! # Thread safety
//! Every operation serialises on the set's own `lock`; a notifying source's
//! lock is outer to it (see [`WaitSetState::header`]).
//!
//! # Member capacity
//! The caller sizes the set at `SYS_CAP_CREATE` (`1..=
//! WAIT_SET_MAX_MEMBERS`) and pays for it: the member array and the ready
//! ring live inline after [`WaitSetState`] in the set's retype slot
//! (`cap::retype::wait_set_dispatch`), as an `EventQueue`'s ring does.

use super::pass::{Pass, Past, pause};
use super::source::{Source, SourceHeader, SourceShape};
use crate::sched::thread::{IpcThreadState, ThreadControlBlock};

/// Largest member capacity a wait set can be created with; the ABI's
/// `WAIT_SET_MAX_MEMBERS`. The set is caller-funded, so the ceiling protects
/// no shared pool. It bounds the walks over the members and the ready ring that
/// one hold of the set's lock makes, with interrupts off: an add looks for a
/// vacant slot, a remove for its member and the member's entry, and a wait drops
/// the entries of members that are no longer ready. A server with more sources
/// splits them across sets and waiting threads.
pub const WAIT_SET_MAX_MEMBERS: usize = syscall::WAIT_SET_MAX_MEMBERS as usize;

// A member index travels as a `u16` (in every source's `WaitSetLink`,
// the ready ring's entries), and the ring holds `capacity + 1` of them.
const _: () = assert!(WAIT_SET_MAX_MEMBERS < u16::MAX as usize);

// ── WaitSetMember ─────────────────────────────────────────────────────────────

/// A single registered source within a wait set.
///
/// `source_ptr.is_null()` marks the slot as vacant. Folding the vacancy
/// flag into the pointer keeps the struct at 24 B aligned and the
/// member array at `N * 24` rather than `N * 32` (the size an outer
/// `Option<WaitSetMember>` would need without a niche). This is what
/// keeps the per-member debit `wait_set_retype_bytes` charges at 24 B.
pub struct WaitSetMember
{
    /// The source's header, which its state starts with. Null when the slot is
    /// vacant.
    pub source_ptr: *mut SourceHeader,
    /// Where the source's link and level lie. Meaningful only when
    /// `source_ptr` is non-null.
    pub shape: SourceShape,
    /// Whether the ready ring holds an entry for this member. A member has at
    /// most one entry, so the ring, which holds `capacity` entries, never
    /// fills; see [`WaitSetState::push_ready`]. Sits in the padding after
    /// `shape`, so the member stays 24 B.
    pub queued: bool,
    /// Caller-chosen opaque badge returned by `sys_wait_set_wait`.
    pub badge: u64,
}

impl WaitSetMember
{
    /// Construct a vacant slot. Used by `WaitSetState::new` to initialise
    /// the member array without invoking `Default`.
    const fn vacant() -> Self
    {
        Self {
            source_ptr: core::ptr::null_mut(),
            shape: SourceShape::NONE,
            queued: false,
            badge: 0,
        }
    }

    /// Whether this slot currently holds a registered source.
    #[inline]
    fn is_occupied(&self) -> bool
    {
        !self.source_ptr.is_null()
    }

    /// The source an occupied slot holds.
    fn source(&self) -> Source
    {
        Source::from_parts(self.source_ptr, self.shape)
    }

    /// Whether the slot holds `source`.
    fn holds(&self, source: Source) -> bool
    {
        self.is_occupied() && self.source() == source
    }
}

/// The slot after `at` in a ring whose slots are `0..=last`: `at + 1`, or 0
/// after `last`.
fn ring_step(at: u16, last: u16) -> u16
{
    at.checked_add(1).filter(|&next| next <= last).unwrap_or(0)
}

// ── WaitSetState ─────────────────────────────────────────────────────────────

/// Kernel state backing a `WaitSet` capability.
///
/// The member array (`capacity` entries) and the ready ring (`capacity + 1`
/// `u16` member indices) live inline after this struct in the same retype
/// slot, which the cap-create path sizes from the caller's capacity and
/// constructs in place; nothing else is allocated. `lock` serialises every
/// field that changes after construction, and the inline arrays (the
/// bare-field exception of docs/coding-standards.md § Concurrency).
#[repr(C)]
pub struct WaitSetState
{
    /// The set's lock, and the threads blocked in `sys_wait_set_wait`, in
    /// arrival order. Any number may wait; each readiness notification wakes
    /// the head. The lock serialises every change of the state: the members,
    /// `member_count`, the ready ring, the waiters, and the read/write
    /// pointers. Acquired by `waitset_wait`, `waitset_notify`,
    /// `waitset_add`, `waitset_remove`, and `wait_set_drop`.
    ///
    /// Lock order: `<source>.lock` OUTER, `WaitSetState.header.lock` INNER, per
    /// core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 2;
    /// `wait_set_drop` takes only a ticket on a source's lock under this one,
    /// and waits for a queued ticket with this lock released.
    ///
    /// Under this lock an occupied member names a source not yet freed: the
    /// source's teardown vacates the member under it before the free (module
    /// docs). A member and its source's back-pointer change together, under
    /// both locks.
    pub header: SourceHeader,
    /// Inline member array of `capacity` slots. A slot with
    /// `source_ptr.is_null()` is vacant. Fixed at construction.
    ///
    /// The ready ring follows it ([`Self::ready_ring`]).
    members: *mut WaitSetMember,
    /// The round of the threads that wait here ([`crate::ipc::pass`]).
    round: u32,
    /// Member capacity, chosen by the creator. Fixed at construction.
    capacity: u16,
    /// Number of occupied member slots.
    member_count: u16,
    /// Read pointer into the ready ring (next index to pop).
    ready_head: u16,
    /// Write pointer into the ready ring (next index to push).
    ready_tail: u16,
}

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "the fields that are not `Send` are read and written only under the wait set's \
              `lock`"
)]
// SAFETY: WaitSetState is internally synchronised by `WaitSetState.header.lock`; the
// inline arrays it points at belong to the same retype slot.
unsafe impl Send for WaitSetState {}
// SAFETY: WaitSetState is internally synchronised by `WaitSetState.header.lock`.
unsafe impl Sync for WaitSetState {}

// A WaitSetMember stays 24 B (3 × usize; the vacancy flag folds into the
// pointer), which the ABI's `wait_set_retype_bytes` charges per member, and
// the state is the size `cap::retype::WAIT_SET_STATE_BYTES` declares; both are
// pinned against the ABI formula in core/kernel/src/cap/retype.rs.
const _: () = {
    assert!(core::mem::size_of::<WaitSetMember>() == 24);
    assert!(
        core::mem::size_of::<WaitSetState>() as u64 == crate::cap::retype::WAIT_SET_STATE_BYTES
    );
};

impl WaitSetState
{
    /// Create a new, empty wait set of `capacity` members over the inline
    /// arrays at `members`, initialising both: the members, and the ready ring
    /// after them.
    ///
    /// # Safety
    /// `capacity` is in `1..=WAIT_SET_MAX_MEMBERS`. `members` must point to
    /// writable, 8-byte-aligned memory for `capacity` `WaitSetMember`s and then
    /// `capacity + 1` `u16`s, inside the set's retype slot, unaliased, and
    /// outliving the state.
    pub unsafe fn new(capacity: u16, members: *mut WaitSetMember) -> Self
    {
        for i in 0..usize::from(capacity)
        {
            // SAFETY: i < capacity, so the offset stays in the array of
            // `capacity` members (contract).
            let slot = unsafe { members.add(i) };
            // SAFETY: slot lies in the array, writable, aligned and unaliased
            // (contract).
            unsafe { core::ptr::write(slot, WaitSetMember::vacant()) };
        }
        let ws = Self {
            header: SourceHeader::new(),
            members,
            round: 0,
            capacity,
            member_count: 0,
            ready_head: 0,
            ready_tail: 0,
        };
        // SAFETY: the ring has capacity + 1 u16 slots (contract).
        unsafe { core::ptr::write_bytes(ws.ready_ring(), 0, usize::from(capacity) + 1) };
        ws
    }

    /// Member capacity the set was created with.
    pub fn capacity(&self) -> u16
    {
        self.capacity
    }

    /// The inline member array.
    fn members(&self) -> &[WaitSetMember]
    {
        // SAFETY: members points at `capacity` initialised slots that live as
        // long as the state (`new`'s contract); `&self` excludes a writer.
        unsafe { core::slice::from_raw_parts(self.members, usize::from(self.capacity)) }
    }

    /// The inline member array, mutably.
    fn members_mut(&mut self) -> &mut [WaitSetMember]
    {
        // SAFETY: as `members`; `&mut self` makes the borrow exclusive.
        unsafe { core::slice::from_raw_parts_mut(self.members, usize::from(self.capacity)) }
    }

    /// The ready ring, after the members: a circular buffer of `capacity + 1`
    /// pending member indices. One slot stays empty to tell full from empty, so it
    /// holds up to `capacity` entries. Each names a distinct occupied member
    /// (`WaitSetMember::queued`). An entry whose source is no longer ready is skipped
    /// during pop.
    fn ready_ring(&self) -> *mut u16
    {
        self.members.wrapping_add(usize::from(self.capacity)).cast()
    }

    /// The ring slot after `at`: the ring's `capacity + 1` slots are
    /// `0..=capacity` ([`ring_step`]).
    fn ring_next(&self, at: u16) -> u16
    {
        ring_step(at, self.capacity)
    }

    /// Return true if the ready ring has pending entries.
    #[inline]
    fn has_ready(&self) -> bool
    {
        self.ready_head != self.ready_tail
    }

    /// Queue `member_idx` on the ready ring, unless it already has an entry,
    /// its slot is vacant, or it names no slot.
    ///
    /// A member holds at most one entry, so a member that stays busy cannot
    /// fill the ring past the other members' entries, and the ring, which
    /// holds `capacity` entries, never fills: the full check below cannot
    /// fire while every entry names a distinct occupied member, which
    /// [`Self::vacate_member`] keeps. A member a wait returns keeps its entry
    /// ([`Self::pop_ready`] queues it again), per
    /// core/kernel/docs/ipc-internals.md § Multiple Ready Sources.
    #[inline]
    fn push_ready(&mut self, member_idx: u16)
    {
        let (head, tail, ring) = (self.ready_head, self.ready_tail, self.ready_ring());
        let next = self.ring_next(tail);
        let Some(m) = self.members_mut().get_mut(usize::from(member_idx))
        else
        {
            return;
        };
        if m.queued || !m.is_occupied()
        {
            return;
        }
        debug_assert!(next != head, "wait set ready ring full");
        if next != head
        {
            // SAFETY: tail is a ring slot (`0..=capacity`); the ring has
            // `capacity + 1` slots.
            let slot = unsafe { ring.add(usize::from(tail)) };
            // SAFETY: slot is a writable ring slot of this set (`new`'s
            // contract); `&mut self` excludes another writer.
            unsafe { *slot = member_idx };
            m.queued = true;
            self.ready_tail = next;
        }
    }

    /// Pop from the ready ring, skipping stale entries: those of a member whose
    /// source `ready` reports no longer ready (an endpoint whose queued sender
    /// was stopped or destroyed after its call pushed the entry, or a
    /// notification a direct waiter drained), and any that names a vacant
    /// slot or names no slot. A skipped member's `queued` flag is cleared, so
    /// its next arrival queues it again.
    ///
    /// The member returned is queued again at the tail, behind every other
    /// queued member, so a member with work left after this return is served
    /// again in turn, after the others, and a member whose arrivals keep
    /// landing cannot hold the ring's head while another member's backlog
    /// waits. If the caller drains it, its entry is skipped at its next pop.
    ///
    /// Returns `Some(badge)` for the first entry whose member is present and
    /// ready, `None` if the ring is empty or every remaining entry is stale.
    fn pop_ready(&mut self, ready: impl Fn(&WaitSetMember) -> bool) -> Option<u64>
    {
        while self.has_ready()
        {
            // SAFETY: ready_head is a ring slot (`0..=capacity`); the ring has
            // `capacity + 1` slots.
            let slot = unsafe { self.ready_ring().add(usize::from(self.ready_head)) };
            // SAFETY: slot is an initialised ring slot of this set (`new`
            // zeroes the ring).
            let entry = unsafe { *slot };
            self.ready_head = self.ring_next(self.ready_head);
            let (tail, next_tail, ring) = (
                self.ready_tail,
                self.ring_next(self.ready_tail),
                self.ready_ring(),
            );
            let Some(m) = self.members_mut().get_mut(usize::from(entry))
            else
            {
                continue;
            };
            if m.is_occupied() && ready(m)
            {
                let badge = m.badge;
                // The pop above freed a slot, so the re-queue always fits; the
                // member keeps its one entry and its `queued` flag.
                // SAFETY: tail is a ring slot; the ring has `capacity + 1` slots.
                let slot = unsafe { ring.add(usize::from(tail)) };
                // SAFETY: slot is a writable ring slot of this set (`new`'s
                // contract); `&mut self` excludes another writer.
                unsafe { *slot = entry };
                self.ready_tail = next_tail;
                return Some(badge);
            }
            m.queued = false;
        }
        None
    }

    /// Vacate member `idx` and drop its ready-ring entry, if it has one, so a
    /// member added later at the same index starts with no entry and every
    /// entry names a distinct occupied member.
    fn vacate_member(&mut self, idx: usize)
    {
        let Some(m) = self.members_mut().get_mut(idx)
        else
        {
            return;
        };
        let queued = m.queued;
        *m = WaitSetMember::vacant();
        if queued
        {
            let (mut read, mut write) = (self.ready_head, self.ready_head);
            while read != self.ready_tail
            {
                // SAFETY: read is a ring slot (`0..=capacity`); the ring has
                // `capacity + 1` slots.
                let src = unsafe { self.ready_ring().add(usize::from(read)) };
                // SAFETY: src is an initialised ring slot of this set (`new`
                // zeroes the ring).
                let entry = unsafe { *src };
                if usize::from(entry) != idx
                {
                    // SAFETY: write is a ring slot (`0..=capacity`); the ring
                    // has `capacity + 1` slots.
                    let dst = unsafe { self.ready_ring().add(usize::from(write)) };
                    // SAFETY: dst is a writable ring slot of this set (`new`'s
                    // contract); `&mut self` excludes another writer.
                    unsafe { *dst = entry };
                    write = self.ring_next(write);
                }
                read = self.ring_next(read);
            }
            self.ready_tail = write;
        }
    }

    // ── Readiness model ───────────────────────────────────────────────────
    //
    // The transitions of core/kernel/docs/ipc-internals.md § Wait Set
    // Readiness Model, as pure functions over the members and the ring, under
    // `lock`. The kernel entry points below add only the lock and the waiter
    // queue; the host tests drive these directly.

    /// Arrival of work on member `member_idx` (its source raised its level
    /// just before): queue the member unless it is already queued, and, if
    /// `threads_parked`, return the badge to wake the longest-waiting thread
    /// with.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`threads_parked` is data: whether the wait set's waiter queue holds a thread, \
                  read under `lock`, for which the transition returns a wake"
    )]
    fn on_arrival(&mut self, member_idx: u16, threads_parked: bool) -> Option<u64>
    {
        self.push_ready(member_idx);
        let badge = self
            .members()
            .get(usize::from(member_idx))
            .filter(|m| m.is_occupied())
            .map_or(0, |m| m.badge);
        threads_parked.then_some(badge)
    }

    /// Install `member` in the first vacant slot. If `ready` reports its
    /// source ready, queue it, and, if `threads_parked`, also return the badge
    /// to wake the longest-waiting thread with. Returns the slot index and that
    /// wake, or `None` when every slot is occupied.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`threads_parked` is data: whether the wait set's waiter queue holds a thread, \
                  read under `lock`, for which the transition returns a wake"
    )]
    fn install(
        &mut self,
        member: &WaitSetMember,
        ready: impl Fn(&WaitSetMember) -> bool,
        threads_parked: bool,
    ) -> Option<(u16, Option<u64>)>
    {
        let (idx, slot) = self
            .members_mut()
            .iter_mut()
            .enumerate()
            .find(|(_, m)| !m.is_occupied())?;
        *slot = WaitSetMember {
            source_ptr: member.source_ptr,
            shape: member.shape,
            queued: false,
            badge: member.badge,
        };
        let (badge, is_ready) = (slot.badge, ready(slot));
        // A vacant slot was found, so the count stays within `capacity`.
        self.member_count = self.member_count.saturating_add(1);
        #[expect(clippy::cast_possible_truncation, reason = "idx < capacity, a u16")]
        let idx = idx as u16;
        if !is_ready
        {
            return Some((idx, None));
        }
        self.push_ready(idx);
        Some((idx, threads_parked.then_some(badge)))
    }

    /// Remove the member at `idx` and its ring entry.
    fn remove_member(&mut self, idx: usize)
    {
        self.vacate_member(idx);
        // Callers name an occupied member, so the count is at least 1.
        self.member_count = self.member_count.saturating_sub(1);
    }
}

// ── Public operations ─────────────────────────────────────────────────────────

/// How far an arrival at a member has come with the threads that wait at its set.
///
/// The member's source holds no reference on the set, so each hold reads the
/// source's link again.
pub(super) struct SetPass
{
    /// The set and the member that the first hold told; `None` before it.
    set: Option<(*mut WaitSetState, u16)>,
    /// The threads that wait at that set.
    pass: Pass,
}

impl SetPass
{
    /// An arrival that has told no set yet.
    pub(super) const fn new() -> Self
    {
        Self {
            set: None,
            pass: Pass::new(),
        }
    }

    /// One hold of the arrival at a source that is still ready and whose link is
    /// `link`: tell the set ([`waitset_notify`]), and wake the thread whose wait
    /// that ended. Returns whether the arrival has to go on in another hold of the
    /// source's lock.
    ///
    /// The arrival is over when the source has left the set that the first hold
    /// told, also if it is in another one now: that one was told when the source
    /// joined it.
    ///
    /// # Safety
    /// The source's lock is held, and `link` is what its link says. No lock ordered
    /// after it is held.
    #[inline]
    pub(super) unsafe fn hold(&mut self, link: Option<(*mut WaitSetState, u16)>) -> bool
    {
        let Some((set, member)) = link
        else
        {
            return false;
        };
        // SAFETY: the contract is this callee's.
        unsafe { self.tell_and_wake(set, member) }
    }

    /// [`Self::hold`], but that the wake of the thread it finds
    /// ([`Past::Ended`]) is left to the caller: a call, which makes it once its
    /// own wait is committed and the source's lock let go.
    ///
    /// # Safety
    /// As for [`Self::hold`].
    #[inline]
    pub(super) unsafe fn hold_unwoken(&mut self, link: Option<(*mut WaitSetState, u16)>) -> Past
    {
        let Some((set, member)) = link
        else
        {
            return Past::Nobody;
        };
        // SAFETY: the contract is this callee's.
        unsafe { self.tell(set, member) }
    }

    /// [`Self::hold`] at a source that is member `member` of `set`.
    ///
    /// # Safety
    /// As for [`Self::hold`].
    #[inline(never)]
    unsafe fn tell_and_wake(&mut self, set: *mut WaitSetState, member: u16) -> bool
    {
        // SAFETY: the contract is this callee's.
        let found = unsafe { self.tell(set, member) };
        // SAFETY: found is what this hold's arrival found, with the set's lock let go.
        unsafe { wake_found(found) }
    }

    /// [`Self::hold_unwoken`] at a source that is member `member` of `set`.
    ///
    /// # Safety
    /// As for [`Self::hold`].
    #[inline(never)]
    unsafe fn tell(&mut self, set: *mut WaitSetState, member: u16) -> Past
    {
        if *self.set.get_or_insert((set, member)) != (set, member)
        {
            return Past::Nobody;
        }
        // SAFETY: a link read under the source's held lock names a live set.
        unsafe { waitset_notify(set, member, &mut self.pass) }
    }
}

/// Notify the wait set that member `member_idx` is ready.
///
/// Called for each arrival of work on a registered source: from `endpoint_call` for
/// every call it queues, from `event_queue_post` for every entry it rings, and from
/// `notification_send` on every send that finds no blocked waiter.
///
/// The member is queued on the ready ring unless it is already queued, and, if
/// threads are blocked in `waitset_wait`, the wait of the longest-waiting one
/// ends with the member's badge and the others stay parked (transition 2 of
/// core/kernel/docs/ipc-internals.md § Wait Set Readiness Model). Returns what the
/// arrival, whose way past those threads `pass` holds, found; the caller owes a
/// thread found its wake.
///
/// # Safety
/// `ws` must be a live wait set.
/// Acquires the wait set's internal `Spinlock` for the duration; the
/// source's lock is expected to already be held by the caller (see the
/// lock-ordering note on [`WaitSetState::header`]).
unsafe fn waitset_notify(ws: *mut WaitSetState, member_idx: u16, pass: &mut Pass) -> Past
{
    // SAFETY: ws is live (contract).
    let ws = unsafe { &mut *ws };

    // SAFETY: lock is owned by ws; matched unlock_raw at every return path.
    let saved = unsafe { ws.header.lock.lock_raw() };

    let parked = !ws.header.waiters.is_empty();
    let Some(badge) = ws.on_arrival(member_idx, parked)
    else
    {
        // SAFETY: paired with lock_raw above.
        unsafe { ws.header.lock.unlock_raw(saved) };
        return Past::Nobody;
    };
    // SAFETY: ws.lock is held with flags `saved`, and no lock ordered after it.
    unsafe { end_next(ws, saved, badge, pass) }
}

/// Let go of `ws.lock`, held with the flags `saved`, after ending the wait of the
/// next thread that waits on `ws`, if any, with `badge`. The caller makes the wake
/// that it is owed, which no hold of `ws.lock` covers
/// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5).
///
/// # Safety
/// `ws.lock` is held with the flags `saved`, and no lock ordered after it.
unsafe fn end_next(ws: &mut WaitSetState, saved: u64, badge: u64, pass: &mut Pass) -> Past
{
    // SAFETY: ws.lock is held, and no sleep-list lock (contract).
    let found = unsafe { ws.header.waiters.end_next_wait(pass, &mut ws.round) };
    if let Past::Ended(waiter) = found
    {
        // SAFETY: this ended the wait of waiter, whose TCB the wake it is owed keeps,
        // so it alone writes the deposit.
        unsafe { (*waiter).wakeup_value = badge };
    }
    // SAFETY: the lock is held with these flags (contract).
    unsafe { ws.header.lock.unlock_raw(saved) };
    found
}

/// Wake the thread of `found`, if it is one, on the CPU that its own placement
/// chooses: the waker runs on, or is no thread. Returns whether the arrival has to
/// go on in another hold.
///
/// # Safety
/// `found` is what an arrival of the caller found at its set ([`end_next`]), whose
/// thread has not been woken. No scheduler lock is held, nor the set's.
#[inline]
unsafe fn wake_found(found: Past) -> bool
{
    if let Past::Ended(waiter) = found
    {
        // SAFETY: waiter is a valid TCB, which the wake it is owed keeps (contract).
        let target_cpu = unsafe { crate::sched::select_target_cpu(waiter) };
        // SAFETY: the arrival ended the wait of waiter; no scheduler lock is held.
        unsafe { crate::sched::enqueue_and_wake(waiter, target_cpu) };
    }
    found == Past::More
}

/// Block `caller` until any member becomes ready, or return the next pending badge.
///
/// - If the ready ring holds a ready member, returns `Some(badge)` for it
///   without blocking, and queues it again behind the others.
/// - Otherwise each member is unready, or its arrival has yet to tell the set,
///   which wakes the caller (core/kernel/docs/ipc-internals.md § Wait Set
///   Readiness Model, I2): queues `caller` behind any threads already waiting,
///   until `deadline` when that is not zero ([`crate::ipc::wait_at`]), and
///   returns `None`: the caller must reach `schedule()`, finish the wait, and
///   then read `caller.wakeup_value`.
///
/// # Safety
/// `ws` must be a valid pointer, and `caller` the running thread, whose last wait
/// it has finished. Acquires the wait set's internal `Spinlock` for the duration;
/// the caller holds no lock.
pub unsafe fn waitset_wait(
    ws: *mut WaitSetState,
    caller: *mut ThreadControlBlock,
    deadline: u64,
) -> Option<u64>
{
    // SAFETY: caller guarantees ws is valid for &mut access for the
    // duration of this call (the cap holding ws remains alive).
    let ws = unsafe { &mut *ws };

    // SAFETY: lock is owned by ws; matched unlock_raw on every return path.
    let saved = unsafe { ws.header.lock.lock_raw() };

    // SAFETY: ws.lock held.
    if let Some(badge) = unsafe { next_ready_member(ws) }
    {
        // SAFETY: paired with lock_raw above.
        unsafe { ws.header.lock.unlock_raw(saved) };
        return Some(badge);
    }

    // Nothing ready — block caller.
    // SAFETY: ws is live and its lock held; caller is the running thread
    // (contract).
    unsafe {
        crate::ipc::wait_at(
            &raw mut ws.header,
            ws.round,
            caller,
            IpcThreadState::BlockedOnWaitSet,
            deadline,
        );
    }
    // SAFETY: paired with lock_raw above.
    unsafe { ws.header.lock.unlock_raw(saved) };
    None
}

/// Return the next pending badge without waiting (`SYS_WAIT_SET_WAIT`
/// try-once): the member [`waitset_wait`] would return at once, or `None`
/// when no member is ready. The caller is never queued, parked, or listed on
/// the sleep list.
///
/// # Safety
/// `ws` must be a valid pointer. Acquires the wait set's internal `Spinlock`;
/// no caller-side locks are required.
pub unsafe fn waitset_try_wait(ws: *mut WaitSetState) -> Option<u64>
{
    // SAFETY: caller guarantees ws is valid for &mut access for the
    // duration of this call (the cap holding ws remains alive).
    let ws = unsafe { &mut *ws };
    // SAFETY: lock is owned by ws; paired with unlock_raw below.
    let saved = unsafe { ws.header.lock.lock_raw() };
    // SAFETY: ws.lock held.
    let badge = unsafe { next_ready_member(ws) };
    // SAFETY: paired with lock_raw above.
    unsafe { ws.header.lock.unlock_raw(saved) };
    badge
}

/// The badge a wait returns without parking, read off the live sources
/// ([`WaitSetState::pop_ready`]).
///
/// # Safety
/// The caller holds `ws.lock`.
unsafe fn next_ready_member(ws: &mut WaitSetState) -> Option<u64>
{
    // An entry is a hint: the member's source is re-checked as it is popped,
    // so a readiness that lapsed since the push is skipped. The members are not
    // searched: one that is ready and has no entry has its arrival still to tell
    // the set, which needs this lock and wakes whoever parks under it
    // (core/kernel/docs/ipc-internals.md § Wait Set Readiness Model, I2).
    // SAFETY: ws.lock is held, under which an occupied member's source is not
    // yet freed: its teardown vacates the member under this lock before the
    // free (module docs). The reads are lock-free atomic loads, with no
    // source lock (which would invert the source.lock -> ws.lock order).
    ws.pop_ready(|m| unsafe { m.source().is_ready() })
}

/// Register `source` in the wait set and link it to the set, under the
/// source's lock and, inside it, the set's.
///
/// Returns `Err(())` if the source is already in a wait set, or if this one
/// is full.
///
/// The source's lock is held over the whole registration: the
/// duplicate-registration check, the member's installation and the link must be
/// one step for every path that raises the source's level. A
/// `notification_send`, `event_queue_post` or `endpoint_call` could
/// otherwise read a half-made link and notify an unregistered member, or skip
/// the notify when the source is in fact ready. A source that is ready wakes a
/// thread of the set as an arrival does, and goes past those whose waits are over
/// in further holds, with an interrupt window between two of them.
///
/// # Safety
/// `ws` and `source` are live and stay so for the call. No lock is held, and the
/// caller runs where interrupts may be taken.
pub unsafe fn waitset_add(ws: *mut WaitSetState, source: Source, badge: u64) -> Result<(), ()>
{
    // SAFETY: source is live for the call (contract).
    let lock = unsafe { source.lock() };
    // SAFETY: paired with the unlock_raw below.
    let mut saved = unsafe { lock.lock_raw() };
    let mut arrival = SetPass::new();
    // SAFETY: source is live and its lock held.
    let added = if unsafe { source.link() }.is_some()
    {
        Err(())
    }
    else
    {
        // Published before the member's installation reads the level (the add
        // half of the Dekker pair with the fence in notification_send;
        // core/kernel/docs/scheduling-internals.md § Atomic Ordering
        // Invariants). Either the installation sees a concurrent send's bits,
        // or that send sees the observer, waits on the source's lock until
        // this registration is complete, and reaches waitset_notify.
        // SAFETY: as above.
        unsafe { source.announce() };
        // SAFETY: both are live, and the source's lock is held.
        let installed = unsafe { install_member(ws, source, badge, &mut arrival) };
        if let Ok((idx, _)) = installed
        {
            // SAFETY: the source is live and its lock held, and the member
            // names it.
            unsafe { source.set_link(ws, idx) };
        }
        else
        {
            // No member was installed: the observer again reflects the direct
            // waiters alone.
            // SAFETY: the source is live and its lock held.
            unsafe { source.refresh_observed() };
        }
        installed.map(|(_, goes_on)| goes_on)
    };
    let mut goes_on = added == Ok(true);
    while goes_on
    {
        // SAFETY: the lock is held with flags `saved`, and no other; the caller keeps
        // the source live and runs where interrupts may be taken (contract).
        saved = unsafe { pause(lock, saved) };
        // SAFETY: the source is live and its lock held, under which its link names a
        // live set, and no lock ordered after it is held.
        let ready = unsafe { source.is_ready() };
        // SAFETY: as above.
        let link = unsafe { source.link() };
        // SAFETY: the source's lock is held, link is what its link says, and no lock
        // ordered after it is held.
        goes_on = ready && unsafe { arrival.hold(link) };
    }
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    added.map(|_| ())
}

/// Install `source` as a member. Returns its index, or `Err(())` if the set
/// is full. A source ready at that moment is queued on the ready ring, and
/// wakes the longest-waiting thread, if any: true when the arrival, whose way past
/// the set's threads `arrival` holds, has to go on in another hold.
///
/// # Safety
/// `ws` and `source` are live. The caller holds the source's lock, which is
/// outer to the `ws.lock` taken here, and no scheduler lock (a ready-at-add
/// wake runs under the source lock).
unsafe fn install_member(
    ws: *mut WaitSetState,
    source: Source,
    badge: u64,
    arrival: &mut SetPass,
) -> Result<(u16, bool), ()>
{
    let set = ws;
    // SAFETY: ws valid for &mut access for the duration; cap pins it.
    let ws = unsafe { &mut *ws };

    // SAFETY: lock owned by ws; matched unlock_raw on every return path.
    let saved = unsafe { ws.header.lock.lock_raw() };

    // Install, then check ready-at-add-time so notifications are not missed.
    let (source_ptr, shape) = source.parts();
    let member = WaitSetMember {
        source_ptr,
        shape,
        queued: false,
        badge,
    };
    let parked = !ws.header.waiters.is_empty();
    // SAFETY: the member just installed names `source`, which is live
    // (contract).
    let installed = ws.install(&member, |m| unsafe { m.source().is_ready() }, parked);
    let Some((idx, wake)) = installed
    else
    {
        // SAFETY: paired with lock_raw above.
        unsafe { ws.header.lock.unlock_raw(saved) };
        return Err(());
    };
    arrival.set = Some((set, idx));
    let Some(badge) = wake
    else
    {
        // SAFETY: paired with lock_raw above.
        unsafe { ws.header.lock.unlock_raw(saved) };
        return Ok((idx, false));
    };
    // SAFETY: ws.lock is held with flags `saved`, and no lock ordered after it.
    let found = unsafe { end_next(ws, saved, badge, &mut arrival.pass) };
    // SAFETY: found is what this arrival found, with the set's lock let go.
    Ok((idx, unsafe { wake_found(found) }))
}

/// Remove `source` from the wait set: vacate its member, drop the member's
/// ready-ring entry and clear the source's link, in one critical section
/// under the source's lock and then the set's, which detaches it from every
/// path that observes it.
///
/// Returns `Err(())` if the source is not a member of this set.
///
/// # Safety
/// As [`waitset_add`].
pub unsafe fn waitset_remove(ws: *mut WaitSetState, source: Source) -> Result<(), ()>
{
    // SAFETY: source is live for the call (contract).
    let lock = unsafe { source.lock() };
    // SAFETY: paired with the unlock_raw below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: ws valid for &mut access for the duration; cap pins it.
    let ws = unsafe { &mut *ws };
    // SAFETY: the canonical order, source -> ws; paired with the unlock_raw
    // below.
    let ws_saved = unsafe { ws.header.lock.lock_raw() };
    let member = ws.members().iter().position(|m| m.holds(source));
    if let Some(idx) = member
    {
        // SAFETY: both locks are held, and the member names the source.
        unsafe { detach_locked(ws, idx, source) };
    }
    // SAFETY: paired with the lock_raw above.
    unsafe { ws.header.lock.unlock_raw(ws_saved) };
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(saved) };
    member.map(|_| ()).ok_or(())
}

/// Members a call of [`wait_set_drop`] detaches, so the walk of a set sized to
/// `WAIT_SET_MAX_MEMBERS` holds the set's lock, and masks interrupts, for one
/// batch at a time.
const DETACH_BATCH_MEMBERS: u32 = 16;

/// Tear down `ws`, whose last reference is gone: detach every member from
/// its source, then wake every blocked waiter with the result
/// `Interrupted`. A call does one batch of either and returns
/// whether something is left; `*from`, which starts at 0, is the member the
/// next call goes on with. The set's teardown frees it afterwards.
///
/// A member holds no reference on its source, so the source may be torn down
/// at the same time; whichever teardown reaches the source's lock first
/// detaches the member, under both locks (module docs). The members are
/// walked under `ws.lock`, under which an occupied member names a source not
/// yet freed. For each, a ticket is taken on the source's lock
/// ([`Spinlock::take_ticket`], which never waits), which keeps the source
/// allocated until its release: the source's teardown vacates the member
/// under `ws.lock`, after this ticket, and waits out the tickets on its lock
/// before the free (`ipc::wait_out_tickets`). A ticket served at once
/// holds both locks, and the member is detached. Otherwise `ws.lock` is
/// released, interrupts staying disabled, the ticket is waited for with no
/// other lock held, so a holder ahead of it that wants `ws.lock` (a
/// signaller's `waitset_notify`, the source's own detach) finds it free, and
/// `ws.lock` is taken again under the source's lock, in the canonical order;
/// the member is detached if it still names the source, and the source's
/// teardown has detached it otherwise. No new member arrives meanwhile: an add
/// needs a reference to the set.
///
/// [`Spinlock::take_ticket`]: crate::sync::Spinlock::take_ticket
///
/// # Safety
/// `ws` must be a valid pointer to a set whose last reference is gone. After
/// this call `ws` itself is NOT freed — the caller drops the outer
/// `WaitSetObject` storage, after waiting out the tickets on `ws.lock`. No
/// lock is held.
///
/// Out of line, so that the release of another source's waiters, which its
/// caller makes too, saves no register for this walk.
#[inline(never)]
pub unsafe fn wait_set_drop(ws: *mut WaitSetState, from: &mut usize) -> bool
{
    // SAFETY: ws valid for &mut access for the duration; the caller is
    // dealloc_object on a refcount==0 cap, and every other path that reaches
    // the state (a source's detach, a signaller's notify) takes ws.lock.
    let ws_ref = unsafe { &mut *ws };

    // SAFETY: the returned flags are passed, through the walk and the drain,
    // to an unlock_raw below; no lock is held (contract).
    let saved = unsafe { ws_ref.header.lock.lock_raw() };
    let mut in_batch = 0u32;
    for idx in *from..usize::from(ws_ref.capacity)
    {
        if in_batch == DETACH_BATCH_MEMBERS
        {
            // SAFETY: ws.lock is held with flags `saved`, and no other lock.
            unsafe { ws_ref.header.lock.unlock_raw(saved) };
            return true;
        }
        *from = idx.saturating_add(1);
        let Some(source) = ws_ref
            .members()
            .get(idx)
            .filter(|m| m.is_occupied())
            .map(WaitSetMember::source)
        else
        {
            continue;
        };
        in_batch = in_batch.saturating_add(1);
        // SAFETY: the member is occupied under the held ws.lock, so its source
        // is not yet freed (module docs).
        // The source stays allocated while this walk holds a ticket on its lock
        // (see above), and the lock is not used after that ticket's release.
        let source_lock = unsafe { source.lock() };
        // SAFETY: the ticket is waited for on both paths below and the lock
        // released.
        let ticket = unsafe { source_lock.take_ticket() };
        if source_lock.ticket_served(&ticket)
        {
            // SAFETY: the ticket came from take_ticket on this lock, with
            // interrupts disabled since, and is served, so this returns at
            // once, with the disabled state it saved.
            let source_saved = unsafe { source_lock.wait_ticket(ticket) };
            // SAFETY: both locks are held, and the member names the source.
            unsafe { detach_locked(ws_ref, idx, source) };
            // SAFETY: paired with the ticket above; its flags are the
            // disabled state, so interrupts stay disabled under ws.lock.
            unsafe { source_lock.unlock_raw(source_saved) };
            continue;
        }
        // Queued behind another holder: wait with ws.lock released, so a
        // holder ahead that wants it can finish. Interrupts stay disabled, as
        // the queued ticket needs; `saved` is restored by the last release.
        // SAFETY: ws.lock is held; its flags, `saved`, are restored by a
        // later unlock_raw.
        unsafe { ws_ref.header.lock.release_lock_only() };
        // SAFETY: the ticket came from take_ticket on this lock, interrupts
        // have stayed disabled, and the source stays allocated until the
        // ticket is served and released (see above). The flags it returns are
        // the disabled state the ticket saved.
        let source_saved = unsafe { source_lock.wait_ticket(ticket) };
        // The canonical order, source -> ws. Its flags are the disabled state
        // too: the caller's, `saved`, are restored by the last release.
        // SAFETY: interrupts stay disabled until the release that restores
        // `saved`.
        let _ = unsafe { ws_ref.header.lock.lock_raw() };
        // The member is read again: while the ticket waited, the source's
        // teardown may have detached it.
        let still = ws_ref.members().get(idx).is_some_and(|m| m.holds(source));
        if still
        {
            // SAFETY: both locks are held, and the member names the source.
            unsafe { detach_locked(ws_ref, idx, source) };
        }
        // SAFETY: the ticket's hold, released with the disabled state it
        // saved; ws.lock stays held. The source is still allocated: its free
        // waits this hold out.
        unsafe { source_lock.unlock_raw(source_saved) };
    }
    debug_assert!(
        ws_ref.member_count == 0 && !ws_ref.has_ready(),
        "wait_set_drop: a member or a ready entry outlived the detach walk"
    );

    // Under ws.lock wake a batch of the blocked waiters, whose
    // `SYS_WAIT_SET_WAIT` returns Interrupted. No reference is left
    // to wait on the set through, so no waiter joins meanwhile.
    // SAFETY: ws.lock is held, and no other lock; the wait set is live until
    // the caller's free.
    let left = unsafe { crate::ipc::interrupt_waiters_batch(&raw mut ws_ref.header.waiters) };
    // SAFETY: `saved` is this hold's flags.
    unsafe { ws_ref.header.lock.unlock_raw(saved) };
    left
}

/// Detach a source being torn down from the wait set its back-pointer names,
/// if any: vacate its member and clear the back-pointer, under the source's
/// lock, which the caller holds, and then the set's, the canonical order. The
/// source's teardown calls it in the first hold of the lock its waiter drain
/// takes, before the source's free, so no member names a freed source; a
/// concurrent [`wait_set_drop`] that reached the member first has cleared the
/// back-pointer, and this finds it null.
///
/// The back-pointer, read under the source's lock, names a set not yet freed:
/// the set's teardown clears it under that lock before the free, and waits
/// out the tickets on its own lock, among them the one taken here, before
/// the free.
///
/// # Safety
/// `source` is an object whose last reference is gone, live until the
/// caller's free. The caller holds the source's lock and no other.
pub unsafe fn detach_dying_source(source: Source)
{
    // SAFETY: the source is live, and its held lock serialises the link
    // (contract).
    let Some((set, idx)) = (unsafe { source.link() })
    else
    {
        return;
    };
    // SAFETY: a link read under the source's lock names a set not yet freed
    // (see above).
    let ws_ref = unsafe { &mut *set };
    // SAFETY: the canonical order, source -> ws; paired with the unlock_raw
    // below.
    let ws_saved = unsafe { ws_ref.header.lock.lock_raw() };
    debug_assert!(
        ws_ref
            .members()
            .get(usize::from(idx))
            .is_some_and(|m| m.holds(source)),
        "detach_dying_source: the link names no member of this source"
    );
    // SAFETY: both locks are held; the link names this member, which a member
    // and its link, changed together, keep.
    unsafe { detach_locked(ws_ref, usize::from(idx), source) };
    // SAFETY: paired with the lock_raw above.
    unsafe { ws_ref.header.lock.unlock_raw(ws_saved) };
}

/// Vacate member `idx` of `ws` and clear its source's link, so the source
/// stops notifying the set.
///
/// # Safety
/// The caller holds `ws.lock` and the lock of `source`, which member `idx`
/// names.
unsafe fn detach_locked(ws: &mut WaitSetState, idx: usize, source: Source)
{
    ws.remove_member(idx);
    // SAFETY: the source is live and its lock held (contract).
    unsafe { source.clear_link() };
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A set of `CAP` members over local arrays, every member occupied with
    /// badge `100 + index`. The source pointers are never dereferenced by the
    /// ring operations under test.
    #[repr(C)]
    struct Fixture<const CAP: usize, const RING: usize>
    {
        members: [WaitSetMember; CAP],
        ring: [u16; RING],
    }

    impl<const CAP: usize, const RING: usize> Fixture<CAP, RING>
    {
        fn new() -> Self
        {
            // The ring holds capacity + 1 slots, as `WaitSetState::new` requires.
            const { assert!(RING == CAP + 1) };
            Self {
                members: [const { WaitSetMember::vacant() }; CAP],
                ring: [0; RING],
            }
        }

        fn set(&mut self) -> WaitSetState
        {
            let capacity = u16::try_from(CAP).unwrap();
            // SAFETY: the fixture holds CAP members and then CAP + 1 ring slots, and
            // outlives the state within each test.
            let mut ws = unsafe { WaitSetState::new(capacity, core::ptr::from_mut(self).cast()) };
            for (i, m) in ws.members_mut().iter_mut().enumerate()
            {
                *m = WaitSetMember {
                    source_ptr: core::ptr::dangling_mut(),
                    shape: SourceShape::NONE,
                    queued: false,
                    badge: 100 + i as u64,
                };
            }
            ws
        }
    }

    // Defect guarded: a ring that holds one entry fewer than its capacity, or
    // loses order across the wrap, drops or reorders ready members of a
    // caller-sized set.
    #[test]
    fn ring_holds_capacity_entries_and_pops_in_order_across_the_wrap()
    {
        let mut fx = Fixture::<3, 4>::new();
        let mut ws = fx.set();
        for idx in [0, 1, 2]
        {
            ws.push_ready(idx);
        }
        ws.push_ready(0);
        assert_eq!(ws.pop_ready(always_ready), Some(100));
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        assert_eq!(ws.pop_ready(always_ready), Some(102));
        drain(&mut ws);
        // The indices now wrap past the ring's end.
        ws.push_ready(2);
        ws.push_ready(0);
        ws.push_ready(1);
        assert_eq!(ws.pop_ready(always_ready), Some(102));
        assert_eq!(ws.pop_ready(always_ready), Some(100));
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        drain(&mut ws);
    }

    // Defect guarded: the ring index past the last slot did not return to 0,
    // or the step overflowed at the largest `u16` capacity.
    #[test]
    fn ring_next_wraps_after_the_last_slot()
    {
        let mut fx = Fixture::<3, 4>::new();
        let ws = fx.set();
        assert_eq!([0, 1, 2, 3].map(|at| ws.ring_next(at)), [1, 2, 3, 0]);
        assert_eq!(ring_step(u16::MAX - 1, u16::MAX), u16::MAX);
        assert_eq!(ring_step(u16::MAX, u16::MAX), 0);
    }

    // Defect guarded: a member index that names no slot panicked on the
    // member array's bounds check in the arrival path, under the set's lock.
    #[test]
    fn an_arrival_for_no_slot_queues_nothing()
    {
        let mut fx = Fixture::<2, 3>::new();
        let mut ws = fx.set();
        assert_eq!(ws.on_arrival(2, true), Some(0));
        assert!(!ws.has_ready());
        ws.vacate_member(2);
        assert!(ws.members().iter().all(WaitSetMember::is_occupied));

        ws.push_ready(1);
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        drain(&mut ws);
    }

    /// The readiness predicate of a set whose every source is ready.
    fn always_ready(_: &WaitSetMember) -> bool
    {
        true
    }

    /// Pop with every source drained, which skips and clears every entry, and
    /// require that nothing was returned and the ring is now empty.
    fn drain(ws: &mut WaitSetState)
    {
        assert_eq!(ws.pop_ready(|_| false), None);
        assert!(!ws.has_ready());
        assert!(ws.members().iter().all(|m| !m.queued));
    }

    // Defect guarded: a member that stays ready and keeps receiving work (an
    // endpoint with a stream of calls) filled the ring with its own entries, so
    // another member's arrival was dropped and that member was not returned
    // while the busy one stayed ready.
    #[test]
    fn a_busy_member_holds_one_entry_and_does_not_crowd_out_another()
    {
        let mut fx = Fixture::<2, 3>::new();
        let mut ws = fx.set();
        for _ in 0..3
        {
            ws.push_ready(0);
        }
        ws.push_ready(1);
        assert_eq!(ws.pop_ready(always_ready), Some(100));
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        drain(&mut ws);
        // A drained member queues again on its next arrival, behind the
        // members already queued.
        ws.push_ready(1);
        ws.push_ready(0);
        ws.push_ready(1);
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        assert_eq!(ws.pop_ready(always_ready), Some(100));
        drain(&mut ws);
    }

    // Defect guarded: a member returned by a wait lost its entry, so the rest
    // of its backlog was returned by no wait until the member's next arrival; a
    // member whose arrivals kept landing between the waits was returned every
    // time.
    #[test]
    fn a_returned_member_is_queued_again_behind_the_others()
    {
        let mut fx = Fixture::<2, 3>::new();
        let mut ws = fx.set();
        ws.push_ready(1);
        ws.push_ready(0);
        let mut returned = [0u64; 4];
        for badge in &mut returned
        {
            *badge = ws.pop_ready(always_ready).unwrap();
            ws.push_ready(0);
        }
        assert_eq!(returned, [101, 100, 101, 100]);
    }

    // Defect guarded: a removed member's entry left in the ring, followed by a
    // member added at the same index, gave that index two entries, so the ring
    // filled and another member's arrival was dropped.
    #[test]
    fn vacating_a_member_drops_its_entry()
    {
        let mut fx = Fixture::<3, 4>::new();
        let mut ws = fx.set();
        ws.push_ready(2);
        ws.push_ready(0);
        ws.push_ready(1);
        ws.vacate_member(0);
        assert!(!ws.members()[0].queued);
        ws.members_mut()[0] = WaitSetMember {
            source_ptr: core::ptr::dangling_mut(),
            shape: SourceShape::NONE,
            queued: false,
            badge: 200,
        };
        ws.push_ready(0);
        assert_eq!(ws.pop_ready(always_ready), Some(102));
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        assert_eq!(ws.pop_ready(always_ready), Some(200));
        drain(&mut ws);
        // A vacant slot takes no entry.
        ws.vacate_member(1);
        ws.push_ready(1);
        assert!(!ws.has_ready());
    }

    // Defect guarded: a pop that returned a removed member's badge would wake
    // the waiter for a source no longer in the set.
    #[test]
    fn pop_skips_entries_of_removed_members()
    {
        let mut fx = Fixture::<2, 3>::new();
        let mut ws = fx.set();
        ws.push_ready(0);
        ws.push_ready(1);
        ws.members_mut()[0] = WaitSetMember::vacant();
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        assert_eq!(ws.pop_ready(always_ready), Some(101));
        drain(&mut ws);
    }

    // Defect guarded: a pop that returned the badge of a member whose source
    // stopped being ready after its entry was pushed (an endpoint whose queued
    // sender was stopped) would send the waiter to a receive that blocks, past
    // a member that is ready.
    #[test]
    fn pop_skips_entries_whose_source_is_no_longer_ready()
    {
        let mut fx = Fixture::<3, 4>::new();
        let mut ws = fx.set();
        ws.push_ready(0);
        ws.push_ready(1);
        ws.push_ready(2);
        let ready = |m: &WaitSetMember| m.badge != 100;
        assert_eq!(ws.pop_ready(ready), Some(101));
        assert_eq!(ws.pop_ready(ready), Some(102));
        assert_eq!(ws.pop_ready(ready), Some(101));
        assert!(!ws.members()[0].queued);
        drain(&mut ws);
        ws.push_ready(0);
        assert_eq!(ws.pop_ready(|_| false), None);
        assert_eq!(ws.pop_ready(always_ready), None);
    }

    // Defect guarded: a set constructed with leftover member contents would
    // report phantom members before any add.
    #[test]
    fn a_new_set_has_every_member_vacant_and_nothing_ready()
    {
        let mut stale = Fixture::<4, 5>::new();
        for m in &mut stale.members
        {
            m.source_ptr = core::ptr::dangling_mut();
        }
        stale.ring = [9; 5];
        // SAFETY: the fixture holds 4 members and then 5 ring slots, and outlives ws.
        let mut ws = unsafe { WaitSetState::new(4, (&raw mut stale).cast()) };
        assert!(ws.members().iter().all(|m| !m.is_occupied()));
        assert_eq!(ws.pop_ready(always_ready), None);
        assert_eq!(ws.capacity(), 4);
    }

    // ── Readiness model on generated sequences ───────────────────────────────

    /// Largest member capacity the model runs with.
    const MODEL_CAP: usize = 6;
    /// Most threads the model runs with.
    const MODEL_THREADS: usize = 4;
    /// Steps per generated sequence.
    const MODEL_STEPS: usize = 400;
    /// Generated sequences.
    const MODEL_SEEDS: u64 = 400;

    /// xorshift64: a deterministic generator, so a failing seed replays.
    struct Rng(u64);

    impl Rng
    {
        fn below(&mut self, n: usize) -> usize
        {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % n as u64).unwrap()
        }
    }

    /// A thread of the modelled pool.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Thread
    {
        /// Running, about to wait on the set.
        Free,
        /// Handed member `idx` of source epoch `epoch`, by a wake or a
        /// wait's return; it next takes one unit of work from it, or
        /// abandons it.
        Holding
        {
            idx: usize, epoch: u32
        },
        /// Parked on the set.
        Parked,
    }

    /// The modelled world around one set: each slot's source and its units of
    /// work, the pool's threads, and the parked threads in FIFO order.
    struct World
    {
        cap: usize,
        work: [u32; MODEL_CAP],
        epoch: [u32; MODEL_CAP],
        threads: [Thread; MODEL_THREADS],
        nthreads: usize,
        parked: std::collections::VecDeque<usize>,
        /// Per member: successful waits since it was last returned, counted
        /// while it holds work.
        starve: [usize; MODEL_CAP],
    }

    /// Badge of slot `idx` in the model.
    fn model_badge(idx: usize) -> u64
    {
        100 + idx as u64
    }

    /// Slot of a model badge.
    fn model_slot(badge: u64) -> usize
    {
        usize::try_from(badge - 100).unwrap()
    }

    impl World
    {
        /// Hand the head parked thread the member `badge` names (a wake).
        fn wake(&mut self, badge: u64)
        {
            let t = self
                .parked
                .pop_front()
                .expect("a wake with no thread parked");
            assert_eq!(self.threads[t], Thread::Parked);
            let idx = model_slot(badge);
            self.threads[t] = Thread::Holding {
                idx,
                epoch: self.epoch[idx],
            };
        }

        fn arrive(&mut self, ws: &mut WaitSetState, idx: usize)
        {
            self.work[idx] += 1;
            let parked = !self.parked.is_empty();
            let wake = ws.on_arrival(u16::try_from(idx).unwrap(), parked);
            // I4: while threads are parked, every arrival wakes one.
            assert_eq!(wake.is_some(), parked);
            if let Some(badge) = wake
            {
                assert_eq!(badge, model_badge(idx));
                self.wake(badge);
            }
        }

        fn wait(&mut self, ws: &mut WaitSetState, t: usize)
        {
            let work = self.work;
            let returned = ws.pop_ready(|m| work[model_slot(m.badge)] > 0);
            let Some(badge) = returned
            else
            {
                // I4: a thread parks only when no member holds work.
                assert!(self.work.iter().all(|&w| w == 0), "parked beside work");
                self.threads[t] = Thread::Parked;
                self.parked.push_back(t);
                return;
            };
            let idx = model_slot(badge);
            assert!(ws.members()[idx].is_occupied() && self.work[idx] > 0);
            self.threads[t] = Thread::Holding {
                idx,
                epoch: self.epoch[idx],
            };
            // I3: every other member with work waits fewer than `cap`
            // successful waits for its turn.
            for j in 0..self.cap
            {
                self.starve[j] = if j == idx || self.work[j] == 0
                {
                    0
                }
                else
                {
                    self.starve[j] + 1
                };
                assert!(self.starve[j] < self.cap, "member {j} passed over");
            }
        }

        fn add(&mut self, ws: &mut WaitSetState, work: u32)
        {
            let parked = !self.parked.is_empty();
            let Some(vacant) = ws.members().iter().position(|m| !m.is_occupied())
            else
            {
                return;
            };
            self.epoch[vacant] += 1;
            self.work[vacant] = work;
            self.starve[vacant] = 0;
            let member = WaitSetMember {
                source_ptr: core::ptr::dangling_mut(),
                shape: SourceShape::NONE,
                queued: false,
                badge: model_badge(vacant),
            };
            let (idx, wake) = ws.install(&member, |_| work > 0, parked).unwrap();
            assert_eq!(usize::from(idx), vacant);
            assert_eq!(wake.is_some(), parked && work > 0);
            if let Some(badge) = wake
            {
                self.wake(badge);
            }
        }

        fn remove(&mut self, ws: &mut WaitSetState, idx: usize)
        {
            ws.remove_member(idx);
            self.work[idx] = 0;
            self.starve[idx] = 0;
        }

        /// I1 and I2, after every step.
        fn check(&self, ws: &WaitSetState)
        {
            let mut in_ring = [0usize; MODEL_CAP];
            let mut at = ws.ready_head;
            while at != ws.ready_tail
            {
                // SAFETY: at is a ring slot; the ring has `capacity + 1` slots.
                let slot = unsafe { ws.ready_ring().add(usize::from(at)) };
                // SAFETY: slot is an initialised ring slot of the set.
                let idx = usize::from(unsafe { *slot });

                in_ring[idx] += 1;
                at = ws.ring_next(at);
            }
            let occupied = ws.members().iter().filter(|m| m.is_occupied()).count();
            assert_eq!(usize::from(ws.member_count), occupied);
            for (idx, m) in ws.members().iter().enumerate()
            {
                // I1: a queued member has exactly one entry, and only an
                // occupied member is queued.
                assert_eq!(in_ring[idx], usize::from(m.queued), "slot {idx} entries");
                assert!(!m.queued || m.is_occupied());
                // I2: a member with work is queued.
                assert!(
                    !m.is_occupied() || self.work[idx] == 0 || m.queued,
                    "slot {idx} holds work and is not queued"
                );
            }
            // I4: with the whole pool parked, no work waits: each arrival
            // since the last park woke a thread.
            if self.threads[..self.nthreads]
                .iter()
                .all(|&t| t == Thread::Parked)
            {
                assert!(
                    self.work.iter().all(|&w| w == 0),
                    "the pool parked beside work"
                );
            }
        }
    }

    /// Run one generated sequence of arrivals, waits, takes, abandoned
    /// handouts, removes, and adds against a set of a generated capacity and
    /// pool size.
    fn run_model(seed: u64)
    {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let cap = 1 + rng.below(MODEL_CAP);
        let mut arrays = Fixture::<MODEL_CAP, { MODEL_CAP + 1 }>::new();
        // SAFETY: the fixture holds MODEL_CAP >= cap members and then more than
        // cap + 1 ring slots, and outlives ws.
        let mut ws =
            unsafe { WaitSetState::new(u16::try_from(cap).unwrap(), (&raw mut arrays).cast()) };
        let mut w = World {
            cap,
            work: [0; MODEL_CAP],
            epoch: [0; MODEL_CAP],
            threads: [Thread::Free; MODEL_THREADS],
            nthreads: 1 + rng.below(MODEL_THREADS),
            parked: std::collections::VecDeque::new(),
            starve: [0; MODEL_CAP],
        };
        for _ in 0..cap
        {
            w.add(&mut ws, 0);
        }
        for _ in 0..MODEL_STEPS
        {
            let t = rng.below(w.nthreads);
            let idx = rng.below(cap);
            match rng.below(10)
            {
                0..=2 if ws.members()[idx].is_occupied() && w.work[idx] < 8 =>
                {
                    w.arrive(&mut ws, idx);
                }
                3..=5 if w.threads[t] == Thread::Free => w.wait(&mut ws, t),
                6 | 7 =>
                {
                    // Take one unit of what the thread holds, if its source
                    // is still the member it was handed.
                    if let Thread::Holding { idx, epoch } = w.threads[t]
                    {
                        if epoch == w.epoch[idx] && w.work[idx] > 0
                        {
                            w.work[idx] -= 1;
                        }
                        w.threads[t] = Thread::Free;
                    }
                }
                8 if matches!(w.threads[t], Thread::Holding { .. }) =>
                {
                    // Abandon: the thread takes nothing from what it holds.
                    w.threads[t] = Thread::Free;
                }
                9 if ws.members()[idx].is_occupied() => w.remove(&mut ws, idx),
                9 =>
                {
                    let work = u32::try_from(rng.below(3)).unwrap();
                    w.add(&mut ws, work);
                }
                _ =>
                {}
            }
            w.check(&ws);
        }
    }

    // Defect guarded: an ordering or coverage gap in the ready ring (a member
    // with work and no entry, two entries for one member, a member passed over
    // for `capacity` or more turns while it holds work, a thread parked beside
    // work, or an arrival with threads parked that wakes none) over any
    // interleaving of arrivals, waits, takes, abandoned handouts, removes, and
    // adds, per core/kernel/docs/ipc-internals.md § Wait Set Readiness Model.
    #[test]
    fn generated_sequences_keep_the_readiness_invariants()
    {
        for seed in 1..=MODEL_SEEDS
        {
            run_model(seed);
        }
    }
}
