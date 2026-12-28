// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/death-set/src/set.rs

//! [`DeathSet`]: a supervisor service's death queues and the main wait set
//! they share with its service endpoint, or that holds them alone: the
//! growable set every death observer the service binds lands on (procmgr's
//! and svcmgr's).
//!
//! Each bind takes one node from its queue's pool, fixed when the queue is
//! created, so a pool that runs out is followed by a further queue funded
//! from the service's own memory with twice the nodes (half again, down to
//! the first pool's size, when memmgr refuses a contiguous grant that large).
//! [`DeathSet`] owns the main wait set: the service endpoint under its
//! service badge, when the set has one ([`DeathSet::new`]; a death-only set,
//! [`DeathSet::new_death_only`], has none), and every queue under its death
//! badge. When the queues fill it, it is replaced by a wait set of twice the
//! members, up to `WAIT_SET_MAX_MEMBERS`, and every member moves across. The
//! growth policy counts one member for the service endpoint either way, so a
//! death-only set widens one queue sooner than it must. A counted set
//! ([`DeathSet::new_counted`], devmgr's) holds, beside its queues, as many
//! members of the caller's as it reserves room for, each added and removed
//! through the set so a replacement moves it too, and counts its binds: each
//! queue's ring has an entry per node of its pool and takes no more binds than
//! that, so no death post to the set is ever dropped. Where a bind goes,
//! and when either grows, is the `ruststd-death-queues` crate's
//! [`DeathQueues`] policy, host-tested there, and how a drain finds a queue
//! that may have dropped a post is [`crate::overflow`], host-tested in this
//! crate; this module makes the syscalls and funds the objects through
//! `std::os::seraph`, so it is compiled only for seraph.

use std::cell::{Cell, RefCell};
use std::os::seraph::ObjectGrant;

use death_queues::DeathQueues;
use death_queues::queues::FIRST_WAIT_SET_MEMBERS;
use syscall::DeathEvent;
use syscall_abi::SyscallError;

use crate::members::{Members, Side, Standing, WaitSets, first_wait_set};
use crate::overflow::drain_queues;

/// The error a create or a wait-set replacement returns when the service's
/// memory cannot fund it.
const OUT_OF_MEMORY: i64 = SyscallError::OutOfMemory as i64;

/// The error [`DeathSet::add_member`] returns when every reserved member is
/// in the set, and [`DeathSet::remove_member`] for a cap that is not one.
const INVALID_ARGUMENT: i64 = SyscallError::InvalidArgument as i64;

/// The ring of each death queue.
#[derive(Clone, Copy)]
enum Ring
{
    /// This many entries in every queue. The kernel drops a death post to a
    /// full queue, so [`DeathSet::drain`] reports a queue that gave up this
    /// many events for the caller to resync.
    Fixed(u32),
    /// As many entries as the queue's pool has nodes, and the queue's binds
    /// counted to that many: no post to it is ever dropped.
    PerBind,
}

/// The death queues and the main wait set. [`Self::drain`] holds no borrow
/// while its callback runs, so the `RefCell` borrows of one thread never
/// overlap. The set is `Send` and not `Sync`: a service whose threads share
/// it puts it behind a `Mutex`, as procmgr does.
pub struct DeathSet
{
    /// The main wait set; replaced when the queues fill it.
    ws_cap: Cell<u64>,
    /// The dedicated grant the main wait set was retyped from, returned to
    /// memmgr when a replacement deletes the set; `None` while the set is a
    /// sub-page retype the runtime reclaims itself.
    ws_grant: Cell<Option<ObjectGrant>>,
    /// The members of the main wait set other than the queues, each with its
    /// badge: the service endpoint, and the caller's members. Room for every
    /// one the set reserves is taken when it is created.
    members: RefCell<Members>,
    death_badge: u64,
    ring: Ring,
    queues: RefCell<DeathQueues>,
}

impl DeathSet
{
    /// Create the main wait set, add `service_ep` to it under
    /// `service_badge`, with room for `members` more members of the caller's,
    /// which it adds with [`Self::add_member`], and for at least one queue (the
    /// set's members a power of two, as every replacement doubles them), and
    /// create the first death queue, of `entries` ring entries and
    /// `first_observers` observer nodes, under `death_badge`. Each further
    /// queue has `entries` entries and twice the last one's nodes. `None` if
    /// any of them cannot be funded, created, or added.
    #[must_use]
    pub fn new(
        service_ep: u64,
        service_badge: u64,
        members: u32,
        death_badge: u64,
        entries: u32,
        first_observers: u32,
    ) -> Option<Self>
    {
        let (reserved, first_members) = first_wait_set(members)?;
        Self::create(
            reserved,
            first_members,
            Some((service_ep, service_badge)),
            death_badge,
            Ring::Fixed(entries),
            first_observers,
        )
    }

    /// Create a main wait set of death queues alone, with no service
    /// endpoint, for a thread that waits on deaths only (procmgr's reaper),
    /// and its first death queue, as [`Self::new`] does.
    #[must_use]
    pub fn new_death_only(death_badge: u64, entries: u32, first_observers: u32) -> Option<Self>
    {
        Self::create(
            1,
            FIRST_WAIT_SET_MEMBERS,
            None,
            death_badge,
            Ring::Fixed(entries),
            first_observers,
        )
    }

    /// Create a counted set: a main wait set with room for `reserved`
    /// members of the caller's beside the queues, which it adds and removes
    /// with [`Self::add_member`] and [`Self::remove_member`], and its first
    /// death queue, of `first_observers` nodes (at least one), under
    /// `death_badge`. Every queue's ring has an entry per node of its pool,
    /// and the queue takes no more binds than that, a bind beyond them going
    /// to a further queue; since each observer posts at most once
    /// (`SYS_CAP_BIND_DEATH`),
    /// no post to the set is dropped and [`Self::drain`] never reports a
    /// full queue. A bind holds its queue's ring entry for the life of the
    /// set: the set grows with every observer bound on it.
    #[must_use]
    pub fn new_counted(reserved: u32, death_badge: u64, first_observers: u32) -> Option<Self>
    {
        Self::create(
            reserved,
            reserved.checked_add(1)?,
            None,
            death_badge,
            Ring::PerBind,
            first_observers.max(1),
        )
    }

    /// Create the set: a main wait set of `first_members` members, room
    /// for `reserved` of them other than the queues, `first_member` added
    /// to it, and the first queue. On any failure every object created is
    /// deleted.
    fn create(
        reserved: u32,
        first_members: u32,
        first_member: Option<(u64, u64)>,
        death_badge: u64,
        ring: Ring,
        first_observers: u32,
    ) -> Option<Self>
    {
        let mut members = Members::with_room(reserved)?;
        let (ws_cap, ws_grant) = create_wait_set(first_members).ok()?;
        if let Some((cap, badge)) = first_member
        {
            if syscall::wait_set_add(ws_cap, cap, badge).is_err()
            {
                delete_object(ws_cap, ws_grant);
                return None;
            }
            members.enter(cap, badge, Standing::Fixed);
        }
        let mut policy = DeathQueues::with_members(first_observers, first_members, reserved);
        if matches!(ring, Ring::PerBind)
        {
            policy = policy.counting_binds();
        }
        let set = Self {
            ws_cap: Cell::new(ws_cap),
            ws_grant: Cell::new(ws_grant),
            members: RefCell::new(members),
            death_badge,
            ring,
            queues: RefCell::new(policy),
        };
        let first = set.queues.borrow_mut().grow(
            |observers| create_queue(ws_cap, death_badge, ring, observers, 0),
            |_, _| Err(OUT_OF_MEMORY),
        );
        if first.is_err()
        {
            // `create_queue` deleted any queue it made; the wait set is
            // the only object left.
            delete_object(set.ws_cap.get(), set.ws_grant.take());
            return None;
        }
        Some(set)
    }

    /// Add `cap` to the main wait set under `badge`, as one of the members the
    /// set reserves room for ([`Self::new`]'s `members`, a counted set's
    /// `reserved`); a replacement of the set moves it.
    ///
    /// `cap` may be one another process can revoke. The kernel then keeps the
    /// source in the wait set, where it stays ready while the other process
    /// posts to it, until the set is replaced: [`Self::remove_member`] does
    /// that. A replacement for another reason leaves such a source behind and
    /// [`Self::take_lost`] tells of it.
    ///
    /// # Errors
    /// `InvalidArgument` when every reserved member is in the set; the
    /// `SYS_WAIT_SET_ADD` error.
    pub fn add_member(&self, cap: u64, badge: u64) -> Result<(), i64>
    {
        // A stray takes one of the places the wait set has for members.
        let _ = self.drop_strays();
        let mut members = self.members.borrow_mut();
        if !members.has_room()
        {
            return Err(INVALID_ARGUMENT);
        }
        syscall::wait_set_add(self.ws_cap.get(), cap, badge)?;
        members.enter(cap, badge, Standing::Added);
        Ok(())
    }

    /// Take `cap`, a member [`Self::add_member`] added, out of the main wait
    /// set. When the kernel refuses the removal, `cap` revoked since, the wait
    /// set is replaced by one of its size without the source
    /// ([`Self::drop_strays`]).
    ///
    /// # Errors
    /// `InvalidArgument` when `cap` is no such member; [`Self::drop_strays`]'
    /// error, the member then out of the account and its source in the wait
    /// set until a later call drops it.
    pub fn remove_member(&self, cap: u64) -> Result<(), i64>
    {
        self.members
            .borrow_mut()
            .take(cap, |cap| syscall::wait_set_remove(self.ws_cap.get(), cap))
            .ok_or(INVALID_ARGUMENT)?;
        self.drop_strays()
    }

    /// Replace the main wait set by one of its size when it holds a source
    /// [`Self::remove_member`] could not take out of it, which wakes the set
    /// for as long as it is ready; nothing is done when it holds none. The
    /// caller calls this again after a failure: on a wake of a member it does
    /// not know, waiting a moment when this fails.
    ///
    /// # Errors
    /// `OutOfMemory` when the new set cannot be funded; the error that stopped
    /// the move into it, every member that can be back in the old set. A
    /// member the service added that could not be moved is left out of both,
    /// and [`Self::take_lost`] names it, after a failure as after a success.
    pub fn drop_strays(&self) -> Result<(), i64>
    {
        if !self.members.borrow().has_stray()
        {
            return Ok(());
        }
        let queues = self.queues.borrow();
        self.replace_wait_set(queues.queues(), queues.ws_members())
    }

    /// The badge of a member a replacement of the wait set could not carry,
    /// since its capability was revoked or another process holds the source in
    /// a wait set of its own: its wakes have ended. Each such member is told
    /// once, and stays in the account until [`Self::remove_member`].
    #[must_use]
    pub fn take_lost(&self) -> Option<u64>
    {
        self.members.borrow_mut().take_lost()
    }

    /// The main wait set to wait on. It changes when the queues outgrow it,
    /// so the waiting loop reads it before every wait.
    #[must_use]
    pub fn ws_cap(&self) -> u64
    {
        self.ws_cap.get()
    }

    /// A `POST` copy of the first death queue, which the set keeps for good,
    /// for another thread of the service to post a death that makes no kernel
    /// post (`DeathEvent::into_entry`). A post a full queue drops is reported by
    /// [`Self::drain`] as a dropped kernel post is; so this is for a set of
    /// fixed rings, not a counted one, whose rings have an entry for each bind
    /// alone.
    ///
    /// # Errors
    /// The `SYS_CAP_DERIVE` error; `InvalidArgument` for a counted set.
    pub fn post_cap(&self) -> Result<u64, i64>
    {
        let first = match self.ring
        {
            Ring::Fixed(_) => self.queues.borrow().queues().first().copied(),
            Ring::PerBind => None,
        };
        syscall::cap_derive(first.ok_or(INVALID_ARGUMENT)?, syscall::RIGHTS_EQ_POST)
    }

    /// Bind a death observer on `thread_cap`, posting `correlator` at its
    /// death, growing the set when every queue is out of nodes.
    ///
    /// # Errors
    /// The `SYS_CAP_BIND_DEATH` error; `OutOfMemory` when no
    /// further queue can be created, or when the main wait set must widen
    /// and cannot (it is already `WAIT_SET_MAX_MEMBERS` wide, or the wider
    /// set cannot be funded); the `SYS_WAIT_SET_ADD` error that kept a new
    /// queue out of the main wait set (`InvalidCapability`,
    /// `InsufficientRights` or `InvalidArgument`; the queue is deleted and
    /// its memory returned); or the `SYS_WAIT_SET_REMOVE` /
    /// `SYS_WAIT_SET_ADD` error that stopped the move into a wider set
    /// (every member that can be is back in the old one). A member the service
    /// added that could not be moved is left out of both, and
    /// [`Self::take_lost`] names it, after a failure as after a success.
    pub fn bind_thread(&self, thread_cap: u64, correlator: u64) -> Result<(), i64>
    {
        self.bind_with(|q| syscall::cap_bind_death(thread_cap, q, correlator))
    }

    /// Bind a terminal-end observer on `aspace_cap`, posting `correlator`,
    /// growing the set as [`Self::bind_thread`] does.
    ///
    /// # Errors
    /// The `SYS_CAP_BIND_DEATH` error, or a growth error as for
    /// [`Self::bind_thread`].
    pub fn bind_aspace(&self, aspace_cap: u64, correlator: u64) -> Result<(), i64>
    {
        self.bind_with(|q| syscall::cap_bind_death(aspace_cap, q, correlator))
    }

    /// Bind one death observer through `bind`, which is handed a queue cap
    /// and makes the bind on it, growing the set as [`Self::bind_thread`]
    /// does: for an observer the service has another bind (a procmgr request,
    /// for one) for. `bind` returns `OutOfMemory` for a queue with no free
    /// node, which moves the bind to another queue, and any other error for a
    /// refusal the set returns as it is.
    ///
    /// # Errors
    /// The error `bind` returns other than `OutOfMemory`, or a growth error
    /// as for [`Self::bind_thread`].
    pub fn bind_with<B>(&self, bind: B) -> Result<(), i64>
    where
        B: FnMut(u64) -> Result<(), i64>,
    {
        let mut queues = self.queues.borrow_mut();
        let made = queues.queues().len();
        queues.bind(
            bind,
            // Read the wait set at create time: `grow_ws` runs first and may
            // have replaced it.
            |observers| {
                create_queue(
                    self.ws_cap.get(),
                    self.death_badge,
                    self.ring,
                    observers,
                    made,
                )
            },
            |existing, members| self.replace_wait_set(existing, members),
        )
    }

    /// Replace the main wait set with one of `members` members and move the
    /// members other than the queues, the service endpoint among them, and
    /// every queue in `queues` across; the old set is deleted, and with it any
    /// source it holds that no capability names. On a failure every member
    /// that can be is back in the old set and the new one is deleted
    /// ([`Members::move_all`]).
    fn replace_wait_set(&self, queues: &[u64], members: u32) -> Result<(), i64>
    {
        let old = self.ws_cap.get();
        let (new, new_grant) = create_wait_set(members)?;
        let moved =
            self.members
                .borrow_mut()
                .move_all(queues, self.death_badge, &mut Pair { old, new });
        if let Err(e) = moved
        {
            delete_object(new, new_grant);
            return Err(e);
        }
        self.ws_cap.set(new);
        delete_object(old, self.ws_grant.replace(new_grant));
        std::os::seraph::log!(debug: "main wait set replaced, {members} members");
        Ok(())
    }

    /// Take the next pending death event, oldest queue first, without
    /// blocking; `None` when no queue holds one. The take is not counted
    /// toward any overflow report, so it is for a counted set, which never
    /// drops a post; a set of fixed rings is emptied with [`Self::drain`].
    #[must_use]
    pub fn try_recv(&self) -> Option<DeathEvent>
    {
        let mut idx = 0;
        loop
        {
            let queue = self.queues.borrow().queues().get(idx).copied()?;
            if let Ok(death) = syscall::event_try_recv_death(queue)
            {
                return Some(death);
            }
            // `idx` indexes the queue list, so it cannot saturate.
            idx = idx.saturating_add(1);
        }
    }

    /// Hand every pending death event of every queue to `f`, oldest queue
    /// first, each queue until it is found empty
    /// ([`crate::overflow::drain_queues`]). Returns whether a queue of a
    /// fixed ring gave up as many events as its ring holds since the drain
    /// began: it may have been full, and dropped a post, so the caller
    /// resyncs. A counted set never reports one.
    pub fn drain<F>(&self, f: F) -> bool
    where
        F: FnMut(DeathEvent),
    {
        let ring = match self.ring
        {
            Ring::Fixed(entries) => Some(entries),
            Ring::PerBind => None,
        };
        drain_queues(
            ring,
            // The borrow ends with the call, before `f` runs.
            |idx| self.queues.borrow().queues().get(idx).copied(),
            |queue| syscall::event_try_recv_death(queue).ok(),
            f,
        )
    }
}

/// The two wait sets a replacement works on.
struct Pair
{
    old: u64,
    new: u64,
}

impl Pair
{
    /// The wait set `side` names.
    const fn set(&self, side: Side) -> u64
    {
        match side
        {
            Side::Old => self.old,
            Side::New => self.new,
        }
    }
}

impl WaitSets for Pair
{
    fn remove(&mut self, side: Side, cap: u64) -> Result<(), i64>
    {
        syscall::wait_set_remove(self.set(side), cap)
    }

    fn add(&mut self, side: Side, cap: u64, badge: u64) -> Result<(), i64>
    {
        syscall::wait_set_add(self.set(side), cap, badge)
    }
}

/// Fund and create a wait set of `members` members from the service's
/// memory, with the dedicated grant it was retyped from when it is
/// page-sized (32 members or more), for [`delete_object`] to return.
fn create_wait_set(members: u32) -> Result<(u64, Option<ObjectGrant>), i64>
{
    std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    )
    .ok_or(OUT_OF_MEMORY)
}

/// Delete kernel object `cap` (a wait set or a death queue), then return
/// the dedicated grant it was retyped from, if any, to memmgr's pool;
/// deleting the object alone would leave the grant's pages charged to the
/// service for its life.
fn delete_object(cap: u64, grant: Option<ObjectGrant>)
{
    let _ = syscall::cap_delete(cap);
    if let Some(grant) = grant
    {
        std::os::seraph::object_slab_release(grant);
    }
}

/// Fund and create one death queue of `observers` nodes, with the ring
/// `ring` gives it, from the service's memory, and add it to `ws_cap`.
/// `made` is the number of queues already created, for the growth log line.
/// A refused grant is `OutOfMemory`, which the policy retries at a smaller
/// pool.
fn create_queue(
    ws_cap: u64,
    ws_badge: u64,
    ring: Ring,
    observers: u32,
    made: usize,
) -> Result<u64, i64>
{
    let entries = match ring
    {
        Ring::Fixed(entries) => entries,
        Ring::PerBind => observers,
    };
    let bytes = std::os::seraph::event_queue_retype_bytes(u64::from(entries), u64::from(observers));
    let (queue, grant) = std::os::seraph::object_slab_retype_reclaimable(bytes, |slab| {
        syscall::event_queue_create_observed(slab, entries, observers).ok()
    })
    .ok_or(OUT_OF_MEMORY)?;
    if let Err(e) = syscall::wait_set_add(ws_cap, queue, ws_badge)
    {
        // A queue outside the wait set is never drained: delete it, and
        // return its dedicated grant, if it had one, to memmgr.
        delete_object(queue, grant);
        return Err(e);
    }
    if made > 0
    {
        std::os::seraph::log!(
            debug: "death queue created: queue={} nodes={observers}",
            made.saturating_add(1)
        );
    }
    Ok(queue)
}
