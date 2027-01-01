// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/lib.rs

//! vfsd's records of the sessions its session minters open, apart from the
//! syscalls and IPC that carry them out (`services/vfsd/docs/vfs-ipc-interface.md`
//! § Session minter).
//!
//! A minter (`ipc::vfsd_labels::Minter`) opens a session by handing vfsd the
//! receive side of the session's endpoint, a SEND to mint on and a charge-only
//! handle. vfsd keeps them in a slot of its [`Table`], at most [`MAX_SESSIONS`]
//! across every minter, under the session's id: the slot and the slot's
//! generation, which moves on when the slot is freed, so an id of an ended
//! session names nothing. Each record belongs to the minter that opened it, and
//! only that minter's requests reach it. The receive sides join wait sets of
//! [`SESSIONS_PER_SET`] members, slot `s` in set `s / SESSIONS_PER_SET`, at
//! most [`MAX_SETS`].
//!
//! A session's roots that lie inside a filesystem are its *anchors*, each a
//! record of [`ANCHOR_RECORD`] bytes in one page charged to the session's node
//! ([`Anchors`]): the path, the rights and the driver cap vfsd holds for it.
//! An anchor's node id on the session endpoint is [`ANCHOR_BASE`] plus its
//! index, above every node of vfsd's synthetic tree.
//!
//! A minter's watches of `/data/owners` are [`Watches`], at most
//! `MAX_OWNER_WATCHES` across every minter, and the state they report is
//! [`Owners`].
//!
//! A session's endpoints to the filesystem drivers it reaches are
//! [`drivers::Drivers`], and the codes a request on an anchor is refused in
//! are [`refusal::refusal_label`]'s. The wait sets the receive sides join are
//! `ipc::wait_set::WaitSet`s, which know when a set must be replaced. What the
//! end of sessions waits for each driver is counted by [`waits::Waits`], and a
//! driver whose disk a system sleep holds is told from a stuck one by [`hold`].
//!
//! A receive thread uses a session's caps after it lets go of the lock under
//! which the session can be closed; [`Serving`] keeps what a session closed
//! meanwhile held until the thread has answered.
//!
//! The crate holds cap slot numbers but makes no syscall, so it is pure and
//! host-tested (see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod drivers;
pub mod hold;
pub mod refusal;
pub mod waits;

use alloc::vec::Vec;

pub use ipc::vfsd_labels::MAX_SESSIONS;
use ipc::vfsd_labels::{
    MAX_ANCHORS, MAX_OWNER_WATCHES, MAX_ROOT_PATH, Minter, OwnersState, RootPath, SessionId,
};

/// The receive sides one wait set holds, and one receive thread serves.
pub const SESSIONS_PER_SET: usize = 64;

/// The most wait sets, and receive threads, the sessions take.
pub const MAX_SETS: usize = MAX_SESSIONS / SESSIONS_PER_SET;

const _: () = assert!(MAX_SETS * SESSIONS_PER_SET == MAX_SESSIONS);
const _: () = assert!(SESSIONS_PER_SET <= ipc::wait_set::MAX_MEMBERS);
const _: () = assert!(
    MAX_SESSIONS <= 1 << 16,
    "a slot fits a session id's 16 bits"
);

/// The node id of a session's anchor 0 on the session endpoint; anchor `i`
/// is `ANCHOR_BASE + i`. It lies above every node id of vfsd's synthetic tree,
/// which vfsd asserts.
pub const ANCHOR_BASE: u64 = 1 << 39;

/// The bytes of one anchor's record: the held cap, the rights, the path's
/// length, then the path.
pub const ANCHOR_RECORD: usize = 256;

/// The bytes of a session's record page.
pub const PAGE_BYTES: usize = 4096;

/// Where an anchor's path starts in its record.
const PATH_AT: usize = 16;

const _: () = assert!(MAX_ANCHORS * ANCHOR_RECORD == PAGE_BYTES);
const _: () = assert!(PATH_AT + MAX_ROOT_PATH == ANCHOR_RECORD);

/// The wait set slot `slot` joins.
#[must_use]
pub const fn set_of(slot: u16) -> usize
{
    slot as usize / SESSIONS_PER_SET
}

/// One slot of the session table.
struct Entry<T>
{
    /// The generation the slot's next or current session takes; never zero.
    generation: u32,
    held: Held<T>,
}

/// A table slot's state. [`Table::open`] takes a free slot as joining,
/// [`Table::join`] makes it open once the session's receive side is in its
/// wait set, and [`Table::close`] frees an open one; a joining one is freed
/// when its join fails, or by [`Table::abandon`]. Freeing a slot moves its
/// generation on.
enum Held<T>
{
    Free,
    /// Entered, its receive side in no wait set yet: reached only through
    /// the [`Joining`] its opener holds.
    Joining(Minter, T),
    /// In its wait set: what its minter's requests and the set's receive
    /// thread find.
    Open(Minter, T),
}

/// A session [`Table::open`] entered, which nothing else finds until
/// [`Table::join`] opens it or [`Table::abandon`] frees it. Each takes this,
/// the session's one handle until then, which is neither copied nor cloned.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Joining(SessionId);

impl Joining
{
    /// The id the session takes: its slot names its wait set and its record
    /// page.
    #[must_use]
    pub const fn id(&self) -> SessionId
    {
        self.0
    }
}

/// vfsd's sessions, [`MAX_SESSIONS`] slots, each holding a session's `T`
/// under its minter.
///
/// A session's receive side joins its wait set between [`Self::open`] and
/// [`Self::join`], so every session a lookup finds, and so every one a close
/// takes out of the table, is a member of its set.
pub struct Table<T>
{
    slots: Vec<Entry<T>>,
    open: usize,
}

impl<T> Table<T>
{
    /// A table of [`MAX_SESSIONS`] free slots, each at generation 1; `None`
    /// when the heap cannot hold it.
    #[must_use]
    pub fn new() -> Option<Self>
    {
        let mut slots = Vec::new();
        slots.try_reserve_exact(MAX_SESSIONS).ok()?;
        slots.extend((0..MAX_SESSIONS).map(|_| Entry {
            generation: 1,
            held: Held::Free,
        }));
        Some(Self { slots, open: 0 })
    }

    /// Enter a session of `minter` holding `value` in the lowest free slot,
    /// joining: no lookup finds it until [`Self::join`] opens it.
    ///
    /// # Errors
    ///
    /// `value` back when every slot is taken, by a joining or an open
    /// session.
    pub fn open(&mut self, minter: Minter, value: T) -> Result<Joining, T>
    {
        let Some((index, entry)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, entry)| matches!(entry.held, Held::Free))
        else
        {
            return Err(value);
        };
        let Ok(index) = u16::try_from(index)
        else
        {
            return Err(value);
        };
        entry.held = Held::Joining(minter, value);
        self.open = self.open.saturating_add(1);
        Ok(Joining(SessionId {
            slot: index,
            generation: entry.generation,
        }))
    }

    /// Open the session `joining` names once `add`, given its value, has put
    /// its receive side in its wait set: from then on every lookup finds it
    /// under its id, which is returned.
    ///
    /// # Errors
    ///
    /// `Some(Err)` when `add` fails: the slot is freed as [`Self::abandon`]
    /// frees it, and the value comes back with `add`'s error. `None`, `add`
    /// not called, when `joining` names no joining session of this table (a
    /// token of another table).
    pub fn join<E>(
        &mut self,
        joining: Joining,
        add: impl FnOnce(&T) -> Result<(), E>,
    ) -> Option<Result<SessionId, (T, E)>>
    {
        let id = joining.0;
        let entry = self
            .slots
            .get_mut(usize::from(id.slot))
            .filter(|entry| entry.generation == id.generation)?;
        let Held::Joining(_, value) = &entry.held
        else
        {
            return None;
        };
        if let Err(error) = add(value)
        {
            return self.abandon(joining).map(|value| Err((value, error)));
        }
        entry.held = match core::mem::replace(&mut entry.held, Held::Free)
        {
            Held::Joining(minter, value) => Held::Open(minter, value),
            held @ (Held::Free | Held::Open(..)) => held,
        };
        Some(Ok(id))
    }

    /// Free the joining session `joining` names, whose receive side is in no
    /// wait set, and move its slot's generation on. Returns its value; `None`
    /// when `joining` names no joining session of this table.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so no slot is freed twice through it"
    )]
    pub fn abandon(&mut self, joining: Joining) -> Option<T>
    {
        self.free(joining.0, |held| matches!(held, Held::Joining(..)))
    }

    /// Free the slot of `id` when it holds `id`'s session and `pick` takes
    /// its state, moving the slot's generation on; returns its value.
    fn free(&mut self, id: SessionId, pick: impl FnOnce(&Held<T>) -> bool) -> Option<T>
    {
        let entry = self
            .slots
            .get_mut(usize::from(id.slot))
            .filter(|entry| entry.generation == id.generation && pick(&entry.held))?;
        let value = match core::mem::replace(&mut entry.held, Held::Free)
        {
            Held::Joining(_, value) | Held::Open(_, value) => value,
            Held::Free => return None,
        };
        entry.generation = next_generation(entry.generation);
        self.open = self.open.saturating_sub(1);
        Some(value)
    }

    /// The session `id` names, when it is open and `minter` opened it.
    #[must_use]
    pub fn get(&self, minter: Minter, id: SessionId) -> Option<&T>
    {
        let entry = self
            .slots
            .get(usize::from(id.slot))
            .filter(|entry| entry.generation == id.generation)?;
        match &entry.held
        {
            Held::Open(owner, value) if *owner == minter => Some(value),
            Held::Free | Held::Joining(..) | Held::Open(..) => None,
        }
    }

    /// The session open in `slot`, whoever opened it, with its id: what a
    /// receive thread serves when the slot's receive side is ready.
    #[must_use]
    pub fn at(&self, slot: u16) -> Option<(SessionId, &T)>
    {
        let entry = self.slots.get(usize::from(slot))?;
        let Held::Open(_, value) = &entry.held
        else
        {
            return None;
        };
        Some((
            SessionId {
                slot,
                generation: entry.generation,
            },
            value,
        ))
    }

    /// End the session `id` names, when it is open and `minter` opened it:
    /// free its slot and move the slot's generation on, so `id` names nothing
    /// from now on. Returns its value.
    pub fn close(&mut self, minter: Minter, id: SessionId) -> Option<T>
    {
        self.free(
            id,
            |held| matches!(held, Held::Open(owner, _) if *owner == minter),
        )
    }

    /// The id of `minter`'s open session in the lowest slot; `None` when it
    /// has none open. A reset ends that session until none is left.
    #[must_use]
    pub fn first_of(&self, minter: Minter) -> Option<SessionId>
    {
        let slot = self
            .slots
            .iter()
            .position(|entry| matches!(entry.held, Held::Open(owner, _) if owner == minter))?;
        let slot = u16::try_from(slot).ok()?;
        let generation = self.slots.get(usize::from(slot))?.generation;
        Some(SessionId { slot, generation })
    }

    /// End `minter`'s open session in the lowest slot, as [`Self::close`]
    /// does; `None` when it has none open.
    pub fn close_next(&mut self, minter: Minter) -> Option<(SessionId, T)>
    {
        let id = self.first_of(minter)?;
        self.close(minter, id).map(|value| (id, value))
    }

    /// The sessions joining or open, across every minter.
    #[must_use]
    pub const fn open_count(&self) -> usize
    {
        self.open
    }
}

/// The generation after `generation`, skipping zero, which no id carries.
const fn next_generation(generation: u32) -> u32
{
    match generation.wrapping_add(1)
    {
        0 => 1,
        next => next,
    }
}

/// One slot of [`Watches`].
struct Slot<T>
{
    /// The generation the slot's next or current watch takes; never zero.
    generation: u32,
    /// The watch held in the slot, with its minter.
    held: Option<(Minter, T)>,
}

/// vfsd's watches of `/data/owners`, at most `MAX_OWNER_WATCHES` across every
/// minter, each holding a `T` under its minter. A watch's id packs as a
/// session id does: its slot and the slot's generation.
pub struct Watches<T>
{
    slots: [Slot<T>; MAX_OWNER_WATCHES],
}

impl<T> Default for Watches<T>
{
    fn default() -> Self
    {
        Self {
            slots: core::array::from_fn(|_| Slot {
                generation: 1,
                held: None,
            }),
        }
    }
}

impl<T> Watches<T>
{
    /// Add a watch of `minter` holding `value`.
    ///
    /// # Errors
    ///
    /// `value` back when `MAX_OWNER_WATCHES` watches are held.
    pub fn add(&mut self, minter: Minter, value: T) -> Result<u64, T>
    {
        let Some((index, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.held.is_none())
        else
        {
            return Err(value);
        };
        let Ok(index) = u16::try_from(index)
        else
        {
            return Err(value);
        };
        slot.held = Some((minter, value));
        Ok(SessionId {
            slot: index,
            generation: slot.generation,
        }
        .word())
    }

    /// End the watch `id` names when `minter` added it; returns its value.
    pub fn remove(&mut self, minter: Minter, id: u64) -> Option<T>
    {
        let id = SessionId::from_word(id)?;
        let slot = self.slots.get_mut(usize::from(id.slot))?;
        if slot.generation != id.generation || !matches!(slot.held, Some((m, _)) if m == minter)
        {
            return None;
        }
        let (_, value) = slot.held.take()?;
        slot.generation = next_generation(slot.generation);
        Some(value)
    }

    /// End one watch of `minter`; `None` when it holds none.
    pub fn remove_next(&mut self, minter: Minter) -> Option<T>
    {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| matches!(slot.held, Some((m, _)) if m == minter))?;
        let (_, value) = slot.held.take()?;
        slot.generation = next_generation(slot.generation);
        Some(value)
    }

    /// Every watch's value.
    pub fn values(&self) -> impl Iterator<Item = &T>
    {
        self.slots
            .iter()
            .filter_map(|slot| slot.held.as_ref().map(|(_, value)| value))
    }
}

/// The state of the mount at `/data/owners` the owners notices report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Owners
{
    present: bool,
    losses: u64,
}

impl Owners
{
    /// A mount was installed at `/data/owners`. Returns whether that is a
    /// return the watchers are told of: no mount was there.
    pub fn returned(&mut self) -> bool
    {
        let changed = !self.present;
        self.present = true;
        changed
    }

    /// The mount at `/data/owners` was removed. Returns whether that is a loss
    /// the watchers are told of: a mount was there. Each loss is counted.
    pub fn lost(&mut self) -> bool
    {
        let changed = self.present;
        if changed
        {
            self.present = false;
            self.losses = self.losses.saturating_add(1);
        }
        changed
    }

    /// The state `OWNERS_STATE` replies.
    #[must_use]
    pub const fn state(&self) -> OwnersState
    {
        OwnersState {
            present: self.present,
            losses: self.losses,
        }
    }
}

/// What each wait set's receive thread is serving: the session whose request
/// it took, and, when that session closed before the thread answered, what
/// the session held (`T`).
///
/// A receive thread uses its session's caps (the receive side, the SEND it
/// mints on, an anchor's held cap) after it lets go of the lock under which
/// the session can be closed. A session closed while its thread serves it
/// keeps them until [`Self::finish`], so no slot the thread uses is freed,
/// and taken by another cap, under it.
pub struct Serving<T>
{
    /// One entry per wait set, [`MAX_SETS`] of them.
    sets: Vec<InFlight<T>>,
}

/// One receive thread's entry of [`Serving`].
struct InFlight<T>
{
    session: Option<SessionId>,
    closed: Option<T>,
}

impl<T> Serving<T>
{
    /// No thread serving; `None` when the heap cannot hold the entries.
    #[must_use]
    pub fn new() -> Option<Self>
    {
        let mut sets = Vec::new();
        sets.try_reserve_exact(MAX_SETS).ok()?;
        sets.extend((0..MAX_SETS).map(|_| InFlight {
            session: None,
            closed: None,
        }));
        Some(Self { sets })
    }

    /// The receive thread of session `id`'s wait set takes a request of
    /// `id`; the caller holds the lock it read `id`'s caps under.
    pub fn begin(&mut self, id: SessionId)
    {
        if let Some(set) = self.sets.get_mut(set_of(id.slot))
        {
            set.session = Some(id);
        }
    }

    /// Session `id` was closed, holding `held`: returned, to be dropped
    /// now, unless its wait set's thread serves it, which then takes it at
    /// [`Self::finish`].
    #[must_use]
    pub fn close(&mut self, id: SessionId, held: T) -> Option<T>
    {
        match self.sets.get_mut(set_of(id.slot))
        {
            Some(set) if set.session == Some(id) && set.closed.is_none() =>
            {
                set.closed = Some(held);
                None
            }
            _ => Some(held),
        }
    }

    /// The thread that began serving `id` has answered: what `id` held
    /// when it was closed meanwhile, to be dropped now.
    #[must_use]
    pub fn finish(&mut self, id: SessionId) -> Option<T>
    {
        let set = self.sets.get_mut(set_of(id.slot))?;
        if set.session != Some(id)
        {
            return None;
        }
        set.session = None;
        set.closed.take()
    }
}

/// One anchor of a session: the root's path and rights, and the driver cap
/// vfsd holds for it at exactly those rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor
{
    /// The driver cap; zero while vfsd holds none (the walk to it is made
    /// again at the next request).
    pub cap: u64,
    /// The root's namespace rights.
    pub rights: u32,
    /// The root's path in vfsd's tree.
    pub path: RootPath,
}

/// The node id of anchor `index` on the session endpoint, for an index below
/// `MAX_ANCHORS`.
#[must_use]
pub const fn anchor_node(index: usize) -> u64
{
    ANCHOR_BASE | index as u64
}

/// The anchor index a node id names, or `None` for a node id that names no
/// anchor.
#[must_use]
pub fn anchor_index(node: u64) -> Option<usize>
{
    let index = usize::try_from(node.checked_sub(ANCHOR_BASE)?).ok()?;
    (index < MAX_ANCHORS).then_some(index)
}

/// A session's record page, read as [`MAX_ANCHORS`] anchor records. A record
/// whose path length is zero is free.
pub struct Anchors<'a>(pub &'a mut [u8; PAGE_BYTES]);

impl Anchors<'_>
{
    fn record(&self, index: usize) -> Option<&[u8]>
    {
        let start = index.checked_mul(ANCHOR_RECORD)?;
        self.0.get(start..start.checked_add(ANCHOR_RECORD)?)
    }

    fn record_mut(&mut self, index: usize) -> Option<&mut [u8]>
    {
        let start = index.checked_mul(ANCHOR_RECORD)?;
        self.0.get_mut(start..start.checked_add(ANCHOR_RECORD)?)
    }

    /// Anchor `index`, when its record holds one.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<Anchor>
    {
        let record = self.record(index)?;
        let len = usize::from(*record.get(12)?);
        let path = RootPath::new(record.get(PATH_AT..PATH_AT.checked_add(len)?)?)?;
        let mut cap = [0u8; 8];
        cap.copy_from_slice(record.get(..8)?);
        let mut rights = [0u8; 4];
        rights.copy_from_slice(record.get(8..12)?);
        Some(Anchor {
            cap: u64::from_le_bytes(cap),
            rights: u32::from_le_bytes(rights),
            path,
        })
    }

    /// The index of the anchor of `path` at `rights`, when the page holds
    /// one: a second root of the same path and rights is the same anchor.
    #[must_use]
    pub fn find(&self, rights: u32, path: &[u8]) -> Option<usize>
    {
        (0..MAX_ANCHORS).find(|&index| {
            self.get(index)
                .is_some_and(|a| a.rights == rights && a.path.as_bytes() == path)
        })
    }

    /// Write `anchor` into the lowest free record; returns its index, or
    /// `None` when every record holds an anchor.
    pub fn insert(&mut self, anchor: &Anchor) -> Option<usize>
    {
        let index = (0..MAX_ANCHORS).find(|&index| self.get(index).is_none())?;
        let path = anchor.path.as_bytes();
        let record = self.record_mut(index)?;
        record.fill(0);
        record
            .get_mut(..8)?
            .copy_from_slice(&anchor.cap.to_le_bytes());
        record
            .get_mut(8..12)?
            .copy_from_slice(&anchor.rights.to_le_bytes());
        *record.get_mut(12)? = u8::try_from(path.len()).ok()?;
        record
            .get_mut(PATH_AT..PATH_AT.checked_add(path.len())?)?
            .copy_from_slice(path);
        Some(index)
    }

    /// Store `cap` as anchor `index`'s held cap when it holds `expected`, as
    /// a walk made again replaces a dead cap. Returns whether it was stored;
    /// `false` leaves the record, and `cap` the caller's.
    pub fn replace_cap(&mut self, index: usize, expected: u64, cap: u64) -> bool
    {
        if self.get(index).is_none_or(|a| a.cap != expected)
        {
            return false;
        }
        match self.record_mut(index).and_then(|r| r.get_mut(..8))
        {
            Some(word) =>
            {
                word.copy_from_slice(&cap.to_le_bytes());
                true
            }
            None => false,
        }
    }

    /// Free every record; returns the held caps, zero for a record that held
    /// none, for the caller to delete.
    pub fn clear(&mut self) -> [u64; MAX_ANCHORS]
    {
        let mut caps = [0u64; MAX_ANCHORS];
        for (index, cap) in caps.iter_mut().enumerate()
        {
            *cap = self.get(index).map_or(0, |a| a.cap);
        }
        self.0.fill(0);
        caps
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const A: Minter = Minter::Sessiond;
    const B: Minter = Minter::Test;

    fn anchor(cap: u64, path: &[u8]) -> Anchor
    {
        Anchor {
            cap,
            rights: 3,
            path: RootPath::new(path).unwrap(),
        }
    }

    fn id(slot: u16, generation: u32) -> SessionId
    {
        SessionId { slot, generation }
    }

    /// A session of `minter` holding `value`, entered and joined.
    fn opened<T: core::fmt::Debug>(table: &mut Table<T>, minter: Minter, value: T) -> SessionId
    {
        let joining = table.open(minter, value).unwrap();
        table.join(joining, |_| Ok::<(), ()>(())).unwrap().unwrap()
    }

    // Defect caught: a session closed while its receive thread serves it
    // dropping its caps at once, so the thread uses slots freed, and taken
    // by other caps, under it; or kept past the thread's answer.
    #[test]
    fn a_session_closed_while_served_is_dropped_when_its_thread_answers()
    {
        let mut serving = Serving::new().unwrap();
        let served = id(3, 1);
        serving.begin(served);
        assert_eq!(serving.close(served, 'a'), None);
        assert_eq!(serving.finish(served), Some('a'));
        assert_eq!(serving.finish(served), None);
        // Answered, it is no longer served: a later close drops at once.
        assert_eq!(serving.close(served, 'b'), Some('b'));
    }

    // Defect caught: a session that is not the one served, a later one in
    // the same slot or another of the same set, held back as if served.
    #[test]
    fn only_the_session_served_is_held_for_its_thread()
    {
        let mut serving = Serving::new().unwrap();
        let served = id(3, 1);
        serving.begin(served);
        assert_eq!(serving.close(id(3, 2), 'a'), Some('a'));
        assert_eq!(serving.close(id(4, 1), 'b'), Some('b'));
        let other_set = u16::try_from(SESSIONS_PER_SET).unwrap();
        serving.begin(id(other_set, 1));
        assert_eq!(serving.close(id(other_set, 1), 'c'), None);
        assert_eq!(serving.close(served, 'd'), None);
        assert_eq!(serving.finish(id(3, 2)), None);
        assert_eq!(serving.finish(served), Some('d'));
        assert_eq!(serving.finish(id(other_set, 1)), Some('c'));
    }

    // Defect caught: a table that takes a 1025th session, or loses count of
    // the open ones across minters.
    #[test]
    fn the_table_refuses_the_session_past_max_sessions_across_minters()
    {
        let mut table = Table::new().unwrap();
        for i in 0..MAX_SESSIONS
        {
            let minter = if i % 2 == 0 { A } else { B };
            opened(&mut table, minter, i);
        }
        assert_eq!(table.open_count(), MAX_SESSIONS);
        assert_eq!(table.open(A, 7777), Err(7777));
        assert_eq!(table.open(B, 7778), Err(7778));
        let (id, value) = table.close_next(B).unwrap();
        assert_eq!(value, 1);
        assert_eq!(
            table.open(A, 9).map(|joining| joining.id()),
            Ok(SessionId {
                slot: id.slot,
                generation: id.generation + 1
            })
        );
    }

    // Defect caught: an ended session's id, or another minter's, reaching a
    // session.
    #[test]
    fn an_id_names_only_its_own_minters_open_session()
    {
        let mut table = Table::new().unwrap();
        let a = opened(&mut table, A, 'a');
        let b = opened(&mut table, B, 'b');
        assert_eq!(table.get(A, a), Some(&'a'));
        assert_eq!(table.get(B, a), None, "another minter's session");
        assert_eq!(table.close(B, a), None, "another minter's end");
        assert_eq!(table.get(A, b), None);
        assert_eq!(table.close(A, a), Some('a'));
        assert_eq!(table.get(A, a), None, "an ended session's id");
        assert_eq!(table.close(A, a), None);
        let again = opened(&mut table, A, 'c');
        assert_eq!(again.slot, a.slot);
        assert_ne!(again.generation, a.generation);
        assert_eq!(table.get(A, a), None, "the old id after the slot is reused");
        assert_eq!(table.at(a.slot), Some((again, &'c')));
    }

    // Defect caught: a session an END_SESSION, a RESET_SESSIONS or its set's
    // receive thread reaches before its receive side is in its wait set, so
    // a close cannot take it out of the set and its opener answers with a
    // closed id; or a joining slot given to another session.
    #[test]
    fn a_session_is_found_only_once_its_receive_side_has_joined_its_set()
    {
        let mut table = Table::new().unwrap();
        let joining = table.open(A, 'a').unwrap();
        let id = joining.id();
        assert_eq!(table.get(A, id), None);
        assert_eq!(table.at(id.slot), None);
        assert_eq!(table.first_of(A), None, "a reset meanwhile ends nothing");
        assert_eq!(table.close(A, id), None, "an END_SESSION meanwhile");
        assert_eq!(table.open_count(), 1);
        let other = table.open(B, 'b').unwrap();
        assert_ne!(other.id().slot, id.slot);
        let mut added = None;
        let joined = table.join(joining, |&value| {
            added = Some(value);
            Ok::<(), ()>(())
        });
        assert_eq!(joined, Some(Ok(id)));
        assert_eq!(added, Some('a'), "the receive side joined before the open");
        assert_eq!(table.get(A, id), Some(&'a'));
        assert_eq!(table.at(id.slot), Some((id, &'a')));
        assert_eq!(table.first_of(A), Some(id));
    }

    // Defect caught: a session whose receive side could not join its set
    // left in the table, its slot taken for good, or its value lost so its
    // caps are never deleted; or a later session in the slot under the same
    // id.
    #[test]
    fn a_failed_join_frees_the_slot_and_gives_the_value_back()
    {
        let mut table = Table::new().unwrap();
        let joining = table.open(A, 'a').unwrap();
        let id = joining.id();
        assert_eq!(table.join(joining, |_| Err(7)), Some(Err(('a', 7))));
        assert_eq!(table.open_count(), 0);
        assert_eq!(table.get(A, id), None);
        let again = table.open(A, 'b').unwrap();
        assert_eq!(again.id().slot, id.slot);
        assert_ne!(again.id().generation, id.generation);
        assert_eq!(table.abandon(again), Some('b'));
        assert_eq!(table.open_count(), 0);
    }

    // Defect caught: a join or an abandon through a token that names no
    // joining session here (another table's) opening or freeing a slot, or
    // calling its add.
    #[test]
    fn a_token_of_another_table_reaches_nothing()
    {
        let mut table = Table::new().unwrap();
        let mut other = Table::new().unwrap();
        let mine = table.open(A, 'a').unwrap();
        let _ = other.open(A, 'x').unwrap();
        let theirs = other.open(A, 'y').unwrap();
        let stale = Joining(theirs.id());
        assert_eq!(
            table.join(theirs, |_| -> Result<(), ()> { panic!("add called") }),
            None
        );
        assert_eq!(table.abandon(stale), None);
        assert_eq!(table.join(mine, |_| Ok::<(), ()>(())), Some(Ok(id(0, 1))));
        assert_eq!(table.at(0), Some((id(0, 1), &'a')));
    }

    // Defect caught: a reset that ends another minter's sessions, or leaves
    // one of its own.
    #[test]
    fn a_reset_ends_its_own_minters_sessions_alone()
    {
        let mut table = Table::new().unwrap();
        for i in 0..6
        {
            opened(&mut table, if i < 3 { A } else { B }, i);
        }
        let mut ended = Vec::new();
        while let Some((_, value)) = table.close_next(A)
        {
            ended.push(value);
        }
        assert_eq!(ended, [0, 1, 2]);
        assert_eq!(table.open_count(), 3);
        assert!(table.close_next(A).is_none());
    }

    #[test]
    fn a_generation_never_wraps_to_zero()
    {
        assert_eq!(next_generation(u32::MAX), 1);
        assert_eq!(next_generation(1), 2);
    }

    #[test]
    fn slots_fill_their_sets_in_order()
    {
        assert_eq!(set_of(0), 0);
        assert_eq!(set_of(63), 0);
        assert_eq!(set_of(64), 1);
        assert_eq!(
            set_of(u16::try_from(MAX_SESSIONS - 1).unwrap()),
            MAX_SETS - 1
        );
    }

    // Defect caught: a 5th watch taken, or a watch ended by a minter that did
    // not add it.
    #[test]
    fn the_watches_refuse_the_watch_past_their_bound_and_another_minters_end()
    {
        let mut watches = Watches::default();
        let ids: Vec<u64> = (0..MAX_OWNER_WATCHES)
            .map(|i| watches.add(if i == 0 { A } else { B }, i).unwrap())
            .collect();
        assert_eq!(watches.add(A, 99), Err(99));
        assert_eq!(watches.remove(B, ids[0]), None);
        assert_eq!(watches.remove(A, ids[0]), Some(0));
        assert_eq!(watches.remove(A, ids[0]), None, "an ended watch's id");
        let again = watches.add(A, 5).unwrap();
        assert_ne!(again, ids[0]);
        assert_eq!(watches.values().count(), MAX_OWNER_WATCHES);
        assert_eq!(watches.remove_next(B), Some(1));
        assert_eq!(watches.values().count(), MAX_OWNER_WATCHES - 1);
    }

    // Defect caught: a notice sent for a state that did not change, or a loss
    // not counted.
    #[test]
    fn the_owners_state_tells_only_of_changes_and_counts_losses()
    {
        let mut owners = Owners::default();
        assert!(!owners.lost());
        assert!(owners.returned());
        assert!(!owners.returned());
        assert!(owners.lost());
        assert!(!owners.lost());
        assert!(owners.returned());
        assert!(owners.lost());
        assert_eq!(
            owners.state(),
            OwnersState {
                present: false,
                losses: 2
            }
        );
    }

    // Defect caught: a 17th anchor taken, an anchor read back altered, or a
    // cleared page that keeps a cap.
    #[test]
    fn the_page_holds_max_anchors_and_reads_each_back()
    {
        let mut page = [0u8; PAGE_BYTES];
        let mut anchors = Anchors(&mut page);
        let long = [b'x'; MAX_ROOT_PATH];
        for i in 0..MAX_ANCHORS
        {
            let a = if i == 0
            {
                anchor(10, &long)
            }
            else
            {
                anchor(10 + i as u64, format!("/srv/{i}").as_bytes())
            };
            assert_eq!(anchors.insert(&a), Some(i));
            assert_eq!(anchors.get(i), Some(a));
        }
        assert_eq!(anchors.insert(&anchor(99, b"/more")), None);
        assert_eq!(anchors.find(3, b"/srv/4"), Some(4));
        assert_eq!(anchors.find(1, b"/srv/4"), None);
        assert!(!anchors.replace_cap(4, 99, 50));
        assert!(anchors.replace_cap(4, 14, 50));
        assert_eq!(anchors.get(4).unwrap().cap, 50);
        let caps = anchors.clear();
        assert_eq!(caps[0], 10);
        assert_eq!(caps[4], 50);
        assert!((0..MAX_ANCHORS).all(|i| anchors.get(i).is_none()));
    }

    #[test]
    fn anchor_nodes_lie_above_the_tree_and_name_only_anchors()
    {
        assert_eq!(anchor_index(anchor_node(0)), Some(0));
        assert_eq!(
            anchor_index(anchor_node(MAX_ANCHORS - 1)),
            Some(MAX_ANCHORS - 1)
        );
        assert_eq!(anchor_index(anchor_node(MAX_ANCHORS)), None);
        assert_eq!(anchor_index(5), None);
        assert!(
            anchor_node(MAX_ANCHORS) < 1 << 40,
            "a node id fits the badge"
        );
    }
}
