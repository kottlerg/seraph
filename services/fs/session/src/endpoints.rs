// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/endpoints.rs

//! A driver's per-session endpoints ([`Endpoints`]), apart from the syscalls
//! that carry them out (services/fs/docs/fs-driver-protocol.md § Per-session
//! endpoints).
//!
//! vfsd creates an endpoint for each session that reaches the driver and
//! hands the driver its receive side and a SEND on it
//! (`ipc::fs_labels::FS_ADD_SESSION_ENDPOINT`), under a key of vfsd's. The
//! driver keeps them in a slot of its [`Endpoints`], at most
//! [`MAX_SESSION_ENDPOINTS`], and the receive sides join wait sets of
//! [`ENDPOINTS_PER_SET`] members, slot `s` in set `s / ENDPOINTS_PER_SET`
//! with `s` as its badge, each served by one receive thread. A slot is
//! *joining* from the add until its receive side is in its wait set, and only
//! then *open*: what the set's thread finds. The end of the key
//! (`ipc::fs_labels::FS_END_SESSION_ENDPOINT`) frees an open slot and returns
//! its caps, which the caller takes out of the set and deletes, with every
//! filesystem session started on it ([`tag_of`]).
//!
//! The crate holds cap slot numbers but makes no syscall here, so the table is
//! host-tested (see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

use alloc::vec::Vec;

/// The most per-session endpoints a driver serves: one for each session vfsd
/// holds (docs/limits.md § fs-fat).
pub const MAX_SESSION_ENDPOINTS: usize = 1024;

/// The receive sides one wait set holds, and one receive thread serves.
pub const ENDPOINTS_PER_SET: usize = 64;

/// The most wait sets, and receive threads, the per-session endpoints take.
pub const MAX_ENDPOINT_SETS: usize = MAX_SESSION_ENDPOINTS / ENDPOINTS_PER_SET;

const _: () = assert!(MAX_ENDPOINT_SETS * ENDPOINTS_PER_SET == MAX_SESSION_ENDPOINTS);
const _: () = assert!(
    MAX_SESSION_ENDPOINTS < u16::MAX as usize,
    "a slot and its tag fit 16 bits"
);

/// The wait set slot `slot` joins.
#[must_use]
pub const fn set_of(slot: u16) -> usize
{
    slot as usize / ENDPOINTS_PER_SET
}

/// The index slot `slot`'s receive side has in its wait set.
#[must_use]
pub const fn index_in_set(slot: u16) -> usize
{
    slot as usize % ENDPOINTS_PER_SET
}

/// The slot whose receive side has the index `index` in the wait set `set`;
/// `None` for a set or an index past the bounds.
#[must_use]
pub fn slot_at(set: usize, index: usize) -> Option<u16>
{
    if set >= MAX_ENDPOINT_SETS || index >= ENDPOINTS_PER_SET
    {
        return None;
    }
    let first = set.checked_mul(ENDPOINTS_PER_SET)?;
    u16::try_from(first.checked_add(index)?).ok()
}

/// The tag a filesystem session started on slot `slot`'s endpoint carries
/// (`crate::Sessions::start_session`): the slot plus one, so that zero, a new
/// session's tag, is the driver's service endpoint.
#[must_use]
pub const fn tag_of(slot: u16) -> u64
{
    slot as u64 + 1
}

/// Why an add was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The key names an endpoint the table holds: `EXISTS`.
    Exists,
    /// Every slot holds one, or is not to be reused yet: `TOO_MANY_OPEN`.
    Full,
}

/// A slot's state. [`Endpoints::add`] takes a free slot as joining,
/// [`Endpoints::join`] opens it once its receive side is in its wait set,
/// [`Endpoints::abandon`] frees a joining one, and [`Endpoints::end`] an
/// open one.
enum Held<T>
{
    Free,
    /// Added, its receive side in no wait set yet: reached only through the
    /// [`Joining`] its adder holds.
    Joining(u64, T),
    /// In its wait set: what the set's receive thread finds.
    Open(u64, T),
}

/// A slot [`Endpoints::add`] took, which nothing else finds until
/// [`Endpoints::join`] opens it or [`Endpoints::abandon`] frees it. Each
/// takes this, the slot's one handle until then, which is neither copied nor
/// cloned.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Joining(u16);

impl Joining
{
    /// The slot, the badge its receive side joins its wait set under.
    #[must_use]
    pub const fn slot(&self) -> u16
    {
        self.0
    }
}

/// The per-session endpoints of a driver, each the caps `T` under vfsd's key.
pub struct Endpoints<T>
{
    /// [`MAX_SESSION_ENDPOINTS`] slots.
    slots: Vec<Held<T>>,
}

impl<T> Endpoints<T>
{
    /// No endpoint; `None` when the heap cannot hold the slots.
    #[must_use]
    pub fn new() -> Option<Self>
    {
        let mut slots = Vec::new();
        slots.try_reserve_exact(MAX_SESSION_ENDPOINTS).ok()?;
        slots.extend((0..MAX_SESSION_ENDPOINTS).map(|_| Held::Free));
        Some(Self { slots })
    }

    /// Take a free slot for `value` under `key`, joining: the one `reuse`
    /// ranks lowest, the lowest slot of those it ranks alike, and never one it
    /// answers `None` for, whose tag still counts what an ended endpoint left.
    ///
    /// # Errors
    ///
    /// `value` back, with [`Refusal::Exists`] when a joining or open slot
    /// has `key`, or [`Refusal::Full`] when no slot can be taken.
    pub fn add<R: Ord>(
        &mut self,
        key: u64,
        value: T,
        reuse: impl Fn(u16) -> Option<R>,
    ) -> Result<Joining, (T, Refusal)>
    {
        if self.slots.iter().any(|held| match held
        {
            Held::Joining(k, _) | Held::Open(k, _) => *k == key,
            Held::Free => false,
        })
        {
            return Err((value, Refusal::Exists));
        }
        let free = (0u16..)
            .zip(&self.slots)
            .filter(|(_, held)| matches!(held, Held::Free));
        let Some((_, slot)) = free
            .filter_map(|(slot, _)| reuse(slot).map(|rank| (rank, slot)))
            .min()
        else
        {
            return Err((value, Refusal::Full));
        };
        if let Some(held) = self.slots.get_mut(usize::from(slot))
        {
            *held = Held::Joining(key, value);
        }
        Ok(Joining(slot))
    }

    /// Open the slot `joining` names, its receive side now in its wait set:
    /// returns its slot.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so the slot it names has one handle until this call"
    )]
    pub fn join(&mut self, joining: Joining) -> u16
    {
        let slot = joining.0;
        if let Some(held) = self.slots.get_mut(usize::from(slot))
        {
            *held = match core::mem::replace(held, Held::Free)
            {
                Held::Joining(key, value) => Held::Open(key, value),
                other @ (Held::Free | Held::Open(..)) => other,
            };
        }
        slot
    }

    /// Free the slot `joining` names, whose receive side joined no set:
    /// its value, for the caller to delete.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so the slot it names has one handle until this call"
    )]
    pub fn abandon(&mut self, joining: Joining) -> Option<T>
    {
        let held = self.slots.get_mut(usize::from(joining.0))?;
        match core::mem::replace(held, Held::Free)
        {
            Held::Joining(_, value) => Some(value),
            other @ (Held::Free | Held::Open(..)) =>
            {
                *held = other;
                None
            }
        }
    }

    /// The key and value of slot `slot` when it is open.
    #[must_use]
    pub fn get(&self, slot: u16) -> Option<(u64, &T)>
    {
        match self.slots.get(usize::from(slot))?
        {
            Held::Open(key, value) => Some((*key, value)),
            Held::Free | Held::Joining(..) => None,
        }
    }

    /// Free the open slot of `key`: its slot and value, for the caller to
    /// take out of its set and delete; `None` when no open slot has it.
    pub fn end(&mut self, key: u64) -> Option<(u16, T)>
    {
        let index = self
            .slots
            .iter()
            .position(|held| matches!(held, Held::Open(k, _) if *k == key))?;
        let slot = u16::try_from(index).ok()?;
        let held = self.slots.get_mut(index)?;
        match core::mem::replace(held, Held::Free)
        {
            Held::Open(_, value) => Some((slot, value)),
            other @ (Held::Free | Held::Joining(..)) =>
            {
                *held = other;
                None
            }
        }
    }

    /// How many slots are joining or open.
    #[must_use]
    pub fn count(&self) -> usize
    {
        self.slots
            .iter()
            .filter(|held| !matches!(held, Held::Free))
            .count()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn table() -> Endpoints<u64>
    {
        Endpoints::new().unwrap()
    }

    /// Every free slot alike.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the answer `Endpoints::add` asks of a slot, which may be that it is not reused"
    )]
    fn any(_: u16) -> Option<()>
    {
        Some(())
    }

    // Defect caught: a new client given a slot whose tag still counts what an
    // ended one left, while another is free, or one that is not to be reused.
    #[test]
    fn a_slot_with_something_left_is_taken_last_or_not_at_all()
    {
        let mut t = table();
        let joining = t.add(1, 10, |slot| Some(slot < 2)).unwrap();
        assert_eq!(joining.slot(), 2);
        t.join(joining);
        let joining = t
            .add(2, 20, |slot| (slot < 3).then_some(slot == 0))
            .unwrap();
        assert_eq!(joining.slot(), 1);
        t.join(joining);
        assert_eq!(
            t.add(3, 30, |_| None::<()>),
            Err((30, Refusal::Full)),
            "a slot not to be reused"
        );
    }

    // Defect caught: a slot served by its set's thread before its receive
    // side is in the set, or after the add was abandoned.
    #[test]
    fn a_slot_is_found_only_once_joined()
    {
        let mut t = table();
        let joining = t.add(7, 70, any).unwrap();
        let slot = joining.slot();
        assert_eq!(t.get(slot), None);
        assert_eq!(t.end(7), None, "a joining slot is not ended by its key");
        assert_eq!(t.join(joining), slot);
        assert_eq!(t.get(slot), Some((7, &70)));
        let joining = t.add(8, 80, any).unwrap();
        let other = joining.slot();
        assert_eq!(t.abandon(joining), Some(80));
        assert_eq!(t.get(other), None);
        assert_eq!(t.count(), 1);
    }

    // Defect caught: two endpoints under one key, so an end would leave one
    // served with its caps alive.
    #[test]
    fn a_key_names_at_most_one_endpoint()
    {
        let mut t = table();
        let joining = t.add(7, 70, any).unwrap();
        assert_eq!(t.add(7, 71, any), Err((71, Refusal::Exists)));
        let slot = t.join(joining);
        assert_eq!(t.add(7, 72, any), Err((72, Refusal::Exists)));
        assert_eq!(t.end(7), Some((slot, 70)));
        assert_eq!(t.end(7), None, "an endpoint ends once");
        assert!(t.add(7, 73, any).is_ok(), "an ended key may be added again");
    }

    // Defect caught: an add past the bound taken, or a freed slot not given
    // to the next add.
    #[test]
    fn the_bound_refuses_the_next_and_an_end_makes_room()
    {
        let mut t = table();
        for key in 1..=MAX_SESSION_ENDPOINTS as u64
        {
            let joining = t.add(key, key, any).unwrap();
            t.join(joining);
        }
        assert_eq!(
            t.add(u64::MAX, 0, any),
            Err((0, Refusal::Full)),
            "a slot past MAX_SESSION_ENDPOINTS"
        );
        let (slot, _) = t.end(5).unwrap();
        let joining = t.add(u64::MAX, 0, any).unwrap();
        assert_eq!(joining.slot(), slot);
        assert_eq!(set_of(slot), usize::from(slot) / ENDPOINTS_PER_SET);
        let last = u16::try_from(MAX_SESSION_ENDPOINTS - 1).unwrap();
        assert!(set_of(last) < MAX_ENDPOINT_SETS);
    }

    // Defect caught: a replaced wait set that joins another slot's receive side
    // under a member's index, or leaves one out.
    #[test]
    fn a_slot_is_found_again_from_its_set_and_index()
    {
        for slot in 0..u16::try_from(MAX_SESSION_ENDPOINTS).unwrap()
        {
            assert_eq!(slot_at(set_of(slot), index_in_set(slot)), Some(slot));
        }
        assert_eq!(slot_at(MAX_ENDPOINT_SETS, 0), None);
        assert_eq!(slot_at(0, ENDPOINTS_PER_SET), None);
    }

    // Defect caught: a tag that collides with the service endpoint's zero.
    #[test]
    fn no_slot_tags_the_service_endpoint()
    {
        for slot in 0..u16::try_from(MAX_SESSION_ENDPOINTS).unwrap()
        {
            assert_ne!(tag_of(slot), 0);
        }
    }
}
