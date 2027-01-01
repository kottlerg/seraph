// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/wait_set.rs

//! One wait set of receive sides another process made and can revoke
//! ([`WaitSet`]), apart from the syscalls that make it and change its members:
//! vfsd's, of the sessions' endpoints
//! (`services/vfsd/docs/namespace-composition.md` § Session endpoints), and a
//! filesystem driver's, of the endpoints vfsd adds
//! (`services/fs/docs/fs-driver-protocol.md` § Label 26).
//!
//! The kernel takes a member out of a wait set by a live cap on it, and the
//! receive side the server holds derives from a cap the endpoint's maker keeps,
//! which can revoke it. The endpoint then stays in the set with no cap of the
//! server's to take it out by, holds a place there, and is reported for as long
//! as a call is queued on it. Such a set is *stray*. It is replaced whole
//! ([`WaitSet::renew`]): each receive side that is still live moves to the new
//! one, and the old set's end lets the rest go.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module imports the
// prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

/// The most members one [`WaitSet`] counts: they are the bits of one word.
pub const MAX_MEMBERS: usize = u64::BITS as usize;

/// One wait set: its cap, what gives its memory back (`G`), and which receive
/// sides are in it. A member is named by its index in the set, below
/// [`MAX_MEMBERS`].
#[derive(Debug)]
pub struct WaitSet<G>
{
    made: Option<(u64, G)>,
    members: u64,
    stray: bool,
}

impl<G> Default for WaitSet<G>
{
    fn default() -> Self
    {
        Self {
            made: None,
            members: 0,
            stray: false,
        }
    }
}

/// The bit of the member at `index`; none for an index past the set.
fn bit(index: usize) -> u64
{
    u32::try_from(index)
        .ok()
        .and_then(|index| 1u64.checked_shl(index))
        .unwrap_or(0)
}

impl<G> WaitSet<G>
{
    /// The set's cap; `None` until it is made.
    #[must_use]
    pub fn cap(&self) -> Option<u64>
    {
        self.made.as_ref().map(|&(cap, _)| cap)
    }

    /// Whether the set holds, or may hold, a member no cap takes out.
    #[must_use]
    pub const fn is_stray(&self) -> bool
    {
        self.stray
    }

    /// The set was made: `cap`, whose memory `grant` gives back.
    pub fn make(&mut self, cap: u64, grant: G)
    {
        *self = Self {
            made: Some((cap, grant)),
            members: 0,
            stray: false,
        };
    }

    /// Forget the set, which nothing joined: its cap and grant, for the
    /// caller to end.
    pub fn unmake(&mut self) -> Option<(u64, G)>
    {
        core::mem::take(self).made
    }

    /// The receive side at `index` was added to the set.
    pub fn joined(&mut self, index: usize)
    {
        self.members |= bit(index);
    }

    /// The receive side at `index` leaves the set, taken out by `remove`, which
    /// gets the set's cap and says whether it was. One that is no member is not
    /// taken out. One `remove` could not take out leaves the set stray.
    pub fn leave(&mut self, index: usize, remove: impl FnOnce(u64) -> bool)
    {
        let member = self.members & bit(index) != 0;
        self.members &= !bit(index);
        if member && !self.cap().is_some_and(remove)
        {
            self.stray = true;
        }
    }

    /// A member's receive side was found to name nothing.
    pub const fn mark_stray(&mut self)
    {
        self.stray = true;
    }

    /// Replace the set with `cap`, whose memory `grant` gives back. `carry`
    /// takes the receive side of each member out of the old set and puts it in
    /// the new one, given the old set's cap and the member's index; one it
    /// fails for is a member no more. `end` then deletes the old set.
    ///
    /// An endpoint is in one set at a time, and the delete does not say when
    /// the old set lets its members go: a wait on it under way holds it past
    /// the delete. So each member is taken out before. Returns the old set's
    /// grant.
    pub fn renew(
        &mut self,
        cap: u64,
        grant: G,
        mut carry: impl FnMut(u64, usize) -> bool,
        end: impl FnOnce(u64),
    ) -> Option<G>
    {
        let (old, old_grant) = self.made.replace((cap, grant))?;
        for index in 0..MAX_MEMBERS
        {
            if self.members & bit(index) != 0 && !carry(old, index)
            {
                self.members &= !bit(index);
            }
        }
        end(old);
        self.stray = false;
        Some(old_grant)
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn made() -> WaitSet<&'static str>
    {
        let mut set = WaitSet::default();
        set.make(10, "first");
        set
    }

    #[test]
    fn a_member_taken_out_leaves_the_set_sound()
    {
        let mut set = made();
        set.joined(3);
        set.leave(3, |cap| {
            assert_eq!(cap, 10);
            true
        });
        assert!(!set.is_stray());
    }

    // Defect caught: a member whose receive side was revoked before its end left in
    // the set, holding a place there and reported to the set's thread for as long
    // as a call is queued on it.
    #[test]
    fn a_member_no_cap_takes_out_makes_the_set_stray_until_it_is_renewed()
    {
        let mut set = made();
        set.joined(0);
        set.joined(63);
        set.leave(63, |_| false);
        assert!(set.is_stray());

        let mut carried = Vec::new();
        let old = set.renew(
            20,
            "second",
            |_, index| {
                carried.push(index);
                true
            },
            |_| {},
        );
        assert_eq!(old, Some("first"));
        assert_eq!(carried, [0], "the ended member's place is free");
        assert_eq!(set.cap(), Some(20));
        assert!(!set.is_stray());
    }

    // Defect caught: the old set deleted before its members are taken out of it.
    // A wait under way keeps the set past its delete, so the new set refuses
    // each of them, and every endpoint of the set is served no more.
    #[test]
    fn a_member_leaves_the_old_set_before_the_set_is_deleted()
    {
        let mut set = made();
        set.joined(4);
        set.joined(5);
        set.mark_stray();
        let ended = core::cell::Cell::new(None);
        let mut carried = Vec::new();
        let _ = set.renew(
            20,
            "second",
            |old, index| {
                assert_eq!(ended.get(), None, "the old set is there to leave");
                carried.push((old, index));
                true
            },
            |old| ended.set(Some(old)),
        );
        assert_eq!(carried, [(10, 4), (10, 5)]);
        assert_eq!(ended.get(), Some(10));
    }

    // Defect caught: an endpoint whose receive side is gone counted a member of
    // the new set, so its end finds the set stray again.
    #[test]
    fn a_member_the_new_set_refuses_is_a_member_no_more()
    {
        let mut set = made();
        set.joined(1);
        set.joined(2);
        set.mark_stray();
        assert!(set.is_stray());
        let _ = set.renew(20, "second", |_, index| index == 2, |_| {});
        set.leave(1, |_| panic!("no member is taken out"));
        assert!(!set.is_stray());
        set.leave(2, |_| true);
        assert!(!set.is_stray());
    }

    // Defect caught: an index past the set taken for the member its bit wraps
    // round to.
    #[test]
    fn an_index_past_the_set_names_no_member()
    {
        let mut set = made();
        set.joined(0);
        set.leave(64, |_| panic!("no member"));
        set.joined(64);
        let mut carried = Vec::new();
        let _ = set.renew(
            20,
            "second",
            |_, index| {
                carried.push(index);
                true
            },
            |_| {},
        );
        assert_eq!(carried, [0]);
    }

    #[test]
    fn a_set_nothing_joined_is_given_back()
    {
        let mut set = made();
        assert_eq!(set.unmake(), Some((10, "first")));
        assert_eq!(set.cap(), None);
        assert_eq!(set.unmake(), None);
    }
}
