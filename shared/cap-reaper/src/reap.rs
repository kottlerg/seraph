// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/cap-reaper/src/reap.rs

//! The end of a few capabilities, carried on over several turns ([`Reap`]).

use syscall_abi::SyscallError;

/// How one capability of a [`Reap`] goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End
{
    /// Delete it: what a client derived from its own copy is the client's.
    Delete,
    /// Revoke everything derived from it, then delete it.
    Revoke,
    /// Revoke everything derived from it, and keep it for the server's next
    /// use, which waits until this end is finished.
    Descendants,
}

/// Up to `N` capabilities that end together, in their order, and what they
/// were of (`what`), which the reaper's thread hands to the server's `finish`
/// when the last has ended ([`Reaper::start`]).
///
/// [`Reaper::start`]: crate::Reaper::start
#[derive(Debug, PartialEq, Eq)]
pub struct Reap<D, const N: usize>
{
    what: D,
    /// Each capability and how it goes; an entry of slot 0 names none.
    caps: [(u64, End); N],
    /// The first of `caps` still to go.
    at: u16,
    /// Whether a call failed, `Interrupted` aside.
    failed: bool,
}

/// A call an end made failed for another reason than its bound: what was
/// derived from the capability may be left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Incomplete;

impl<D, const N: usize> Reap<D, N>
{
    /// The end of `caps` in their order, an entry of slot 0 naming none.
    #[must_use]
    pub const fn new(what: D, caps: [(u64, End); N]) -> Self
    {
        const { assert!(N <= u16::MAX as usize) };
        Self {
            what,
            caps,
            at: 0,
            failed: false,
        }
    }

    /// Carry the end on with `revoke` and `delete` until every capability has
    /// ended, `Ok` with what they were of and whether every call succeeded, or
    /// until a call returns `Interrupted` with its work unfinished, `Err` with
    /// the rest, for a later turn. Any other error ends its capability, since
    /// the slot names nothing the server still holds.
    pub(crate) fn turn(
        mut self,
        revoke: &mut impl FnMut(u64) -> Result<(), i64>,
        delete: &mut impl FnMut(u64) -> Result<(), i64>,
    ) -> Result<(D, Result<(), Incomplete>), Self>
    {
        while let Some(&(cap, end)) = self.caps.get(usize::from(self.at))
        {
            if cap != 0
                && ((end != End::Delete && self.cut_short(revoke(cap)))
                    || (end != End::Descendants && self.cut_short(delete(cap))))
            {
                return Err(self);
            }
            self.at = self.at.saturating_add(1);
        }
        let result = if self.failed { Err(Incomplete) } else { Ok(()) };
        Ok((self.what, result))
    }

    /// Whether the call that returned `done` left work for a later turn; any
    /// other error is noted.
    fn cut_short(&mut self, done: Result<(), i64>) -> bool
    {
        if done == Err(SyscallError::Interrupted as i64)
        {
            return true;
        }
        self.failed |= done.is_err();
        false
    }
}

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;

    /// A kernel whose revokes each cover `batch` of a slot's descendants.
    pub(crate) struct Trees
    {
        /// `(slot, descendants)` of each live slot.
        pub(crate) slots: Vec<(u64, u32)>,
        pub(crate) batch: u32,
        pub(crate) log: Vec<(&'static str, u64)>,
    }

    impl Trees
    {
        pub(crate) fn new(batch: u32, slots: &[(u64, u32)]) -> Self
        {
            Self {
                slots: slots.to_vec(),
                batch,
                log: Vec::new(),
            }
        }

        pub(crate) fn revoke(&mut self, slot: u64) -> Result<(), i64>
        {
            self.log.push(("revoke", slot));
            let (_, left) = self.slots.iter_mut().find(|(s, _)| *s == slot).unwrap();
            *left = left.saturating_sub(self.batch);
            if *left == 0
            {
                Ok(())
            }
            else
            {
                Err(SyscallError::Interrupted as i64)
            }
        }

        pub(crate) fn delete(&mut self, slot: u64)
        {
            self.log.push(("delete", slot));
            self.slots.retain(|(s, _)| *s != slot);
        }

        /// One turn of `end` on this kernel.
        pub(crate) fn turn<D, const N: usize>(&mut self, end: Reap<D, N>) -> Result<D, Reap<D, N>>
        {
            let trees = std::cell::RefCell::new(self);
            end.turn(&mut |s| trees.borrow_mut().revoke(s), &mut |s| {
                trees.borrow_mut().delete(s);
                Ok(())
            })
            .map(|(what, result)| {
                assert_eq!(result, Ok(()));
                what
            })
        }
    }

    // Defect caught: an interrupted end begun again from its first capability,
    // a capability deleted while its descendants stand, a client's own copies
    // of a capability it lent revoked, or a call made on slot 0.
    #[test]
    fn an_end_goes_on_where_it_stopped_and_revokes_what_it_must()
    {
        let mut trees = Trees::new(10, &[(1, 5), (2, 15), (3, 0)]);
        let end = Reap::new(
            7,
            [
                (1, End::Delete),
                (0, End::Revoke),
                (2, End::Revoke),
                (3, End::Revoke),
            ],
        );
        let rest = trees.turn(end).unwrap_err();
        assert_eq!(trees.turn(rest), Ok(7));
        assert_eq!(
            trees.log,
            [
                ("delete", 1),
                ("revoke", 2),
                ("revoke", 2),
                ("delete", 2),
                ("revoke", 3),
                ("delete", 3),
            ]
        );
    }

    // Defect caught: a capability the server keeps deleted with its
    // descendants, or its end finished while descendants are left.
    #[test]
    fn a_kept_capability_loses_every_descendant_and_stays()
    {
        let mut trees = Trees::new(10, &[(1, 15), (2, 0)]);
        let end = Reap::new((), [(1, End::Descendants), (2, End::Revoke)]);
        let rest = trees.turn(end).unwrap_err();
        assert_eq!(trees.slots, [(1, 5), (2, 0)]);
        assert_eq!(trees.turn(rest), Ok(()));
        assert_eq!(trees.slots, [(1, 0)]);
    }

    // Defect caught: an end that stops for good, or never, at a slot that
    // names nothing any more, or one that says it left nothing.
    #[test]
    fn an_error_other_than_interrupted_ends_the_capability_and_is_told()
    {
        let refused = Err(SyscallError::InvalidCapability as i64);
        let mut deleted = Vec::new();
        let end = Reap::new((), [(4, End::Revoke), (5, End::Delete)]);
        let done = end.turn(&mut |_| refused, &mut |slot| {
            deleted.push(slot);
            refused
        });
        assert_eq!(done, Ok(((), Err(Incomplete))));
        assert_eq!(deleted, [4, 5]);
    }

    // Defect caught: a failure forgotten when a later turn succeeds, or a
    // revoke cut short told as one.
    #[test]
    fn a_failed_call_is_told_after_the_turns_that_follow_it()
    {
        let interrupted = Err(SyscallError::Interrupted as i64);
        let mut answers = vec![
            Ok(()),
            interrupted,
            Err(SyscallError::InvalidState as i64),
            interrupted,
        ];
        let end = Reap::new((), [(4, End::Descendants), (5, End::Descendants)]);
        let mut turn =
            |end: Reap<(), 2>| end.turn(&mut |_| answers.pop().unwrap(), &mut |_| Ok(()));
        let rest = turn(end).unwrap_err();
        let rest = turn(rest).unwrap_err();
        assert_eq!(turn(rest), Ok(((), Err(Incomplete))));
    }
}
