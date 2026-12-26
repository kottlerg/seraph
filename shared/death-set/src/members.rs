// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/death-set/src/members.rs

//! The account of the members of [`crate::DeathSet`]'s main wait set other than
//! its queues, and the move of every member into a set that replaces it: pure,
//! the two syscalls a move makes given to it, so both are host-tested here.
//!
//! A member the service adds can be a source it holds by a capability another
//! process can revoke, or can take into a wait set of its own while it is in
//! neither of the two a move works on. The kernel names a member by a live
//! capability alone, so such a source cannot be taken out of the set: the
//! account then counts the set as holding a stray, which only a replacement of
//! the set drops, and a move leaves such a source behind, for the service to
//! be told of ([`Members::take_lost`]).

use death_queues::queues::FIRST_WAIT_SET_MEMBERS;

/// The members of the first main wait set of a set with room for `members`
/// members of the caller's beside its service endpoint, and for at least one
/// queue: those `members + 2` rounded up to a power of two, as every
/// replacement doubles them, and at least `FIRST_WAIT_SET_MEMBERS`. Returns
/// the members the set reserves room for other than the queues
/// (`members + 1`) and the wait set's member count, or `None` when either
/// overflows a `u32`.
pub(crate) fn first_wait_set(members: u32) -> Option<(u32, u32)>
{
    let reserved = members.checked_add(1)?;
    let size = reserved.checked_add(1)?.checked_next_power_of_two()?;
    Some((reserved, FIRST_WAIT_SET_MEMBERS.max(size)))
}

/// How a member stands in the main wait set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing
{
    /// In the set for the set's life (the service endpoint): a move that
    /// cannot carry it fails.
    Fixed,
    /// Added by the service: a move leaves it behind when it cannot carry it.
    Added,
    /// Left behind by a move, and not yet told of.
    Lost,
    /// Left behind by a move, and told of.
    Told,
}

/// One member other than the queues.
#[derive(Clone, Copy, Debug)]
struct Member
{
    cap: u64,
    badge: u64,
    standing: Standing,
}

/// One of the two wait sets a move works on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side
{
    /// The set that is replaced.
    Old,
    /// The set that replaces it.
    New,
}

/// The syscalls a move makes.
pub(crate) trait WaitSets
{
    /// Take the source `cap` out of the set `side` (`SYS_WAIT_SET_REMOVE`).
    fn remove(&mut self, side: Side, cap: u64) -> Result<(), i64>;
    /// Add the source `cap` to the set `side` under `badge`
    /// (`SYS_WAIT_SET_ADD`).
    fn add(&mut self, side: Side, cap: u64, badge: u64) -> Result<(), i64>;
}

/// The members of the main wait set other than the queues, each with its
/// badge, and whether the set holds a stray.
pub(crate) struct Members
{
    list: Vec<Member>,
    /// The members the main wait set has room for beside the queues.
    room: usize,
    /// Whether the set may hold a source no capability of the service names
    /// any more.
    stray: bool,
}

impl Members
{
    /// An empty account with room for `room` members, reserved here; `None`
    /// when the heap cannot hold it.
    pub(crate) fn with_room(room: u32) -> Option<Self>
    {
        let room = usize::try_from(room).ok()?;
        let mut list = Vec::new();
        list.try_reserve_exact(room).ok()?;
        Some(Self {
            list,
            room,
            stray: false,
        })
    }

    /// Whether another member fits.
    pub(crate) fn has_room(&self) -> bool
    {
        self.list.len() < self.room
    }

    /// Whether the set may hold a stray.
    pub(crate) fn has_stray(&self) -> bool
    {
        self.stray
    }

    /// Enter `cap`, which the set holds under `badge`, as a member that stands
    /// so. The caller has seen [`Self::has_room`], so the push does not
    /// allocate.
    pub(crate) fn enter(&mut self, cap: u64, badge: u64, standing: Standing)
    {
        self.list.push(Member {
            cap,
            badge,
            standing,
        });
    }

    /// Take `cap`, a member of the service's, out of the account and out of the
    /// set through `remove`, which is not called for a member a move left behind.
    /// A refused removal leaves a stray. `None` when `cap` is no such member.
    pub(crate) fn take(
        &mut self,
        cap: u64,
        remove: impl FnOnce(u64) -> Result<(), i64>,
    ) -> Option<()>
    {
        let index = self
            .list
            .iter()
            .position(|m| m.cap == cap && m.standing != Standing::Fixed)?;
        let member = self.list.remove(index);
        if member.standing == Standing::Added && remove(cap).is_err()
        {
            self.stray = true;
        }
        Some(())
    }

    /// The badge of a member a move left behind, each told once.
    pub(crate) fn take_lost(&mut self) -> Option<u64>
    {
        let member = self
            .list
            .iter_mut()
            .find(|m| m.standing == Standing::Lost)?;
        member.standing = Standing::Told;
        Some(member.badge)
    }

    /// Move the members, then the queues `queues` under `badge`, from the old
    /// set into the new one, which takes the old one's place when this
    /// succeeds: the caller then deletes the old set, and with it every
    /// stray. A source is a member of one wait set at a time. The kernel
    /// queues a source that is already ready when it is added, so a pending
    /// caller or death post is not lost in the move.
    ///
    /// A member of the service's that cannot be taken out of the old set or
    /// added to the new one is left behind ([`Self::take_lost`]).
    ///
    /// # Errors
    /// The error of a fixed member's or a queue's move. Every member that
    /// can be is back in the old set, the caller deletes the new one, and one
    /// of the service's that could not be put back is left behind.
    pub(crate) fn move_all(
        &mut self,
        queues: &[u64],
        badge: u64,
        sets: &mut impl WaitSets,
    ) -> Result<(), i64>
    {
        let mut failed = None;
        let mut reached = self.list.len();
        for (index, member) in self.list.iter_mut().enumerate()
        {
            match member.standing
            {
                Standing::Lost | Standing::Told => (),
                Standing::Added =>
                {
                    if sets.remove(Side::Old, member.cap).is_err()
                    {
                        // In the old set still: a stray there, until the set
                        // is deleted.
                        self.stray = true;
                        member.standing = Standing::Lost;
                    }
                    else if sets.add(Side::New, member.cap, member.badge).is_err()
                    {
                        member.standing = Standing::Lost;
                    }
                }
                Standing::Fixed =>
                {
                    if let Err(e) = carry(sets, member.cap, member.badge)
                    {
                        failed = Some(e);
                        reached = index;
                        break;
                    }
                }
            }
        }
        let mut carried = 0usize;
        if failed.is_none()
        {
            for &queue in queues
            {
                if let Err(e) = carry(sets, queue, badge)
                {
                    failed = Some(e);
                    break;
                }
                // Counts entries of `queues`, so it cannot saturate.
                carried = carried.saturating_add(1);
            }
        }
        let Some(error) = failed
        else
        {
            self.stray = false;
            return Ok(());
        };
        for member in self.list.iter_mut().take(reached)
        {
            if matches!(member.standing, Standing::Fixed | Standing::Added)
                && put_back(sets, member.cap, member.badge).is_err()
                && member.standing == Standing::Added
            {
                member.standing = Standing::Lost;
            }
        }
        for &queue in queues.iter().take(carried)
        {
            let _ = put_back(sets, queue, badge);
        }
        Err(error)
    }
}

/// Move `cap` from the old set into the new one under `badge`; on a failure it is
/// back in the old one.
fn carry(sets: &mut impl WaitSets, cap: u64, badge: u64) -> Result<(), i64>
{
    sets.remove(Side::Old, cap)?;
    sets.add(Side::New, cap, badge).inspect_err(|_| {
        let _ = sets.add(Side::Old, cap, badge);
    })
}

/// Move `cap` from the new set back into the old one under `badge`.
fn put_back(sets: &mut impl WaitSets, cap: u64, badge: u64) -> Result<(), i64>
{
    let _ = sets.remove(Side::New, cap);
    sets.add(Side::Old, cap, badge)
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn the_set_rounds_the_endpoint_members_and_a_queue_up_to_a_power_of_two()
    {
        assert_eq!(first_wait_set(0), Some((1, FIRST_WAIT_SET_MEMBERS.max(2))));
        assert_eq!(first_wait_set(1), Some((2, 4)));
        assert_eq!(first_wait_set(3), Some((4, 8)));
    }

    #[test]
    fn a_count_whose_power_of_two_overflows_is_refused()
    {
        // 2^31 - 2 members need 2^31 entries; one more needs 2^32.
        assert_eq!(
            first_wait_set((1 << 31) - 2),
            Some(((1 << 31) - 1, 1 << 31))
        );
        assert_eq!(first_wait_set((1 << 31) - 1), None);
        assert_eq!(first_wait_set(u32::MAX - 1), None);
        assert_eq!(first_wait_set(u32::MAX), None);
    }

    /// The badge of the queues.
    const DEATH: u64 = 1;
    /// The service endpoint and its badge.
    const SERVICE: (u64, u64) = (10, 0);
    /// The members of the service's, and their badges.
    const ADDED: [(u64, u64); 2] = [(20, 3), (21, 4)];
    /// The queues.
    const QUEUES: [u64; 2] = [30, 31];
    /// The error a scripted failure returns.
    const REFUSED: i64 = -9;

    /// What another process has done to a source.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fate
    {
        /// Nothing.
        Whole,
        /// Revoked the service's capability on it: no call names it.
        Revoked,
        /// Takes it into a wait set of its own once it is in neither set.
        Seized,
    }

    /// The kernel's two sets: which sources each holds, and what the calls on
    /// each source return.
    struct Kernel
    {
        old: Vec<(u64, u64)>,
        new: Vec<(u64, u64)>,
        fates: Vec<(u64, Fate)>,
        /// The source whose add to the new set is refused.
        refused: Option<u64>,
    }

    impl Kernel
    {
        /// Every source in the old set, the added ones with `fates`.
        fn with(fates: [Fate; 2], refused: Option<u64>) -> Self
        {
            let mut old = vec![SERVICE];
            old.extend(ADDED);
            old.extend(QUEUES.map(|q| (q, DEATH)));
            Self {
                old,
                new: Vec::new(),
                fates: ADDED.iter().map(|&(cap, _)| cap).zip(fates).collect(),
                refused,
            }
        }

        fn fate(&self, cap: u64) -> Fate
        {
            self.fates
                .iter()
                .find(|&&(source, _)| source == cap)
                .map_or(Fate::Whole, |&(_, fate)| fate)
        }

        /// Whether either set holds `cap`.
        fn holds(&self, cap: u64) -> bool
        {
            self.old.iter().chain(&self.new).any(|&(c, _)| c == cap)
        }
    }

    impl WaitSets for Kernel
    {
        fn remove(&mut self, side: Side, cap: u64) -> Result<(), i64>
        {
            if self.fate(cap) == Fate::Revoked
            {
                return Err(REFUSED);
            }
            let set = if side == Side::Old
            {
                &mut self.old
            }
            else
            {
                &mut self.new
            };
            let index = set.iter().position(|&(c, _)| c == cap).ok_or(REFUSED)?;
            set.remove(index);
            Ok(())
        }

        fn add(&mut self, side: Side, cap: u64, badge: u64) -> Result<(), i64>
        {
            if self.fate(cap) != Fate::Whole
                || self.holds(cap)
                || (side == Side::New && self.refused == Some(cap))
            {
                return Err(REFUSED);
            }
            if side == Side::Old
            {
                self.old.push((cap, badge));
            }
            else
            {
                self.new.push((cap, badge));
            }
            Ok(())
        }
    }

    /// An account of the service endpoint and [`ADDED`].
    fn account() -> Members
    {
        let mut members = Members::with_room(3).expect("room");
        members.enter(SERVICE.0, SERVICE.1, Standing::Fixed);
        for (cap, badge) in ADDED
        {
            assert!(members.has_room());
            members.enter(cap, badge, Standing::Added);
        }
        assert!(!members.has_room());
        members
    }

    /// The badges `take_lost` gives until it gives none.
    fn lost(members: &mut Members) -> Vec<u64>
    {
        core::iter::from_fn(|| members.take_lost()).collect()
    }

    /// `set` in order of its sources.
    fn sorted(set: &[(u64, u64)]) -> Vec<(u64, u64)>
    {
        let mut set = set.to_vec();
        set.sort_unstable();
        set
    }

    const FATES: [Fate; 3] = [Fate::Whole, Fate::Revoked, Fate::Seized];

    #[test]
    fn a_move_carries_every_source_but_those_taken_from_the_service()
    {
        for first in FATES
        {
            for second in FATES
            {
                let mut members = account();
                let mut kernel = Kernel::with([first, second], None);
                assert_eq!(members.move_all(&QUEUES, DEATH, &mut kernel), Ok(()));
                let gone: Vec<u64> = ADDED
                    .iter()
                    .zip([first, second])
                    .filter(|&(_, fate)| fate != Fate::Whole)
                    .map(|(&(_, badge), _)| badge)
                    .collect();
                let mut kept = vec![SERVICE];
                kept.extend(ADDED.iter().filter(|(_, badge)| !gone.contains(badge)));
                kept.extend(QUEUES.map(|q| (q, DEATH)));
                assert_eq!(sorted(&kernel.new), sorted(&kept), "{first:?} {second:?}");
                // The old set holds revoked sources alone, and is deleted.
                assert!(
                    kernel
                        .old
                        .iter()
                        .all(|&(cap, _)| kernel.fate(cap) == Fate::Revoked)
                );
                assert!(!members.has_stray());
                assert_eq!(lost(&mut members), gone, "each told once");
                // A second move touches no source left behind.
                let mut again = Kernel {
                    old: core::mem::take(&mut kernel.new),
                    ..kernel
                };
                assert_eq!(members.move_all(&QUEUES, DEATH, &mut again), Ok(()));
                assert_eq!(sorted(&again.new), sorted(&kept));
                assert_eq!(lost(&mut members), []);
            }
        }
    }

    #[test]
    fn a_move_that_a_source_of_the_sets_own_fails_puts_every_member_back()
    {
        for refused in [SERVICE.0, QUEUES[0], QUEUES[1]]
        {
            for first in FATES
            {
                for second in FATES
                {
                    let mut members = account();
                    let mut kernel = Kernel::with([first, second], Some(refused));
                    let before = sorted(&kernel.old);
                    assert_eq!(members.move_all(&QUEUES, DEATH, &mut kernel), Err(REFUSED));
                    assert_eq!(kernel.new, []);
                    // The service endpoint is the first member: its failure
                    // reaches no other.
                    let tried = refused != SERVICE.0;
                    let absent: Vec<u64> = ADDED
                        .iter()
                        .zip([first, second])
                        .filter(|&(_, fate)| tried && fate == Fate::Seized)
                        .map(|(&(cap, _), _)| cap)
                        .collect();
                    let expected: Vec<(u64, u64)> = before
                        .iter()
                        .copied()
                        .filter(|(cap, _)| !absent.contains(cap))
                        .collect();
                    assert_eq!(sorted(&kernel.old), expected);
                    // A revoked source is a stray in the old set, which stays.
                    let revoked = [first, second].contains(&Fate::Revoked);
                    assert_eq!(members.has_stray(), tried && revoked);
                    let gone: Vec<u64> = ADDED
                        .iter()
                        .zip([first, second])
                        .filter(|&(_, fate)| tried && fate != Fate::Whole)
                        .map(|(&(_, badge), _)| badge)
                        .collect();
                    assert_eq!(lost(&mut members), gone);
                }
            }
        }
    }

    #[test]
    fn a_member_no_call_names_leaves_a_stray_a_move_drops()
    {
        let mut members = account();
        let mut kernel = Kernel::with([Fate::Revoked, Fate::Whole], None);
        let (revoked, _) = ADDED[0];
        assert_eq!(
            members.take(revoked, |cap| kernel.remove(Side::Old, cap)),
            Some(())
        );
        assert!(members.has_stray());
        assert!(members.has_room());
        assert_eq!(members.move_all(&QUEUES, DEATH, &mut kernel), Ok(()));
        assert!(!members.has_stray());
        assert!(!kernel.new.iter().any(|&(cap, _)| cap == revoked));
        assert_eq!(lost(&mut members), [], "the service took it out itself");
    }

    #[test]
    fn a_member_taken_out_leaves_no_stray()
    {
        let mut members = account();
        let mut kernel = Kernel::with([Fate::Whole; 2], None);
        let (cap, _) = ADDED[1];
        assert_eq!(members.take(cap, |c| kernel.remove(Side::Old, c)), Some(()));
        assert!(!members.has_stray());
        assert!(!kernel.holds(cap));
        assert_eq!(members.take(cap, |_| Ok(())), None);
        assert_eq!(
            members.take(SERVICE.0, |_| Ok(())),
            None,
            "the set's own member stays"
        );
    }

    #[test]
    fn a_member_left_behind_is_taken_out_with_no_call()
    {
        let mut members = account();
        let mut kernel = Kernel::with([Fate::Revoked, Fate::Whole], None);
        assert_eq!(members.move_all(&QUEUES, DEATH, &mut kernel), Ok(()));
        let (revoked, _) = ADDED[0];
        assert_eq!(
            members.take(revoked, |_| panic!("no call names it")),
            Some(())
        );
        assert!(!members.has_stray());
    }
}
