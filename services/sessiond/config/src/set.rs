// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/set.rs

//! The rules that span the set of profiles sessiond took
//! (services/sessiond/docs/configuration.md § The set of profiles): each
//! profile a `requires` names is one of the set that starts at boot, and the
//! requirements form no cycle; and the order in which sessiond starts the boot
//! profiles, each after the ones it requires.
//!
//! The rules judge profiles each decoder took alone, and refuse a profile
//! whose requirement another rule refused in turn, until the set holds.
//! Nothing here allocates: the caller hands the slices the judgement is
//! written to.

use crate::profile::{Profile, Start};
use crate::value::tokens;

/// One profile of the set, as the rules read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member<'a>
{
    /// The profile's name.
    pub name: &'a str,
    /// When its sessions start.
    pub start: Start,
    /// Its `requires`, a names list its decoder took.
    requires: &'a str,
}

impl<'a> From<&Profile<'a>> for Member<'a>
{
    fn from(profile: &Profile<'a>) -> Self
    {
        Self {
            name: profile.name,
            start: profile.start,
            requires: profile.requires,
        }
    }
}

impl<'a> Member<'a>
{
    /// The profiles it requires.
    pub fn requires(&self) -> impl Iterator<Item = &'a str>
    {
        tokens(self.requires)
    }
}

/// Why the set refuses a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault<'a>
{
    /// It requires the named profile, which is not one of the set's taken
    /// profiles that start at boot: none of that name, one refused, or one
    /// that starts on an open, which nothing starts before it.
    Requires(&'a str),
    /// Its requirements lead back to it, or to a cycle of others: no order
    /// starts it after every profile it requires.
    Cycle,
}

/// Judge the set `members`, writing the refusal of each member to its entry
/// of `faults` (`None` for a member the set takes) and the indices of the
/// boot members it takes to the front of `order`, in the order sessiond
/// starts them: a member is placed once every member it requires is, the
/// first such by index each time. Returns how many `order` holds; `None`,
/// writing nothing, when `faults` or `order` is shorter than `members`.
///
/// A member is refused with [`Fault::Requires`] when one profile it requires
/// is not a taken boot member, and with [`Fault::Cycle`] when it starts at
/// boot and no order places it; the refusal of one member may refuse those
/// that require it, so the rules are applied again until none refuses more.
pub fn check<'a>(
    members: &[Member<'a>],
    faults: &mut [Option<Fault<'a>>],
    order: &mut [usize],
) -> Option<usize>
{
    let n = members.len();
    if faults.len() < n || order.len() < n
    {
        return None;
    }
    let faults = faults.get_mut(..n)?;
    faults.fill(None);
    loop
    {
        let mut refused = refuse_missing(members, faults);
        let placed = place(members, faults, order);
        let placed_order = order.get(..placed).unwrap_or_default();
        for (index, (member, fault)) in members.iter().zip(faults.iter_mut()).enumerate()
        {
            if fault.is_none() && member.start == Start::Boot && !placed_order.contains(&index)
            {
                *fault = Some(Fault::Cycle);
                refused = true;
            }
        }
        if !refused
        {
            return Some(placed);
        }
    }
}

/// The index of the taken boot member named `name`.
fn taken_boot(members: &[Member<'_>], faults: &[Option<Fault<'_>>], name: &str) -> Option<usize>
{
    members.iter().zip(faults).position(|(member, fault)| {
        member.name == name && fault.is_none() && member.start == Start::Boot
    })
}

/// Refuse each taken member that requires a profile that is no taken boot
/// member, until none does; whether one was refused.
fn refuse_missing<'a>(members: &[Member<'a>], faults: &mut [Option<Fault<'a>>]) -> bool
{
    let mut refused = false;
    loop
    {
        let mut changed = false;
        for (index, member) in members.iter().enumerate()
        {
            if faults.get(index).is_none_or(Option::is_some)
            {
                continue;
            }
            let missing = member
                .requires()
                .find(|required| taken_boot(members, faults, required).is_none());
            if let (Some(required), Some(fault)) = (missing, faults.get_mut(index))
            {
                *fault = Some(Fault::Requires(required));
                changed = true;
            }
        }
        if !changed
        {
            return refused;
        }
        refused = true;
    }
}

/// Write the taken boot members to the front of `order` in start order, each
/// once every member it requires is placed, the first such by index each
/// time; how many it placed. A member in or behind a cycle is never placed.
fn place(members: &[Member<'_>], faults: &[Option<Fault<'_>>], order: &mut [usize]) -> usize
{
    let mut placed = 0usize;
    loop
    {
        let done = order.get(..placed).unwrap_or_default();
        let next = members.iter().enumerate().position(|(index, member)| {
            member.start == Start::Boot
                && faults.get(index).is_some_and(Option::is_none)
                && !done.contains(&index)
                && member.requires().all(|required| {
                    taken_boot(members, faults, required).is_some_and(|at| done.contains(&at))
                })
        });
        let (Some(next), Some(slot)) = (next, order.get_mut(placed))
        else
        {
            return placed;
        };
        *slot = next;
        placed = placed.saturating_add(1);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn member<'a>(name: &'a str, start: Start, requires: &'a str) -> Member<'a>
    {
        Member {
            name,
            start,
            requires,
        }
    }

    fn judge<'a>(members: &[Member<'a>]) -> (Vec<Option<Fault<'a>>>, Vec<&'a str>)
    {
        let mut faults = vec![None; members.len()];
        let mut order = vec![0; members.len()];
        let placed = check(members, &mut faults, &mut order).unwrap();
        let names = order[..placed].iter().map(|&i| members[i].name).collect();
        (faults, names)
    }

    // Defect caught: a boot profile started before one it requires, so its
    // leader runs before the session it needs exists.
    #[test]
    fn boot_profiles_start_after_the_ones_they_require()
    {
        let set = [
            member("app", Start::Boot, "logs store"),
            member("console", Start::Open, "store"),
            member("logs", Start::Boot, "store"),
            member("store", Start::Boot, ""),
        ];
        let (faults, order) = judge(&set);
        assert_eq!(faults, [None; 4]);
        assert_eq!(order, ["store", "logs", "app"]);
    }

    // Defect caught: a requirement on a profile the set lacks, or on one
    // that starts on an open, taken, so the profile waits for a session
    // nothing starts; or the refusal not passed on to the profiles that
    // require the refused one.
    #[test]
    fn a_profile_requiring_no_taken_boot_profile_is_refused_and_so_are_its_dependants()
    {
        let set = [
            member("a", Start::Boot, "gone"),
            member("b", Start::Boot, "a"),
            member("c", Start::Open, "b"),
            member("d", Start::Boot, "e"),
            member("e", Start::Open, ""),
            member("f", Start::Boot, ""),
        ];
        let (faults, order) = judge(&set);
        assert_eq!(
            faults,
            [
                Some(Fault::Requires("gone")),
                Some(Fault::Requires("a")),
                Some(Fault::Requires("b")),
                Some(Fault::Requires("e")),
                None,
                None,
            ]
        );
        assert_eq!(order, ["f"]);
    }

    // Defect caught: a requires cycle taken, so start order never reaches
    // its members, or a member behind a cycle started before it.
    #[test]
    fn a_cycle_is_refused_with_every_profile_behind_it()
    {
        let set = [
            member("a", Start::Boot, "b"),
            member("b", Start::Boot, "a"),
            member("c", Start::Boot, "a"),
            member("d", Start::Open, "c"),
            member("e", Start::Boot, ""),
        ];
        let (faults, order) = judge(&set);
        assert_eq!(faults[..3], [Some(Fault::Cycle); 3]);
        assert_eq!(faults[3], Some(Fault::Requires("c")));
        assert_eq!(faults[4], None);
        assert_eq!(order, ["e"]);
    }

    #[test]
    fn slices_shorter_than_the_set_are_refused()
    {
        let set = [member("a", Start::Boot, "")];
        assert_eq!(check(&set, &mut [], &mut [0]), None);
        assert_eq!(check(&set, &mut [None], &mut []), None);
        assert_eq!(check(&[], &mut [], &mut []), Some(0));
    }

    #[test]
    fn a_member_reads_the_requires_its_profile_decoded()
    {
        let profile = crate::profile::decode(
            b"web",
            b"leader = program /a\nstart = boot\npreset = server\nrequires = db logs\n",
        )
        .unwrap();
        let member = Member::from(&profile);
        assert_eq!(member.name, "web");
        assert_eq!(member.start, Start::Boot);
        assert_eq!(member.requires().collect::<Vec<_>>(), ["db", "logs"]);
    }
}
