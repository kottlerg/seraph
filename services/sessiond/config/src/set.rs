// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/set.rs

//! The rules that span the set of profiles sessiond took
//! (services/sessiond/docs/configuration.md § The set of profiles): each
//! profile a `requires` names is one of the set that starts at boot, and the
//! requirements form no cycle; each endpoint a `uses` names is declared by a
//! taken profile, with every right the entry asks, to a client its owner,
//! image policy or the server's own `clients` list admits; and the order in
//! which sessiond starts the boot profiles, each after the ones it requires.
//!
//! The rules judge profiles each decoder took alone, and refuse a profile
//! whose requirement another rule refused in turn, until the set holds.
//! Nothing here allocates: the caller hands the slices the judgement is
//! written to.

use crate::endpoints::{Used, declared_entries, used_entries};
use crate::policy::Policy;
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
    /// Its owner's identifier, compared byte for byte.
    owner: &'a [u8],
    /// Its `endpoints`, a list its decoder took, or empty.
    endpoints: &'a str,
    /// Its `uses`, a list its decoder took, or empty.
    uses: &'a str,
    /// Its `clients`, a names list its decoder took, or empty.
    clients: &'a str,
}

impl<'a> Member<'a>
{
    /// The member of `profile`, whose owner's identifier is `owner`.
    #[must_use]
    pub fn new(profile: &Profile<'a>, owner: &'a [u8]) -> Self
    {
        Self {
            name: profile.name,
            start: profile.start,
            requires: profile.requires,
            owner,
            endpoints: profile.endpoints,
            uses: profile.uses,
            clients: profile.clients,
        }
    }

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
    /// It uses the named endpoint (`<profile>:<endpoint>`), which no taken
    /// profile declares with every right the entry asks, or whose server
    /// neither shares its owner, nor admits it in image policy, nor names it
    /// in its own `clients`.
    Uses(&'a str),
}

/// Judge the set `members`, writing the refusal of each member to its entry
/// of `faults` (`None` for a member the set takes) and the indices of the
/// boot members it takes to the front of `order`, in the order sessiond
/// starts them: a member is placed once every member it requires is, the
/// first such by index each time. Returns how many `order` holds; `None`,
/// writing nothing, when `faults` or `order` is shorter than `members`.
///
/// A member is refused with [`Fault::Requires`] when one profile it requires
/// is not a taken boot member, with [`Fault::Uses`] when one endpoint it
/// uses is not served to it ([`serves`]), and with [`Fault::Cycle`] when it
/// starts at boot and no order places it; the refusal of one member may refuse
/// those that require it or use its endpoints, so the rules are applied again
/// until none refuses more.
pub fn check<'a>(
    members: &[Member<'a>],
    policy: &Policy<'_>,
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
        // A refusal of either rule can refuse more by the other: both are
        // applied until neither does, before any member is judged a cycle.
        let mut refused = false;
        while refuse_missing(members, faults) | refuse_unserved(members, policy, faults)
        {
            refused = true;
        }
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

/// Whether the taken member `server` serves `client` the endpoint `used`
/// names: `server` is the profile `used` names, declares the endpoint with
/// every right `used` asks, and admits `client`: it is of `client`'s owner,
/// `policy` admits `client` to it ([`Policy::admits`]), or its own `clients`
/// names `client`.
#[must_use]
pub fn serves(
    server: &Member<'_>,
    client: &Member<'_>,
    used: &Used<'_>,
    policy: &Policy<'_>,
) -> bool
{
    server.name == used.profile
        && declared_entries(server.endpoints).any(|declared| {
            declared.endpoint == used.endpoint && declared.rights & used.rights == used.rights
        })
        && (server.owner == client.owner
            || policy.admits(server.name, client.name)
            || tokens(server.clients).any(|name| name == client.name))
}

/// Refuse each taken member one of whose `uses` entries no taken member
/// serves it ([`serves`]), until none is; whether one was refused.
fn refuse_unserved<'a>(
    members: &[Member<'a>],
    policy: &Policy<'_>,
    faults: &mut [Option<Fault<'a>>],
) -> bool
{
    let mut refused = false;
    loop
    {
        let mut changed = false;
        for (index, client) in members.iter().enumerate()
        {
            if faults.get(index).is_none_or(Option::is_some)
            {
                continue;
            }
            let unserved = used_entries(client.uses).find(|used| {
                !members
                    .iter()
                    .zip(faults.iter())
                    .any(|(server, fault)| fault.is_none() && serves(server, client, used, policy))
            });
            if let (Some(used), Some(fault)) = (unserved, faults.get_mut(index))
            {
                *fault = Some(Fault::Uses(used.name));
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
            owner: name.as_bytes(),
            endpoints: "",
            uses: "",
            clients: "",
        }
    }

    fn judge<'a>(members: &[Member<'a>]) -> (Vec<Option<Fault<'a>>>, Vec<&'a str>)
    {
        judge_with(members, b"")
    }

    fn judge_with<'a>(
        members: &[Member<'a>],
        policy: &[u8],
    ) -> (Vec<Option<Fault<'a>>>, Vec<&'a str>)
    {
        let policy = crate::policy::decode(policy).unwrap();
        let mut faults = vec![None; members.len()];
        let mut order = vec![0; members.len()];
        let placed = check(members, &policy, &mut faults, &mut order).unwrap();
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
        let policy = crate::policy::decode(b"").unwrap();
        assert_eq!(check(&set, &policy, &mut [], &mut [0]), None);
        assert_eq!(check(&set, &policy, &mut [None], &mut []), None);
        assert_eq!(check(&[], &policy, &mut [], &mut []), Some(0));
    }

    #[test]
    fn a_member_reads_the_requires_its_profile_decoded()
    {
        let profile = crate::profile::decode(
            b"web",
            b"leader = app test.seraph.a main\nstart = boot\npreset = server\nrequires = db logs\nendpoints = http:0\nuses = db:sql\n",
        )
        .unwrap();
        let member = Member::new(&profile, b"owner");
        assert_eq!(member.name, "web");
        assert_eq!(member.start, Start::Boot);
        assert_eq!(member.requires().collect::<Vec<_>>(), ["db", "logs"]);
        assert_eq!(
            (member.owner, member.endpoints, member.uses),
            (&b"owner"[..], "http:0", "db:sql")
        );
    }

    fn server<'a>(name: &'a str, endpoints: &'a str) -> Member<'a>
    {
        Member {
            endpoints,
            ..member(name, Start::Boot, "")
        }
    }

    fn client<'a>(name: &'a str, start: Start, uses: &'a str) -> Member<'a>
    {
        Member {
            uses,
            ..member(name, start, "")
        }
    }

    // Defect caught: a session handed a SEND to an endpoint no taken profile
    // declares, with a right its server does not grant, or by a server of
    // another owner that image policy does not admit it to.
    #[test]
    fn a_use_is_taken_only_when_a_taken_server_serves_it_to_the_client()
    {
        let set = [
            server("srv", "echo:0+1 log"),
            client("a", Start::Open, "srv:echo:1"),
            client("b", Start::Open, "srv:echo:2"),
            client("c", Start::Open, "srv:gone"),
            client("d", Start::Open, "none:echo"),
            client("e", Start::Open, "srv:log"),
        ];
        let policy = b"clients.srv = a b c d\n";
        let (faults, _) = judge_with(&set, policy);
        assert_eq!(
            faults,
            [
                None,
                None,
                Some(Fault::Uses("srv:echo")),
                Some(Fault::Uses("srv:gone")),
                Some(Fault::Uses("none:echo")),
                Some(Fault::Uses("srv:log")),
            ]
        );
    }

    // Defect caught: the default that admits a server's own owner lost, so
    // a server and its clients of one owner need a policy line.
    #[test]
    fn a_server_serves_the_sessions_of_its_own_owner_by_default()
    {
        let mut a = client("a", Start::Open, "srv:echo");
        a.owner = b"srv";
        let set = [server("srv", "echo"), a];
        assert_eq!(judge(&set).0, [None, None]);
    }

    // Defect caught: the server's own clients list ignored, so a server of
    // another owner cannot admit a client without image policy, or one that
    // admits a profile it does not name.
    #[test]
    fn a_server_serves_the_clients_it_names_to_another_owner()
    {
        let named = Member {
            clients: "a",
            ..server("srv", "echo")
        };
        let mut a = client("a", Start::Open, "srv:echo");
        a.owner = b"other-a";
        let mut b = client("b", Start::Open, "srv:echo");
        b.owner = b"other-b";
        assert_eq!(
            judge(&[named, a, b]).0,
            [None, None, Some(Fault::Uses("srv:echo"))]
        );
        let unnamed = Member {
            clients: "b",
            ..server("srv", "echo")
        };
        assert_eq!(
            judge(&[unnamed, a, b]).0,
            [None, Some(Fault::Uses("srv:echo")), None]
        );
    }

    // Defect caught: a client of a refused server taken, or a client's
    // refusal not passed on to the boot profiles that require it, so a
    // session waits for an endpoint nothing serves.
    #[test]
    fn a_refusal_passes_from_a_server_to_its_clients_and_their_dependants()
    {
        let set = [
            Member {
                requires: "gone",
                ..server("srv", "echo")
            },
            client("a", Start::Boot, "srv:echo"),
            member("b", Start::Boot, "a"),
            member("c", Start::Boot, ""),
        ];
        let (faults, order) = judge_with(&set, b"clients.srv = a\n");
        assert_eq!(
            faults,
            [
                Some(Fault::Requires("gone")),
                Some(Fault::Uses("srv:echo")),
                Some(Fault::Requires("a")),
                None,
            ]
        );
        assert_eq!(order, ["c"]);
    }
}
