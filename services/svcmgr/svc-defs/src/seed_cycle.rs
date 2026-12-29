// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/seed_cycle.rs

//! The providers a seed cycle seeds before they launch, and the registry steps svcmgr takes for
//! the endpoints it creates for each of them before the reconciliation launches any recipe
//! (`services/svcmgr/docs/service-definitions.md` § Reconciliation).
//!
//! [`crate::launch_order`] places each provider after every provider whose name it seeds, except
//! in a seed cycle, whose first member in name order is placed before the providers of the cycle
//! it seeds ([`seeded_ahead`]). svcmgr creates the endpoints of each provider seeded so, the
//! service endpoint and the shutdown endpoint when it has one, and reserves its provided names seed-only ([`reserve`]): a seed of one resolves, at a launch and
//! at a restart, and a call made through it waits in its endpoint's queue, svcmgr holding the
//! endpoint's source, until the provider launches and receives. `QUERY_ENDPOINT` finds a public
//! name only from its provider's launch ([`publish_reserved`]). When the provider's first launch
//! is given up, its names are removed and its endpoints deleted ([`release`]), so every call made
//! through a seed of it fails with `NoReceiver`.
//!
//! The capability operations are svcmgr's, passed in as `derive` and `delete`; the state of the
//! registry they leave is what is here, host-tested.

use registry::{Registry, Resolver};

use crate::provides::Endpoints;
use crate::{Definition, ProvidedName};

/// Each pair `(seeder, provider)` of indices into `defs`, a recipe set in launch order
/// ([`crate::launch_order`]), in which `defs[seeder]` seeds a name `defs[provider]` provides
/// and is placed before it. The launch order places such a pair only where it breaks a seed
/// cycle, so these are the providers whose endpoints svcmgr creates before any launch. Pairs come
/// in order of the seeder, then of the provider; a provider seeded so by several recipes comes
/// once for each.
pub fn seeded_ahead(defs: &[Definition]) -> impl Iterator<Item = (usize, usize)> + '_
{
    defs.iter().enumerate().flat_map(move |(seeder, def)| {
        defs.iter()
            .enumerate()
            .skip(seeder.saturating_add(1))
            .filter(move |(_, provider)| crate::seeds_from(def, provider))
            .map(move |(provider, _)| (seeder, provider))
    })
}

/// Reserve each of `provides`, the names of a provider that has not launched, in `registry`: a
/// SEND `derive` makes for the name on its endpoint of the provider's, published at the name's
/// reserved visibility ([`ProvidedName::reserved_visibility`]), so svcmgr's own resolution
/// ([`Resolver::Seed`]) finds it and `QUERY_ENDPOINT` does not.
///
/// # Errors
/// The name whose derive (`derive` returns `None`) or publish failed, the registry holding the
/// name already or having no room. The registry then holds none of `provides`' reservations:
/// each made before it is removed, and its cap, and the one whose publish failed, passed to
/// `delete`.
pub fn reserve<'a>(
    registry: &mut Registry,
    provides: &'a [ProvidedName],
    mut derive: impl FnMut(&ProvidedName) -> Option<u64>,
    mut delete: impl FnMut(u64),
) -> Result<(), &'a ProvidedName>
{
    for (made, p) in provides.iter().enumerate()
    {
        let published = derive(p).ok_or(()).and_then(|send| {
            registry
                .publish(p.name.as_bytes(), send, p.reserved_visibility())
                .map_err(|()| delete(send))
        });
        if published.is_err()
        {
            unreserve(
                registry,
                provides.get(..made).unwrap_or_default(),
                &mut delete,
            );
            return Err(p);
        }
    }
    Ok(())
}

/// Publish the names [`reserve`] reserved, at their provider's launch: each whose published
/// visibility ([`ProvidedName::visibility`]) differs from its reserved one, a public name, is
/// published again at it with the cap it was reserved with, so `QUERY_ENDPOINT` finds it from
/// now; a seed-only name stays as it was reserved. `failed` is called with each name that is not
/// republished: the registry no longer holds its reservation (an entry another publisher made
/// in its place is left alone), or did not take it back, its cap then passed to `delete`.
pub fn publish_reserved(
    registry: &mut Registry,
    provides: &[ProvidedName],
    mut delete: impl FnMut(u64),
    mut failed: impl FnMut(&ProvidedName),
)
{
    for p in provides
    {
        let visibility = p.visibility();
        if visibility == p.reserved_visibility()
        {
            continue;
        }
        let Some(cap) = take_reserved(registry, p)
        else
        {
            failed(p);
            continue;
        };
        if registry
            .publish(p.name.as_bytes(), cap, visibility)
            .is_err()
        {
            delete(cap);
            failed(p);
        }
    }
}

/// Undo [`reserve`] for a provider whose first launch is given up: remove each of `provides`'
/// reservations still in `registry`, passing its cap to `delete`, then pass `endpoints`, the
/// sources of the provider's endpoints, to `delete`. With its source gone an endpoint has no
/// Receive right left, so the calls waiting in its queue and every later call through a SEND on it
/// fail with `NoReceiver` (`docs/ipc-design.md` § Endpoints).
pub fn release(
    registry: &mut Registry,
    provides: &[ProvidedName],
    endpoints: Endpoints,
    mut delete: impl FnMut(u64),
)
{
    unreserve(registry, provides, &mut delete);
    let Endpoints { service, shutdown } = endpoints;
    for source in [service, shutdown]
    {
        if source != 0
        {
            delete(source);
        }
    }
}

/// Remove each of `provides`' reservations still in `registry`, passing its cap to `delete`.
fn unreserve(registry: &mut Registry, provides: &[ProvidedName], delete: &mut impl FnMut(u64))
{
    for p in provides
    {
        if let Some(cap) = take_reserved(registry, p)
        {
            delete(cap);
        }
    }
}

/// Remove `p`'s reservation from `registry` and return its cap; `None`, removing nothing, when the
/// registry holds no entry of the name or holds a public one, which is no reservation: svcmgr
/// removes an entry whose cap is gone ([`crate::resolve`]), after which another publisher may take
/// the name.
fn take_reserved(registry: &mut Registry, p: &ProvidedName) -> Option<u64>
{
    let name = p.name.as_bytes();
    if registry.lookup(name, Resolver::Query).is_some()
    {
        return None;
    }
    registry.remove(name)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use registry::Visibility;

    /// The provided names of a recipe providing `provides`.
    fn provided(provides: &str) -> Vec<ProvidedName>
    {
        let contents = format!(
            "binary = /system/services/x\nrestart = always\ncritical = no\nnamespace = none\n\
             provides = {provides}\n"
        );
        crate::parse::parse("sessiond", &contents)
            .expect("valid recipe")
            .provides
    }

    /// A public name, a seed-only one and a seed-only one with `GRANT`.
    const THREE: &str =
        "sessiond.pub sessiond.ctl:client+shutdown sessiond.op:client+operator:grant";

    /// Reserve `provides` with caps counted from 100, returning the caps deleted.
    fn reserved(registry: &mut Registry, provides: &[ProvidedName]) -> Vec<u64>
    {
        let mut next = 100;
        let mut deleted = Vec::new();
        reserve(
            registry,
            provides,
            |_| {
                next += 1;
                Some(next - 1)
            },
            |cap| deleted.push(cap),
        )
        .expect("reserved");
        deleted
    }

    fn found(registry: &Registry, name: &str, resolver: Resolver) -> Option<(u64, bool)>
    {
        registry
            .lookup(name.as_bytes(), resolver)
            .map(|r| (r.cap, r.grant))
    }

    // Defect caught: the pre-created endpoint's names are queryable before
    // their provider launches, or a `:grant` name's seed loses `GRANT`.
    #[test]
    fn reserved_names_resolve_for_seeds_alone_and_keep_grant()
    {
        let provides = provided(THREE);
        let mut registry = Registry::new();
        assert_eq!(reserved(&mut registry, &provides), []);
        for name in ["sessiond.pub", "sessiond.ctl", "sessiond.op"]
        {
            assert_eq!(found(&registry, name, Resolver::Query), None, "{name}");
        }
        assert_eq!(
            found(&registry, "sessiond.pub", Resolver::Seed),
            Some((100, false))
        );
        assert_eq!(
            found(&registry, "sessiond.ctl", Resolver::Seed),
            Some((101, false))
        );
        assert_eq!(
            found(&registry, "sessiond.op", Resolver::Seed),
            Some((102, true))
        );
    }

    // Defect caught: a public name of a pre-created endpoint never becomes
    // queryable at its provider's launch, or is republished with another cap
    // than the one its seeds were derived from.
    #[test]
    fn the_launch_publishes_a_public_name_with_its_reserved_cap()
    {
        let provides = provided(THREE);
        let mut registry = Registry::new();
        reserved(&mut registry, &provides);
        let (mut deleted, mut failed) = (Vec::new(), Vec::new());
        publish_reserved(
            &mut registry,
            &provides,
            |cap| deleted.push(cap),
            |p| failed.push(p.name.clone()),
        );
        assert_eq!((deleted, failed), (Vec::new(), Vec::<String>::new()));
        assert_eq!(
            found(&registry, "sessiond.pub", Resolver::Query),
            Some((100, false))
        );
        assert_eq!(found(&registry, "sessiond.ctl", Resolver::Query), None);
        assert_eq!(
            found(&registry, "sessiond.op", Resolver::Seed),
            Some((102, true))
        );
    }

    // Defect caught: a reservation that fails part way leaves the names it
    // made before the failure, or removes the entry another publisher holds.
    #[test]
    fn a_reservation_meeting_a_taken_name_removes_only_its_own()
    {
        let provides = provided(THREE);
        let mut registry = Registry::new();
        registry
            .publish(b"sessiond.ctl", 7, Visibility::Public)
            .expect("published");
        let mut next = 100;
        let mut deleted = Vec::new();
        let refused = reserve(
            &mut registry,
            &provides,
            |_| {
                next += 1;
                Some(next - 1)
            },
            |cap| deleted.push(cap),
        );
        assert_eq!(refused.map_err(|p| p.name.as_str()), Err("sessiond.ctl"));
        // The refused SEND, then the reservation made before it.
        assert_eq!(deleted, [101, 100]);
        assert_eq!(found(&registry, "sessiond.pub", Resolver::Seed), None);
        assert_eq!(
            found(&registry, "sessiond.ctl", Resolver::Query),
            Some((7, false))
        );
        assert_eq!(found(&registry, "sessiond.op", Resolver::Seed), None);
    }

    // Defect caught: a derive that fails part way leaves the reservations made
    // before it in the registry, their caps never deleted.
    #[test]
    fn a_reservation_whose_derive_fails_leaves_nothing_reserved()
    {
        let provides = provided(THREE);
        let mut registry = Registry::new();
        let mut deleted = Vec::new();
        let refused = reserve(
            &mut registry,
            &provides,
            |p| {
                (p.name != "sessiond.op")
                    .then_some(if p.name == "sessiond.pub" { 100 } else { 101 })
            },
            |cap| deleted.push(cap),
        );
        assert_eq!(refused.map_err(|p| p.name.as_str()), Err("sessiond.op"));
        assert_eq!(deleted, [100, 101]);
        for name in ["sessiond.pub", "sessiond.ctl", "sessiond.op"]
        {
            assert_eq!(found(&registry, name, Resolver::Seed), None, "{name}");
        }
    }

    // Defect caught: a provider whose first launch is given up keeps a name
    // that resolves, or svcmgr keeps an endpoint's source, so the calls made
    // through its seeds wait for good instead of failing.
    #[test]
    fn a_given_up_provider_loses_its_names_and_its_endpoints()
    {
        let provides = provided(THREE);
        let mut registry = Registry::new();
        reserved(&mut registry, &provides);
        let mut deleted = Vec::new();
        let endpoints = Endpoints {
            service: 50,
            shutdown: 51,
        };
        release(&mut registry, &provides, endpoints, |cap| deleted.push(cap));
        assert_eq!(deleted, [100, 101, 102, 50, 51]);
        for name in ["sessiond.pub", "sessiond.ctl", "sessiond.op"]
        {
            assert_eq!(found(&registry, name, Resolver::Seed), None, "{name}");
        }
    }

    // Defect caught: once svcmgr evicted a reservation and another publisher
    // took the public name, the provider's launch or give-up removes that
    // publisher's entry.
    #[test]
    fn a_public_entry_in_place_of_an_evicted_reservation_is_left_alone()
    {
        let provides = provided(THREE);
        let mut registry = Registry::new();
        reserved(&mut registry, &provides);
        assert_eq!(registry.remove(b"sessiond.pub"), Some(100));
        registry
            .publish(b"sessiond.pub", 9, Visibility::Public)
            .expect("published");
        let mut failed = Vec::new();
        publish_reserved(
            &mut registry,
            &provides,
            |_| panic!("nothing to delete"),
            |p| failed.push(p.name.clone()),
        );
        assert_eq!(failed, ["sessiond.pub"]);
        let mut deleted = Vec::new();
        // A provider without a shutdown endpoint has no source of one.
        let endpoints = Endpoints {
            service: 50,
            shutdown: 0,
        };
        release(&mut registry, &provides, endpoints, |cap| deleted.push(cap));
        assert_eq!(deleted, [101, 102, 50]);
        assert_eq!(
            found(&registry, "sessiond.pub", Resolver::Query),
            Some((9, false))
        );
    }
}
