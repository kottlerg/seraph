// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/registry/src/lib.rs

//! Growable name→endpoint-cap registry for supervisor services.
//!
//! Each supervisor (svcmgr today) holds a [`Registry`] that maps
//! short byte-string names to capability-slot indices in its own `CSpace`. Callers
//! query via `QUERY_ENDPOINT` (reply semantics: `services/svcmgr/docs/ipc-interface.md`
//! § Label 4); the supervisor resolves the name with [`Registry::lookup`]. Each
//! entry carries a [`Visibility`]: a [`Visibility::SeedOnly`] or
//! [`Visibility::SeedOnlyGrant`] entry resolves only for the supervisor's own
//! resolution ([`Resolver::Seed`]), never for a `QUERY_ENDPOINT` caller
//! ([`Resolver::Query`]), and a `SeedOnlyGrant` entry's seeds keep `GRANT`.
//!
//! Entries live on the heap and the table grows with what is published, so
//! it holds no fixed count; a publish fails only when the heap cannot grow
//! it. Names are at most [`NAME_MAX`] bytes. A full bytewise match is
//! required — no prefix or glob matching.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use ipc::devmgr_labels::class_badge;

/// Maximum registered name length in bytes: the svcmgr protocol's one name
/// limit, shared with every client and the `.svc` parser.
pub const NAME_MAX: usize = ipc::svcmgr_labels::NAME_MAX;

/// Which resolvers an entry answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility
{
    /// Resolved for every [`Resolver`].
    Public,
    /// Resolved only for [`Resolver::Seed`]; a [`Resolver::Query`] lookup
    /// finds no entry. For names whose cap carries authority that only the
    /// recipes seeding the name may hold.
    SeedOnly,
    /// Resolved as [`Visibility::SeedOnly`], and the supervisor derives each
    /// seed with `GRANT` ([`Resolved::grant`]), for a seed-only name whose
    /// labels move caps to the endpoint.
    SeedOnlyGrant,
}

impl Visibility
{
    /// Whether a [`Resolver::Query`] lookup finds no entry.
    const fn seed_only(self) -> bool
    {
        matches!(self, Self::SeedOnly | Self::SeedOnlyGrant)
    }
}

/// What [`Registry::lookup`] resolves a name to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved
{
    /// The published cap in the supervisor's `CSpace`.
    pub cap: u64,
    /// The entry is [`Visibility::SeedOnlyGrant`]: the supervisor derives
    /// the cap it hands on with `GRANT`. Never set for
    /// [`Resolver::Query`].
    pub grant: bool,
    /// The entry is a device class ([`Registry::publish_class`]), and this is
    /// its class badge: `cap` carries no badge, and the supervisor derives the
    /// SEND it hands on from it with the badge [`Registry::holder_badge`]
    /// makes of this one.
    pub class: Option<u64>,
}

/// Who is resolving a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolver
{
    /// A `QUERY_ENDPOINT` caller: any process holding a registry SEND.
    Query,
    /// The supervisor itself: the seed lists of the recipes it launches and
    /// its own lookups.
    Seed,
}

/// One entry in the registry: a short name → capability slot mapping.
#[derive(Clone, Copy)]
pub struct Entry
{
    /// Name bytes, zero-padded to `NAME_MAX`.
    pub name: [u8; NAME_MAX],
    /// Active length of `name`. At most `NAME_MAX`, so the `u8` never
    /// truncates.
    pub name_len: u8,
    /// Capability handle in the supervisor's `CSpace`; `u64` is the cap
    /// handle width of the syscall ABI.
    pub cap: u64,
    /// Which resolvers see this entry.
    pub visibility: Visibility,
    /// The class badge of a device class's entry.
    pub class: Option<u64>,
}

impl Entry
{
    const fn empty() -> Self
    {
        Self {
            name: [0; NAME_MAX],
            name_len: 0,
            cap: 0,
            visibility: Visibility::Public,
            class: None,
        }
    }

    /// Bytewise comparison of this entry's name against `name`.
    fn name_matches(&self, name: &[u8]) -> bool
    {
        name.len() == self.name_len as usize && self.name.get(..name.len()) == Some(name)
    }
}

/// Growable name→cap registry, one heap entry per published name.
pub struct Registry
{
    entries: Vec<Entry>,
    /// The holder number the last [`Registry::holder_badge`] gave.
    last_holder: u32,
}

impl Registry
{
    /// Create an empty registry.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
            last_holder: 0,
        }
    }

    /// Resolve `name` to its registered cap for `resolver`. Returns `None`
    /// if not found, if `name` is empty or exceeds `NAME_MAX` bytes, or if
    /// the entry is seed-only ([`Visibility::SeedOnly`],
    /// [`Visibility::SeedOnlyGrant`]) and `resolver` is [`Resolver::Query`].
    #[must_use]
    pub fn lookup(&self, name: &[u8], resolver: Resolver) -> Option<Resolved>
    {
        if name.is_empty() || name.len() > NAME_MAX
        {
            return None;
        }
        let entry = self.entries.iter().find(|e| e.name_matches(name))?;
        if entry.visibility.seed_only() && resolver == Resolver::Query
        {
            return None;
        }
        Some(Resolved {
            cap: entry.cap,
            grant: entry.visibility == Visibility::SeedOnlyGrant,
            class: entry.class,
        })
    }

    /// The badge of a class SEND for a client not given one before: `class`,
    /// an entry's class badge, with a holder number no earlier call gave.
    /// devmgr counts what it keeps for the client by it
    /// ([`ipc::devmgr_labels::class_badge`]). `None` when `class` is no class
    /// badge or the numbers are used up; they are never given again.
    pub fn holder_badge(&mut self, class: u64) -> Option<u64>
    {
        let holder = self.last_holder.checked_add(1)?;
        let badge = class_badge::for_holder(class, holder)?;
        self.last_holder = holder;
        Some(badge)
    }

    /// Publish `name → cap` with `visibility`.
    ///
    /// `cap == 0`, the null slot, is rejected.
    ///
    /// # Errors
    /// Returns `Err(())` if the heap cannot grow the table, `name` is empty
    /// or exceeds [`NAME_MAX`], the cap is zero, or the name is already
    /// registered (at either visibility).
    #[expect(
        clippy::result_unit_err,
        reason = "a unit error: every rejection gets the same reply on the wire \
                  (`REGISTER_REJECTED`), so the cause carries no information"
    )]
    pub fn publish(&mut self, name: &[u8], cap: u64, visibility: Visibility) -> Result<(), ()>
    {
        self.insert(name, cap, visibility, None)
    }

    /// Publish the device class of the class badge `badge` as `name`,
    /// [`Visibility::SeedOnly`]. `source` is a SEND on devmgr's registry
    /// endpoint with no badge, from which each seed of the name is derived
    /// ([`Resolved::class`]).
    ///
    /// # Errors
    /// Returns `Err(())` when `badge` is no class badge, and as
    /// [`Registry::publish`] does.
    #[expect(
        clippy::result_unit_err,
        reason = "a unit error, as `publish`'s: the caller logs every rejection alike"
    )]
    pub fn publish_class(&mut self, name: &[u8], source: u64, badge: u64) -> Result<(), ()>
    {
        class_badge::decode(badge).ok_or(())?;
        self.insert(name, source, Visibility::SeedOnly, Some(badge))
    }

    /// Add the entry [`Registry::publish`] and [`Registry::publish_class`]
    /// describe.
    fn insert(
        &mut self,
        name: &[u8],
        cap: u64,
        visibility: Visibility,
        class: Option<u64>,
    ) -> Result<(), ()>
    {
        if cap == 0 || name.is_empty() || name.len() > NAME_MAX
        {
            return Err(());
        }
        if self.entries.iter().any(|e| e.name_matches(name))
        {
            return Err(());
        }
        let name_len = u8::try_from(name.len()).map_err(|_| ())?;
        self.entries.try_reserve(1).map_err(|_| ())?;
        let mut entry = Entry::empty();
        for (dst, &src) in entry.name.iter_mut().zip(name)
        {
            *dst = src;
        }
        entry.name_len = name_len;
        entry.cap = cap;
        entry.visibility = visibility;
        entry.class = class;
        self.entries.push(entry);
        Ok(())
    }

    /// Remove an entry by name. Returns the removed cap slot, or `None` if
    /// the name was not registered.
    pub fn remove(&mut self, name: &[u8]) -> Option<u64>
    {
        if name.is_empty() || name.len() > NAME_MAX
        {
            return None;
        }
        let idx = self.entries.iter().position(|e| e.name_matches(name))?;
        Some(self.entries.swap_remove(idx).cap)
    }
}

impl Default for Registry
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    use ipc::devmgr_labels::class_badge::{ClassBadge, decode, encode};

    use super::{NAME_MAX, Registry, Resolved, Resolver, Visibility};

    /// The cap `name` resolves to for `resolver`.
    fn cap(r: &Registry, name: &[u8], resolver: Resolver) -> Option<u64>
    {
        r.lookup(name, resolver).map(|e| e.cap)
    }

    #[test]
    fn public_entry_resolves_for_query_and_seed()
    {
        let mut r = Registry::new();
        r.publish(b"timed", 7, Visibility::Public).unwrap();
        let plain = Some(Resolved {
            cap: 7,
            grant: false,
            class: None,
        });
        assert_eq!(r.lookup(b"timed", Resolver::Query), plain);
        assert_eq!(r.lookup(b"timed", Resolver::Seed), plain);
    }

    #[test]
    fn seed_only_entry_resolves_for_seed_but_not_query()
    {
        let mut r = Registry::new();
        r.publish(b"devmgr.shutdown", 9, Visibility::SeedOnly)
            .unwrap();
        assert_eq!(r.lookup(b"devmgr.shutdown", Resolver::Query), None);
        assert_eq!(
            r.lookup(b"devmgr.shutdown", Resolver::Seed),
            Some(Resolved {
                cap: 9,
                grant: false,
                class: None,
            })
        );
    }

    #[test]
    fn seed_only_grant_entry_resolves_for_seed_with_grant_but_not_query()
    {
        let mut r = Registry::new();
        r.publish(b"devmgr.bind", 4, Visibility::SeedOnlyGrant)
            .unwrap();
        assert_eq!(r.lookup(b"devmgr.bind", Resolver::Query), None);
        assert_eq!(
            r.lookup(b"devmgr.bind", Resolver::Seed),
            Some(Resolved {
                cap: 4,
                grant: true,
                class: None,
            })
        );
        assert!(r.publish(b"devmgr.bind", 5, Visibility::Public).is_err());
    }

    // Defect caught: two clients seeded one class with one badge, so devmgr
    // counts what it keeps for the first against the second.
    #[test]
    fn each_seed_of_a_class_gets_a_holder_number_of_its_own()
    {
        let serial = ClassBadge {
            slot: 3,
            rights: ipc::serial_labels::CLIENT_RIGHTS,
            holder: 0,
        };
        let badge = encode(serial).unwrap();
        let mut r = Registry::new();
        r.publish_class(b"devmgr.class.serial", 5, badge).unwrap();
        assert_eq!(r.lookup(b"devmgr.class.serial", Resolver::Query), None);
        assert_eq!(
            r.lookup(b"devmgr.class.serial", Resolver::Seed),
            Some(Resolved {
                cap: 5,
                grant: false,
                class: Some(badge),
            })
        );
        for holder in 1..4
        {
            let seeded = r.holder_badge(badge).unwrap();
            assert_eq!(decode(seeded), Some(ClassBadge { holder, ..serial }));
        }
        r.last_holder = u32::MAX;
        assert_eq!(r.holder_badge(badge), None);
        // A badge that names no class is neither published nor given a holder.
        assert_eq!(r.publish_class(b"devmgr.class.rtc", 6, 0), Err(()));
        assert_eq!(Registry::new().holder_badge(0), None);
    }

    #[test]
    fn unknown_empty_and_overlong_names_resolve_to_none()
    {
        let mut r = Registry::new();
        r.publish(b"a", 1, Visibility::Public).unwrap();
        assert_eq!(cap(&r, b"b", Resolver::Seed), None);
        assert_eq!(cap(&r, b"", Resolver::Seed), None);
        assert_eq!(cap(&r, &[b'a'; NAME_MAX + 1], Resolver::Seed), None);
    }

    #[test]
    fn name_of_exactly_name_max_bytes_is_published_resolved_and_removed()
    {
        let name = [b'a'; NAME_MAX];
        let mut r = Registry::new();
        r.publish(&name, 7, Visibility::Public).unwrap();
        assert_eq!(cap(&r, &name, Resolver::Query), Some(7));
        assert_eq!(r.remove(&name), Some(7));
        assert!(
            r.publish(&[b'a'; NAME_MAX + 1], 8, Visibility::Public)
                .is_err()
        );
    }

    #[test]
    fn publish_rejects_zero_cap_and_invalid_names()
    {
        let mut r = Registry::new();
        assert!(r.publish(b"a", 0, Visibility::Public).is_err());
        assert!(r.publish(b"", 1, Visibility::Public).is_err());
        assert!(
            r.publish(&[b'a'; NAME_MAX + 1], 1, Visibility::Public)
                .is_err()
        );
    }

    #[test]
    fn publish_rejects_a_name_registered_at_either_visibility()
    {
        let mut r = Registry::new();
        r.publish(b"a", 1, Visibility::SeedOnly).unwrap();
        assert!(r.publish(b"a", 2, Visibility::Public).is_err());
        r.publish(b"b", 3, Visibility::Public).unwrap();
        assert!(r.publish(b"b", 4, Visibility::SeedOnly).is_err());
    }

    #[test]
    fn registry_grows_past_any_fixed_count_and_resolves_every_name()
    {
        let mut r = Registry::new();
        let names: Vec<[u8; 3]> = (0..300u16)
            .map(|i| {
                [
                    b'n',
                    b'a' + u8::try_from(i / 26).unwrap(),
                    b'a' + u8::try_from(i % 26).unwrap(),
                ]
            })
            .collect();
        for (i, name) in names.iter().enumerate()
        {
            r.publish(name, i as u64 + 1, Visibility::Public).unwrap();
        }
        for (i, name) in names.iter().enumerate()
        {
            assert_eq!(cap(&r, name, Resolver::Query), Some(i as u64 + 1));
        }
    }

    #[test]
    fn remove_frees_the_slot_and_returns_the_cap()
    {
        let mut r = Registry::new();
        r.publish(b"a", 5, Visibility::SeedOnly).unwrap();
        assert_eq!(r.remove(b"a"), Some(5));
        assert_eq!(r.remove(b"a"), None);
        assert_eq!(r.remove(b""), None);
        assert_eq!(cap(&r, b"a", Resolver::Seed), None);
        r.publish(b"b", 6, Visibility::Public).unwrap();
        assert_eq!(cap(&r, b"b", Resolver::Query), Some(6));
    }
}
