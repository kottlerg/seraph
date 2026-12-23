// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/trust.rs

//! The trust scopes beside the boot store (docs/signing.md § Scopes): a
//! trust file, one root of a provisioning statement's or an owner's `trust/`
//! directory, and a process tree's anchor set, the roots of the trust files
//! the tree was given. A root of the set counts for the app role alone, and
//! only beside the boot store ([`Scoped`]): the store's revocations and floor
//! hold for it, and a root the store holds under the same key is the store's.

use crate::store::{
    ANCHOR_LEN, Anchor, AnchorSpec, TrustStore, anchor_parts, decoded, in_order, label_is_valid,
    put_anchor, raw_key_id,
};
use crate::wire::Writer;
use crate::{EncodeError, PublicKey};
use crate::{KeyId, Role, RoleSet, Usage};

/// The most roots one anchor set holds: the bound of image policy's
/// `machine-config.trust` and `owner-trust.trust` counts, and of the roots
/// procmgr builds one set from (docs/limits.md).
pub const SET_MAX: usize = 16;

/// The roles a trust file's usage may hold: app, with or without `CERTIFY`.
pub const TRUST_ROLES: RoleSet = RoleSet::of(&[Role::App]);

/// Why a trust file or an anchor set is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustError
{
    /// A trust file's body is not exactly one anchor, [`ANCHOR_LEN`] bytes.
    Length,
    /// A trust file's usage has a bit no role and not `CERTIFY` has, holds a
    /// role but app, or does not hold app.
    Usage,
    /// A trust file's flags are not zero: neither `LOCAL` nor
    /// `MACHINE_LOCAL` marks a root of a trust directory.
    Flags,
    /// A trust file's label is empty, is not UTF-8, or has a nonzero byte
    /// after its first NUL.
    Label,
    /// A root's key id is a boot-store root's under another pin.
    SystemKeyId,
    /// The set holds more roots than its count, or than [`SET_MAX`].
    Count,
    /// The set's roots are not sorted strictly ascending by key id: two
    /// trust files of one key id, or roots out of order.
    Order,
}

/// Parse `body`, a trust file's verified body: one anchor in the trust
/// store's layout (docs/signing.md § Trust Store) whose usage holds the app
/// role and nothing but it and `CERTIFY`, whose flags are zero, and whose
/// label is a nonempty UTF-8 name padded with NUL bytes. Returns the root.
///
/// # Errors
///
/// `Length`, then `Usage`, `Flags` and `Label`, in that order.
pub fn parse_trust_file(body: &[u8]) -> Result<Anchor<'_>, TrustError>
{
    let raw: &[u8; ANCHOR_LEN] = body.try_into().map_err(|_| TrustError::Length)?;
    trust_anchor(raw)
}

/// Write into `out` the body of the trust file of the root `key`, of
/// `usage` and named `label`: one anchor whose flags are zero, which the signer then signs in
/// the machine-configuration or owner-trust role under its install path.
///
/// # Errors
///
/// `Store` when the result would not parse as a trust file
/// ([`parse_trust_file`]): a usage of a role but app or without it, or a
/// label empty, longer than `store::LABEL_LEN` or holding a NUL.
pub fn encode_trust_file(
    key: &PublicKey,
    usage: Usage,
    label: &str,
    out: &mut [u8; ANCHOR_LEN],
) -> Result<(), EncodeError>
{
    if !label_is_valid(label)
    {
        return Err(EncodeError::Store);
    }
    let spec = AnchorSpec {
        key,
        usage,
        local: false,
        machine_local: false,
        label,
    };
    let mut writer = Writer::new(out);
    put_anchor(&mut writer, &spec)?;
    if writer.len() != ANCHOR_LEN
    {
        return Err(EncodeError::Store);
    }
    trust_anchor(out).map_err(|_| EncodeError::Store)?;
    Ok(())
}

/// Check `raw`, one anchor's encoding, as a trust file's root.
fn trust_anchor(raw: &[u8; ANCHOR_LEN]) -> Result<Anchor<'_>, TrustError>
{
    let (_, usage, flags, _) = anchor_parts(raw).ok_or(TrustError::Length)?;
    let checked = Usage::from_bits(usage).ok_or(TrustError::Usage)?;
    if !checked.roles.contains(Role::App) || !checked.roles.is_subset(TRUST_ROLES)
    {
        return Err(TrustError::Usage);
    }
    if flags != 0
    {
        return Err(TrustError::Flags);
    }
    // The usage and flags pass the store's checks too, so the one anchor
    // `decoded` drops is one whose label does not.
    decoded(core::slice::from_ref(raw))
        .next()
        .ok_or(TrustError::Label)
}

/// Sort `roots`, the anchors of a set's trust files, by key id, the order
/// [`AnchorSet::parse`] takes them in.
pub fn sort_roots(roots: &mut [[u8; ANCHOR_LEN]])
{
    roots.sort_unstable_by_key(raw_key_id);
}

/// A process tree's anchor set: the roots of the trust files the tree was
/// given, sorted by key id, borrowed from the buffer that holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorSet<'a>
{
    anchors: &'a [[u8; ANCHOR_LEN]],
}

impl<'a> AnchorSet<'a>
{
    /// The set of no root: a tree given none verifies against the boot store
    /// alone.
    pub const EMPTY: AnchorSet<'static> = AnchorSet { anchors: &[] };

    /// Check `roots`, a set's roots in key-id order ([`sort_roots`]), as a
    /// tree's set beside `store`, the boot store, of at most `count` roots:
    /// each a trust file's root ([`parse_trust_file`]), none sharing a key id
    /// with another or with a store root under another pin. A root the store
    /// holds under the same pin is kept, and verifies as the store's. `store`
    /// is any [`Anchors`], so a test can give a key id another key, which no
    /// [`TrustStore`] can: its key ids are the keys' own.
    ///
    /// # Errors
    ///
    /// `Count` when `roots` holds more than `count` or [`SET_MAX`]; then,
    /// root by root, a trust file's refusal, `Order`, and `SystemKeyId`.
    pub fn parse<'s>(
        roots: &'a [[u8; ANCHOR_LEN]],
        store: &impl Anchors<'s>,
        count: usize,
    ) -> Result<Self, TrustError>
    {
        if roots.len() > count.min(SET_MAX)
        {
            return Err(TrustError::Count);
        }
        let mut previous: Option<KeyId> = None;
        for raw in roots
        {
            let root = trust_anchor(raw)?;
            previous = Some(in_order(previous, root.key_id).map_err(|_| TrustError::Order)?);
            if store
                .anchor(&root.key_id)
                .is_some_and(|system| system.key != root.key)
            {
                return Err(TrustError::SystemKeyId);
            }
        }
        Ok(Self { anchors: roots })
    }

    /// The roots, in key-id order.
    pub fn anchors(&self) -> impl Iterator<Item = Anchor<'a>> + use<'a>
    {
        decoded(self.anchors)
    }

    /// The root whose key id is `id`.
    #[must_use]
    pub fn anchor(&self, id: &KeyId) -> Option<Anchor<'a>>
    {
        let index = self
            .anchors
            .binary_search_by(|raw| raw_key_id(raw).cmp(id))
            .ok()?;
        decoded(self.anchors.get(index..=index)?).next()
    }

    /// How many roots the set holds.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.anchors.len()
    }

    /// Whether the set holds no root.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.anchors.is_empty()
    }
}

/// The roots a verification of a process tree counts: the boot store, and
/// beside it the tree's set, whose roots are trusted for the app role alone
/// (docs/signing.md § Scopes). A key id the store holds is the store's root;
/// the store's revocations and floor hold for every root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scoped<'s>
{
    /// The boot store.
    pub store: TrustStore<'s>,
    /// The tree's set.
    pub set: AnchorSet<'s>,
}

/// The roots a verifier chains a record to: the anchor of a key id, whether
/// a key id is revoked, and the security floor (`crate::verify`).
pub trait Anchors<'s>
{
    /// The root whose key id is `id`.
    fn anchor(&self, id: &KeyId) -> Option<Anchor<'s>>;
    /// Whether `id` is revoked.
    fn is_revoked(&self, id: &KeyId) -> bool;
    /// The lowest security version a release-line role verifies at.
    fn security_floor(&self) -> u32;
}

impl<'s> Anchors<'s> for TrustStore<'s>
{
    fn anchor(&self, id: &KeyId) -> Option<Anchor<'s>>
    {
        TrustStore::anchor(self, id)
    }

    fn is_revoked(&self, id: &KeyId) -> bool
    {
        TrustStore::is_revoked(self, id)
    }

    fn security_floor(&self) -> u32
    {
        TrustStore::security_floor(self)
    }
}

impl<'s> Anchors<'s> for Scoped<'s>
{
    fn anchor(&self, id: &KeyId) -> Option<Anchor<'s>>
    {
        self.store.anchor(id).or_else(|| {
            // `AnchorSet::parse` took only roots of the app role; the mask
            // keeps a set root to it whatever its encoding held.
            self.set.anchor(id).map(|root| Anchor {
                usage: Usage {
                    roles: root.usage.roles.intersection(TRUST_ROLES),
                    certify: root.usage.certify,
                },
                ..root
            })
        })
    }

    fn is_revoked(&self, id: &KeyId) -> bool
    {
        self.store.is_revoked(id)
    }

    fn security_floor(&self) -> u32
    {
        self.store.security_floor()
    }
}

/// The usage `anchors` give the root `pin` pins: that of the anchor of its
/// key id when the anchor's key is the pinned one; `None` when they hold no
/// such root. A verification reads of its root only its key and usage, beside
/// the store's revocations and floor, which every [`Anchors`] of one store
/// share: a seal verified under the root `pin` with a usage verifies the same
/// way for any anchors that give that root the same usage.
#[must_use]
pub fn root_usage<'s>(anchors: &impl Anchors<'s>, pin: &crate::enrol::Pin) -> Option<Usage>
{
    anchors
        .anchor(&crate::enrol::pin_key_id(pin))
        .filter(|anchor| crate::enrol::pin(anchor.key) == *pin)
        .map(|anchor| anchor.usage)
}

/// The anchors of a tree that hold a root they trust ([`root_holder`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder
{
    /// The boot store: the root verifies every process of every tree.
    Store,
    /// The tree's anchor set alone.
    Set,
}

/// The anchors of `scoped` that hold the root `pin` pins, and its anchor
/// there: the boot store when it holds it, whatever the set lists, since a
/// set root the store holds verifies as the store's ([`AnchorSet::parse`]);
/// the tree's set when only the set holds it; `None` when neither holds an
/// anchor of its key id whose key is the pinned one, and when the boot store
/// revokes its key id, which no scope then trusts (docs/signing.md § Scopes):
/// nothing verifies under a revoked root, so no holder answers for it. The
/// anchor's label is the one its holder keeps: the store's for a store root,
/// the trust file's for a set root.
#[must_use]
pub fn root_holder<'s>(scoped: &Scoped<'s>, pin: &crate::enrol::Pin)
-> Option<(Holder, Anchor<'s>)>
{
    let id = crate::enrol::pin_key_id(pin);
    if scoped.is_revoked(&id)
    {
        return None;
    }
    let pinned = |anchor: &Anchor<'s>| crate::enrol::pin(anchor.key) == *pin;
    match scoped.store.anchor(&id)
    {
        Some(anchor) => pinned(&anchor).then_some((Holder::Store, anchor)),
        None => scoped
            .set
            .anchor(&id)
            .filter(pinned)
            .map(|anchor| (Holder::Set, anchor)),
    }
}

/// Proofs that the parsers' refusals and their reading agree on every input
/// up to the bounds each states (docs/testing.md § Bounded verification).
#[cfg(kani)]
mod proofs
{
    use super::{ANCHOR_LEN, AnchorSet, TrustError};
    use crate::property::trust::{self as property, Crafted};

    /// Every usage word is judged by a trust file's usage rule as the
    /// property's reading judges it: no foreign bit, app and no other role,
    /// `CERTIFY` or not. The rule is proved on the word alone: `parse_trust_file`
    /// over its whole 2,024 bytes is past the memory limit `cargo xtask kani`
    /// sets, as the 1,984 bytes of a taken root's key are hashed and an array
    /// of more than 64 bytes holds no constant to cut a path by; the
    /// refusals of the flags and the label are those of `store.rs`'s
    /// `every_anchors_fields_are_checked_as_read`, and the unit and fuzz
    /// tests judge the whole file. No loop.
    #[kani::proof]
    fn every_trust_usage_is_judged_as_read()
    {
        property::trust_usage_holds(kani::any());
    }

    /// Every set of 1 or 2 roots holding more roots than its count is
    /// refused `Count`: each pair of a number of roots and a count below it,
    /// (1, 0), (2, 0) and (2, 1), is its own path, so the guard of the
    /// refusal is known on each and the walk of the roots, with its hashing of
    /// key ids, is never reached. A count of 2 or more holds a pair, and
    /// more than `SET_MAX` roots are past the bound of 2. No loop is reached.
    #[kani::proof]
    fn a_set_past_its_count_is_refused()
    {
        let roots = [[0u8; ANCHOR_LEN]; 2];
        let store = Crafted { entries: &[] };
        let refused = |len: usize, count: usize| {
            assert_eq!(
                AnchorSet::parse(&roots[..len], &store, count),
                Err(TrustError::Count)
            );
        };
        match kani::any::<u8>() % 3
        {
            0 => refused(1, 0),
            1 => refused(2, 0),
            _ => refused(2, 1),
        }
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec::Vec;

    use super::*;
    use crate::composite::PUBLIC_KEY_LEN;
    use crate::property::trust::Crafted;
    use crate::testutil::{ROOT, keys, store};

    /// Where an anchor's usage word lies, its flags word after it.
    const USAGE_AT: usize = PUBLIC_KEY_LEN;
    /// Where an anchor's label lies.
    const LABEL_AT: usize = PUBLIC_KEY_LEN + 8;

    const APP_ROOT: Usage = Usage {
        roles: TRUST_ROLES,
        certify: true,
    };

    fn encoded(key: &PublicKey, usage: Usage, label: &str)
    -> Result<[u8; ANCHOR_LEN], EncodeError>
    {
        let mut out = [0u8; ANCHOR_LEN];
        encode_trust_file(key, usage, label, &mut out).map(|()| out)
    }

    fn file_of(key: &PublicKey, label: &str) -> [u8; ANCHOR_LEN]
    {
        encoded(key, APP_ROOT, label).unwrap()
    }

    // Defect caught: a trust file read with another key, usage or label than
    // it holds, or a root that signs apps directly (no `CERTIFY`) refused.
    #[test]
    fn a_trust_file_is_one_app_root_with_its_label()
    {
        let raw = file_of(&keys().stranger.public, "Example machine");
        let root = parse_trust_file(&raw).unwrap();
        assert_eq!(root.key, &keys().stranger.public);
        assert_eq!(root.key_id, keys().stranger.id());
        assert_eq!(root.usage, APP_ROOT);
        assert_eq!(root.label, "Example machine");
        assert!(!root.local && !root.machine_local);
        let direct = Usage {
            roles: TRUST_ROLES,
            certify: false,
        };
        let raw = encoded(&keys().stranger.public, direct, "x").unwrap();
        assert_eq!(parse_trust_file(&raw).unwrap().usage, direct);
        let longest = "\u{e9}".repeat(16);
        let raw = file_of(&keys().stranger.public, &longest);
        assert_eq!(parse_trust_file(&raw).unwrap().label, longest);
    }

    // Defect caught: a machine root trusted for a role but app (a service, a
    // driver, configuration), a root of no role, a root a trust file marks
    // `LOCAL` or `MACHINE_LOCAL`, a label a person cannot be shown, or a
    // body of another length read as a root.
    #[test]
    fn a_trust_file_refuses_each_breach_of_its_rules()
    {
        let good = file_of(&keys().stranger.public, "machine");
        let with = |at: usize, bytes: &[u8]| {
            let mut raw = good;
            raw[at..at + bytes.len()].copy_from_slice(bytes);
            raw
        };
        let usage = |bits: u32| with(USAGE_AT, &bits.to_le_bytes());
        let flags = |bits: u32| with(USAGE_AT + 4, &bits.to_le_bytes());
        let app_bit = APP_ROOT.to_bits() & !Usage::CERTIFY_BIT;
        let service = Usage {
            roles: RoleSet::of(&[Role::Service]),
            certify: false,
        }
        .to_bits();
        let cases: Vec<([u8; ANCHOR_LEN], TrustError)> = std::vec![
            (usage(app_bit | service), TrustError::Usage),
            (usage(Usage::CERTIFY_BIT), TrustError::Usage),
            (usage(0), TrustError::Usage),
            (usage(app_bit | 1), TrustError::Usage),
            (flags(1), TrustError::Flags),
            (flags(2), TrustError::Flags),
            (with(LABEL_AT, &[0; 32]), TrustError::Label),
            (with(LABEL_AT, b"a\0b"), TrustError::Label),
            (with(LABEL_AT, b"\xff"), TrustError::Label),
        ];
        for (raw, error) in &cases
        {
            assert_eq!(parse_trust_file(raw), Err(*error));
        }
        assert_eq!(
            parse_trust_file(&good[..ANCHOR_LEN - 1]),
            Err(TrustError::Length)
        );
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(parse_trust_file(&long), Err(TrustError::Length));
        assert_eq!(
            encoded(&keys().stranger.public, ROOT, "x"),
            Err(EncodeError::Store)
        );
        for label in ["", "a\0b", &"x".repeat(33)]
        {
            assert_eq!(
                encoded(&keys().stranger.public, APP_ROOT, label),
                Err(EncodeError::Store),
                "{label:?}"
            );
        }
    }

    /// The trust files of `keys`, sorted.
    fn roots(keys: &[&PublicKey]) -> Vec<[u8; ANCHOR_LEN]>
    {
        let mut roots: Vec<_> = keys.iter().map(|key| file_of(key, "machine")).collect();
        sort_roots(&mut roots);
        roots
    }

    // Defect caught: a set past its count or past SET_MAX, one root twice, or
    // roots out of key-id order (so a lookup's binary search misses one)
    // taken; or a root the boot store holds refused when a trust file lists
    // it too.
    #[test]
    fn an_anchor_set_holds_at_most_its_count_of_distinct_sorted_roots()
    {
        let store_bytes = store(0, &[(&keys().root, ROOT)], &[]);
        let store = TrustStore::parse(&store_bytes).unwrap();
        let two = roots(&[&keys().stranger.public, &keys().second_root.public]);
        let set = AnchorSet::parse(&two, &store, 2).unwrap();
        assert_eq!(set.len(), 2);
        for key in [&keys().stranger, &keys().second_root]
        {
            assert_eq!(set.anchor(&key.id()).unwrap().key, &key.public);
        }
        assert!(set.anchor(&keys().root.id()).is_none());
        assert_eq!(AnchorSet::parse(&two, &store, 1), Err(TrustError::Count));
        let mut reversed = two.clone();
        reversed.reverse();
        assert_eq!(
            AnchorSet::parse(&reversed, &store, 2),
            Err(TrustError::Order)
        );
        let twice = [two[0], two[0]];
        assert_eq!(AnchorSet::parse(&twice, &store, 2), Err(TrustError::Order));
        // A boot-store root listed by a trust file too stays the store's.
        let listed = roots(&[&keys().root.public]);
        AnchorSet::parse(&listed, &store, 1).unwrap();
        let many: Vec<_> = (0..=SET_MAX).map(|_| two[0]).collect();
        assert_eq!(
            AnchorSet::parse(&many, &store, usize::MAX),
            Err(TrustError::Count)
        );
        let mut bad = two.clone();
        bad[1][USAGE_AT + 4] = 1;
        assert_eq!(AnchorSet::parse(&bad, &store, 2), Err(TrustError::Flags));
        assert!(AnchorSet::EMPTY.is_empty());
    }

    // Defect caught: a set root that counts for a role but app, one the boot
    // store revokes still trusted, a set root shadowing the store's anchor of
    // the same key id, or a store floor not applied beside a set.
    #[test]
    fn a_scoped_lookup_takes_the_store_first_and_its_revocations()
    {
        let store_bytes = store(5, &[(&keys().root, ROOT)], &[keys().second_root.id()]);
        let store = TrustStore::parse(&store_bytes).unwrap();
        let held = roots(&[
            &keys().root.public,
            &keys().stranger.public,
            &keys().second_root.public,
        ]);
        let set = AnchorSet::parse(&held, &store, 3).unwrap();
        let scoped = Scoped { store, set };
        assert_eq!(
            Anchors::anchor(&scoped, &keys().root.id()).unwrap().usage,
            ROOT
        );
        assert_eq!(
            Anchors::anchor(&scoped, &keys().stranger.id())
                .unwrap()
                .usage,
            APP_ROOT
        );
        assert!(Anchors::anchor(&store, &keys().stranger.id()).is_none());
        assert!(scoped.is_revoked(&keys().second_root.id()));
        assert!(Anchors::anchor(&scoped, &keys().signer.id()).is_none());
        assert_eq!(Anchors::security_floor(&scoped), 5);
    }

    // Defect caught: a set root whose key id a store answers with another
    // key (a key id is the key's own in a TrustStore, so only a store of
    // another kind can) taken, a root under the store's own key refused, or
    // an empty store refusing a root.
    #[test]
    fn an_anchor_set_refuses_a_root_whose_key_id_the_store_gives_another_key()
    {
        let held = roots(&[&keys().stranger.public]);
        let id = keys().stranger.id();
        let (root, stranger) = (
            file_of(&keys().root.public, "root"),
            file_of(&keys().stranger.public, "same"),
        );
        let other = Crafted {
            entries: &[(id, &root)],
        };
        assert_eq!(
            AnchorSet::parse(&held, &other, 1),
            Err(TrustError::SystemKeyId)
        );
        let same = Crafted {
            entries: &[(id, &stranger)],
        };
        assert_eq!(AnchorSet::parse(&held, &same, 1).unwrap().len(), 1);
        let empty = Crafted { entries: &[] };
        assert_eq!(AnchorSet::parse(&held, &empty, 1).unwrap().len(), 1);
    }

    // Defect caught: a cached seal's verdict reused for a reader whose
    // anchors do not hold its root, or hold it with another usage (a seal
    // that chained through a certificate under a `CERTIFY` root reused where
    // the root signs only directly); or a root found under its key id whose
    // key is another's.
    #[test]
    fn a_root_usage_is_the_anchor_of_the_pinned_key()
    {
        let store_bytes = store(0, &[(&keys().root, ROOT)], &[]);
        let store = TrustStore::parse(&store_bytes).unwrap();
        let held = roots(&[&keys().stranger.public]);
        let set = AnchorSet::parse(&held, &store, 1).unwrap();
        let scoped = Scoped { store, set };
        let root = crate::enrol::pin(&keys().root.public);
        let stranger = crate::enrol::pin(&keys().stranger.public);
        assert_eq!(root_usage(&store, &root), Some(ROOT));
        assert_eq!(root_usage(&scoped, &root), Some(ROOT));
        assert_eq!(root_usage(&store, &stranger), None);
        assert_eq!(root_usage(&scoped, &stranger), Some(APP_ROOT));
        // A pin whose key id is the root's but whose key is not.
        let mut other = root;
        other[63] ^= 1;
        assert_eq!(root_usage(&scoped, &other), None);
    }

    // Defect caught: a boot-store root that a trust file lists too answered
    // as the set's, so a system app is shown as the machine's; a set root
    // answered as the store's; a root neither holds, or a pin whose key id
    // is a held root's but whose key is not, answered at all; or a label
    // taken from the other holder.
    #[test]
    fn a_root_is_held_by_the_store_first_and_then_by_the_set()
    {
        let store_bytes = store(0, &[(&keys().root, ROOT)], &[]);
        let store = TrustStore::parse(&store_bytes).unwrap();
        let mut held = std::vec![
            file_of(&keys().root.public, "listed"),
            file_of(&keys().stranger.public, "Example machine"),
        ];
        sort_roots(&mut held);
        let set = AnchorSet::parse(&held, &store, 2).unwrap();
        let scoped = Scoped { store, set };
        let holder = |key: &PublicKey| {
            root_holder(&scoped, &crate::enrol::pin(key))
                .map(|(holder, anchor)| (holder, anchor.label))
        };
        assert_eq!(
            holder(&keys().root.public),
            Some((Holder::Store, "test root"))
        );
        assert_eq!(
            holder(&keys().stranger.public),
            Some((Holder::Set, "Example machine"))
        );
        assert_eq!(holder(&keys().signer.public), None);
        for key in [&keys().root.public, &keys().stranger.public]
        {
            let mut other = crate::enrol::pin(key);
            other[63] ^= 1;
            assert_eq!(root_holder(&scoped, &other).map(|(holder, _)| holder), None);
        }
        let alone = Scoped {
            store,
            set: AnchorSet::EMPTY,
        };
        assert_eq!(
            root_holder(&alone, &crate::enrol::pin(&keys().stranger.public)),
            None
        );
    }

    // Defect caught: a root the boot store revokes, whether the store or the
    // set holds its anchor, answered as trusted, so an app no verification
    // takes is composed in a view and stands in a live app's place.
    #[test]
    fn a_revoked_root_has_no_holder()
    {
        let store_bytes = store(
            0,
            &[(&keys().root, ROOT), (&keys().second_root, ROOT)],
            &[keys().root.id(), keys().stranger.id()],
        );
        let store = TrustStore::parse(&store_bytes).unwrap();
        let held = roots(&[&keys().stranger.public]);
        let set = AnchorSet::parse(&held, &store, 1).unwrap();
        let scoped = Scoped { store, set };
        let holder = |key: &PublicKey| {
            root_holder(&scoped, &crate::enrol::pin(key)).map(|(holder, _)| holder)
        };
        assert_eq!(holder(&keys().root.public), None);
        assert_eq!(holder(&keys().stranger.public), None);
        assert_eq!(holder(&keys().second_root.public), Some(Holder::Store));
    }
}
