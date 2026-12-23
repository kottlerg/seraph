// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/signing/store.rs

//! The trust store a build embeds in the bootloader: the identity's anchors,
//! merged with or replaced by a deployer's store (docs/signing.md § Trust
//! Store and § Signing).

use std::borrow::Cow;
use std::collections::BTreeMap;

use objsig::{AnchorSpec, BuiltinLock, KeyId, RoleSet, TrustStore, Usage};

use crate::error::{Context as _, Result, bail, err};

/// How a deployer's store combines with the identity's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreMode
{
    /// The union of both stores: every anchor and revoked key id of either,
    /// and the higher security floor.
    Merge,
    /// The deployer's store alone.
    Replace,
}

impl StoreMode
{
    /// The mode a `SERAPH_TRUST_STORE_MODE` value names: `merge` or
    /// `replace`.
    pub fn parse(value: &str) -> Option<Self>
    {
        match value
        {
            "merge" => Some(Self::Merge),
            "replace" => Some(Self::Replace),
            _ => None,
        }
    }
}

/// `bytes`, a trust store file, at the trust store's current version: a
/// file of version 2, which a build before the built-in lock wrote and an
/// identity or a deployer may still hold, read as version 3 with the least
/// lock (docs/signing.md § Trust Store). Any other bytes are left as they
/// are, for the parse to judge.
#[must_use]
pub fn upgrade(bytes: &[u8]) -> Cow<'_, [u8]>
{
    /// The length of a version-2 header, which the lock's three bytes follow
    /// in version 3.
    const V2_HEADER_LEN: usize = 18;
    match bytes.split_at_checked(V2_HEADER_LEN)
    {
        Some((header, rest))
            if header.starts_with(&objsig::store::MAGIC) && header.get(8..10) == Some(&[2, 0]) =>
        {
            let mut upgraded = Vec::with_capacity(bytes.len().saturating_add(BuiltinLock::LEN));
            upgraded.extend_from_slice(header);
            if let Some(version) = upgraded.get_mut(8..10)
            {
                version.copy_from_slice(&objsig::store::VERSION.to_le_bytes());
            }
            upgraded.extend_from_slice(&BuiltinLock::NONE.encode());
            upgraded.extend_from_slice(rest);
            Cow::Owned(upgraded)
        }
        _ => Cow::Borrowed(bytes),
    }
}

/// The store of `identity` (an encoded store), combined with `deployer`'s
/// as its mode says. The floor is at least `floor`, the tree's security
/// version, and the lock is the stricter of the stores' (each field from
/// whichever store sets it stricter).
///
/// # Errors
///
/// When a store does not parse; when the stores hold one key as anchors
/// that differ in usage, flag or label; when the result does not encode.
pub fn build(identity: &[u8], deployer: Option<(&[u8], StoreMode)>, floor: u32) -> Result<Vec<u8>>
{
    let parse = |bytes, whose| {
        TrustStore::parse(bytes).map_err(|e| err!("the {whose} trust store does not parse ({e:?})"))
    };
    let identity = upgrade(identity);
    let deployer = deployer.map(|(bytes, mode)| (upgrade(bytes), mode));
    let own = parse(&identity, "signing identity's")?;
    let stores = match &deployer
    {
        None => vec![own],
        Some((bytes, StoreMode::Merge)) => vec![own, parse(bytes, "deployer's")?],
        Some((bytes, StoreMode::Replace)) => vec![parse(bytes, "deployer's")?],
    };
    let mut anchors: BTreeMap<KeyId, AnchorSpec<'_>> = BTreeMap::new();
    let mut revoked: Vec<KeyId> = Vec::new();
    let mut security_floor = floor;
    let mut lock = BuiltinLock::NONE;
    for store in &stores
    {
        lock = lock.stricter(store.lock());
        for anchor in store.anchors()
        {
            let spec = AnchorSpec::from(anchor);
            match anchors.get(&anchor.key_id)
            {
                Some(held) if *held != spec =>
                {
                    bail!(
                        "the trust stores hold the anchor {} with different usage, flags or labels",
                        hex(&anchor.key_id)
                    );
                }
                _ =>
                {
                    anchors.insert(anchor.key_id, spec);
                }
            }
        }
        revoked.extend_from_slice(store.revoked());
        security_floor = security_floor.max(store.security_floor());
    }
    revoked.sort_unstable();
    revoked.dedup();
    // A BTreeMap iterates by key id, the order the store requires.
    let anchors: Vec<AnchorSpec<'_>> = anchors.into_values().collect();
    encode(security_floor, lock, &anchors, &revoked)
}

/// `store` with `id` among its revoked key ids, its anchors and floor
/// unchanged.
///
/// # Errors
///
/// When `store` does not parse.
pub fn with_revoked(store: &[u8], id: KeyId) -> Result<Vec<u8>>
{
    let parsed =
        TrustStore::parse(store).map_err(|e| err!("the trust store does not parse ({e:?})"))?;
    // The parsed anchors come in key-id order, the order encode requires.
    let anchors: Vec<AnchorSpec<'_>> = parsed.anchors().map(AnchorSpec::from).collect();
    let mut revoked = parsed.revoked().to_vec();
    revoked.push(id);
    revoked.sort_unstable();
    revoked.dedup();
    encode(parsed.security_floor(), parsed.lock(), &anchors, &revoked)
}

/// `store` with the anchors of each store of `scoped` added, each anchor
/// usable for the roles of its own usage that the paired set holds alone, and
/// may certify as it could; its floor and revoked key ids unchanged. A store
/// that trusts another key for some roles only, as a deployer's may.
///
/// # Errors
///
/// When a store does not parse; when `store` holds an anchor of one of the
/// keys added; when the result does not encode.
pub fn with_scoped_anchors(store: &[u8], scoped: &[(&[u8], RoleSet)]) -> Result<Vec<u8>>
{
    let parse =
        |bytes| TrustStore::parse(bytes).map_err(|e| err!("a trust store does not parse ({e:?})"));
    let base = parse(store)?;
    let mut anchors: BTreeMap<KeyId, AnchorSpec<'_>> = base
        .anchors()
        .map(|anchor| (anchor.key_id, AnchorSpec::from(anchor)))
        .collect();
    let others = scoped
        .iter()
        .map(|(bytes, roles)| parse(bytes).map(|parsed| (parsed, *roles)))
        .collect::<Result<Vec<_>>>()?;
    for (other, roles) in &others
    {
        for anchor in other.anchors()
        {
            let spec = AnchorSpec {
                usage: Usage {
                    roles: anchor.usage.roles.intersection(*roles),
                    certify: anchor.usage.certify,
                },
                ..AnchorSpec::from(anchor)
            };
            if anchors.insert(anchor.key_id, spec).is_some()
            {
                bail!(
                    "the trust store already holds the anchor {}",
                    hex(&anchor.key_id)
                );
            }
        }
    }
    let anchors: Vec<AnchorSpec<'_>> = anchors.into_values().collect();
    encode(base.security_floor(), base.lock(), &anchors, base.revoked())
}

/// `store` with its floor set to `security_floor`, its anchors and revoked
/// key ids unchanged.
///
/// # Errors
///
/// When `store` does not parse.
pub fn with_floor(store: &[u8], security_floor: u32) -> Result<Vec<u8>>
{
    let parsed =
        TrustStore::parse(store).map_err(|e| err!("the trust store does not parse ({e:?})"))?;
    // The parsed anchors come in key-id order, the order encode requires.
    let anchors: Vec<AnchorSpec<'_>> = parsed.anchors().map(AnchorSpec::from).collect();
    encode(security_floor, parsed.lock(), &anchors, parsed.revoked())
}

/// The `machine_id` the hex digits `hex` name, as the bootloader logs it
/// and a lock's request names it.
///
/// # Errors
/// When `hex` is not [`objsig::enrol::MACHINE_ID_LEN`] bytes of hex digits.
pub fn machine_id(hex: &str) -> Result<objsig::enrol::MachineId>
{
    parse_hex(hex).with_context(|| {
        format!(
            "{hex:?} is not {} hex digits",
            2 * objsig::enrol::MACHINE_ID_LEN
        )
    })
}

/// `store` with its built-in lock set to `lock`, its anchors, revoked key
/// ids and floor unchanged.
///
/// # Errors
///
/// When `store` does not parse.
pub fn with_lock(store: &[u8], lock: BuiltinLock) -> Result<Vec<u8>>
{
    let parsed =
        TrustStore::parse(store).map_err(|e| err!("the trust store does not parse ({e:?})"))?;
    let anchors: Vec<AnchorSpec<'_>> = parsed.anchors().map(AnchorSpec::from).collect();
    encode(parsed.security_floor(), lock, &anchors, parsed.revoked())
}

/// Encode a store of `anchors`, which are sorted by key id, and `revoked`,
/// under `lock`.
///
/// # Errors
///
/// When `TrustStore::encode` refuses them.
pub fn encode(
    security_floor: u32,
    lock: BuiltinLock,
    anchors: &[AnchorSpec<'_>],
    revoked: &[KeyId],
) -> Result<Vec<u8>>
{
    let refused = |e| err!("encoding the trust store ({e:?})");
    let mut out =
        vec![0u8; TrustStore::encoded_len(anchors.len(), revoked.len()).map_err(refused)?];
    TrustStore::encode(security_floor, lock, anchors, revoked, &mut out).map_err(refused)?;
    Ok(out)
}

/// The `N` bytes that `text`, exactly `2 * N` hex digits of either case,
/// names, as [`hex`] writes them; `None` for any other text, a sign among
/// its characters included.
pub fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]>
{
    let (pairs, []) = text.as_bytes().as_chunks::<2>()
    else
    {
        return None;
    };
    if pairs.len() != N
    {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut bytes = [0u8; N];
    for (byte, &[high, low]) in bytes.iter_mut().zip(pairs)
    {
        *byte = u8::try_from((digit(high)? << 4) | digit(low)?).ok()?;
    }
    Some(bytes)
}

/// `bytes` (a key id, a pin) in lower-case hex.
pub fn hex(bytes: &[u8]) -> String
{
    bytes.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests
{
    use objsig::{PublicKey, Role, key_id};

    use super::*;

    /// The test key whose every byte is `byte`, leaked.
    fn key(byte: u8) -> &'static PublicKey
    {
        Box::leak(Box::new([byte; objsig::composite::PUBLIC_KEY_LEN]))
    }

    /// An anchor of `key` that may certify every kind.
    fn anchor<'a>(key: &'a PublicKey, label: &'a str) -> AnchorSpec<'a>
    {
        AnchorSpec {
            key,
            usage: Usage {
                roles: RoleSet::ALL,
                certify: true,
            },
            local: false,
            machine_local: false,
            label,
        }
    }

    /// A store of `anchors`, sorted here, and `revoked`.
    fn store_of(floor: u32, mut anchors: Vec<AnchorSpec<'_>>, mut revoked: Vec<KeyId>) -> Vec<u8>
    {
        anchors.sort_by_key(|spec| key_id(spec.key));
        revoked.sort_unstable();
        encode(floor, BuiltinLock::NONE, &anchors, &revoked).unwrap()
    }

    /// The key ids of the anchors of the encoded `store`, its revoked ids
    /// and its floor.
    fn contents(store: &[u8]) -> (Vec<KeyId>, Vec<KeyId>, u32)
    {
        let store = TrustStore::parse(store).unwrap();
        let anchors = store.anchors().map(|anchor| anchor.key_id).collect();
        (anchors, store.revoked().to_vec(), store.security_floor())
    }

    /// `ids`, sorted.
    fn sorted(mut ids: Vec<KeyId>) -> Vec<KeyId>
    {
        ids.sort_unstable();
        ids
    }

    // Defect caught: a merge that drops an anchor or a revocation of either
    // store, lowers a floor, or emits anchors out of key-id order, which the
    // store's parser refuses.
    #[test]
    fn merging_unites_the_anchors_and_revocations_under_the_highest_floor()
    {
        let own = store_of(1, vec![anchor(key(1), "own")], vec![[9; 16]]);
        let shared = anchor(key(2), "shared");
        let deployer = store_of(
            5,
            vec![shared, anchor(key(3), "deployer")],
            vec![[8; 16], [9; 16]],
        );
        let merged = build(&own, Some((&deployer, StoreMode::Merge)), 1).unwrap();
        let ids = sorted(vec![key_id(key(1)), key_id(key(2)), key_id(key(3))]);
        assert_eq!(contents(&merged), (ids, vec![[8; 16], [9; 16]], 5));

        // The tree's version raises a lower floor, and an anchor both stores
        // hold alike is kept once.
        let again = store_of(0, vec![shared], Vec::new());
        let merged = build(&deployer, Some((&again, StoreMode::Merge)), 7).unwrap();
        let ids = sorted(vec![key_id(key(2)), key_id(key(3))]);
        assert_eq!(contents(&merged), (ids, vec![[8; 16], [9; 16]], 7));
    }

    // Defect caught: a raised store that drops an anchor or a revocation, so
    // the rollback case's newer bootloader refuses for another reason than
    // the floor, or one whose floor is not the one asked for.
    #[test]
    fn a_store_with_a_floor_keeps_its_anchors_and_revocations()
    {
        let ids = sorted(vec![key_id(key(1)), key_id(key(2))]);
        let store = store_of(
            1,
            vec![anchor(key(1), "own"), anchor(key(2), "deployer")],
            vec![[8; 16], [9; 16]],
        );
        let raised = with_floor(&store, 2).unwrap();
        assert_eq!(contents(&raised), (ids, vec![[8; 16], [9; 16]], 2));
    }

    // Defect caught: a replacing store that keeps the builder's own root,
    // which the deployer asked to stop trusting.
    #[test]
    fn replacing_keeps_the_deployers_store_alone()
    {
        let own = store_of(1, vec![anchor(key(1), "own")], Vec::new());
        let deployer = store_of(0, vec![anchor(key(3), "deployer")], vec![[8; 16]]);
        let replaced = build(&own, Some((&deployer, StoreMode::Replace)), 1).unwrap();
        assert_eq!(
            contents(&replaced),
            (vec![key_id(key(3))], vec![[8; 16]], 1)
        );
    }

    // Defect caught: one of two conflicting anchors of a key kept silently,
    // granting the key a usage one of the stores withheld.
    #[test]
    fn one_key_anchored_differently_by_two_stores_is_refused()
    {
        let own = store_of(1, vec![anchor(key(1), "own")], Vec::new());
        let mut narrow = anchor(key(1), "own");
        narrow.usage.certify = false;
        let deployer = store_of(1, vec![narrow], Vec::new());
        build(&own, Some((&deployer, StoreMode::Merge)), 1).unwrap_err();
    }

    // Defect caught: an added anchor kept with its own usage, so a key the
    // test means to trust for some roles verifies in every one; or an anchor
    // of the base store replaced by an added one.
    #[test]
    fn scoped_anchors_are_added_for_their_roles_alone()
    {
        let base = store_of(3, vec![anchor(key(1), "own")], vec![[9; 16]]);
        let other = store_of(1, vec![anchor(key(2), "other")], Vec::new());
        let config = RoleSet::of(&[Role::Configuration]);
        let scoped = with_scoped_anchors(&base, &[(&other, config)]).unwrap();
        let parsed = TrustStore::parse(&scoped).unwrap();
        assert_eq!(
            (parsed.security_floor(), parsed.revoked()),
            (3, &[[9; 16]][..])
        );
        let added = parsed.anchor(&key_id(key(2))).unwrap();
        assert_eq!(added.usage.roles, config);
        assert!(added.usage.certify);
        assert_eq!(
            parsed.anchor(&key_id(key(1))).unwrap().usage.roles,
            RoleSet::ALL
        );
        with_scoped_anchors(&base, &[(&base, config)]).unwrap_err();
    }

    // Defect caught: a store file of version 2, which an identity generated
    // before the built-in lock holds, refused; or one upgraded with another
    // lock than the least, or other anchors.
    #[test]
    fn a_version_2_store_file_reads_as_version_3_with_the_least_lock()
    {
        let current = store_of(4, vec![anchor(key(1), "own")], vec![[9; 16]]);
        let mut old = current.clone();
        old[8..10].copy_from_slice(&2u16.to_le_bytes());
        old.drain(18..21);
        assert_eq!(upgrade(&old).as_ref(), current.as_slice());
        assert!(matches!(upgrade(&current), Cow::Borrowed(_)));
        assert!(matches!(upgrade(b"short"), Cow::Borrowed(_)));
        let built = build(&old, None, 1).unwrap();
        assert_eq!(contents(&built), contents(&current));
    }

    // Defect caught: a merge that drops a field of either store's lock, so a
    // deployer's Secure Boot requirement or closed enrolment is lost.
    #[test]
    fn merging_takes_the_stricter_lock()
    {
        let own = with_lock(
            &store_of(1, vec![anchor(key(1), "own")], Vec::new()),
            BuiltinLock {
                secure_boot_required: true,
                ..BuiltinLock::NONE
            },
        )
        .unwrap();
        let deployer = with_lock(
            &store_of(1, vec![anchor(key(2), "deployer")], Vec::new()),
            BuiltinLock {
                enrolment: objsig::Enrolment::Closed,
                ..BuiltinLock::NONE
            },
        )
        .unwrap();
        let merged = build(&own, Some((&deployer, StoreMode::Merge)), 1).unwrap();
        assert_eq!(
            TrustStore::parse(&merged).unwrap().lock(),
            BuiltinLock {
                secure_boot_required: true,
                enrolment: objsig::Enrolment::Closed,
                debug_knobs_refused: false,
            }
        );
        let replaced = build(&own, Some((&deployer, StoreMode::Replace)), 1).unwrap();
        assert!(
            !TrustStore::parse(&replaced)
                .unwrap()
                .lock()
                .secure_boot_required
        );
    }

    // Defect caught: a deployer's file that is not a store ignored, so the
    // build embeds a store the deployer did not ask for.
    #[test]
    fn a_deployer_store_that_does_not_parse_is_refused()
    {
        let own = store_of(1, vec![anchor(key(1), "own")], Vec::new());
        build(&own, Some((b"not a store", StoreMode::Merge)), 1).unwrap_err();
        build(&own, Some((b"not a store", StoreMode::Replace)), 1).unwrap_err();
    }
}
