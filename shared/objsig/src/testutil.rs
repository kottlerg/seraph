// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/testutil.rs

//! Test fixtures: composite keys, and builders of stores and signed objects.
//!
//! The keys sign with [`crate::composite::sign`], whose halves are
//! `shared/crypto`'s signers, tested there against their reference vectors;
//! the tests here test the formats and the verifier's policy. A signature or
//! certificate a fixture builds is leaked, so a record spec can borrow it for
//! the life of the test process.

extern crate std;
use std::boxed::Box;
use std::sync::OnceLock;
use std::vec;
use std::vec::Vec;

use crate::attrs::Attributes;
use crate::cert::{self, CertificateBody, Version};
use crate::composite::{self, SEED_LEN};
use crate::store::{AnchorSpec, BuiltinLock, TrustStore};
use crate::trailer::{RecordSpec, encode_trailer, trailer_len};
use crate::{Arch, KeyId, PublicKey, Role, RoleSet, Signature, Usage, key_id};

/// `value`, leaked for the rest of the test process.
pub(crate) fn leak<T>(value: T) -> &'static T
{
    Box::leak(Box::new(value))
}

/// A composite key pair.
pub(crate) struct Key
{
    pub(crate) public: PublicKey,
    seed: [u8; SEED_LEN],
}

impl Key
{
    /// The key of a 64-byte seed, both halves' seeds.
    pub(crate) fn from_seed(seed: [u8; SEED_LEN]) -> Self
    {
        Self {
            public: composite::public_key(&seed),
            seed,
        }
    }

    pub(crate) fn id(&self) -> KeyId
    {
        key_id(&self.public)
    }

    /// The composite signature of `message`, leaked.
    pub(crate) fn sign(&self, message: &[u8]) -> &'static Signature
    {
        leak(composite::sign(&self.seed, message).unwrap())
    }
}

/// The fixed test keys: the trusted root, a signing key, a root no store
/// trusts, a second trusted root, and an intermediate the root certifies to
/// certify the signing key.
pub(crate) struct Keys
{
    pub(crate) root: Key,
    pub(crate) signer: Key,
    pub(crate) stranger: Key,
    pub(crate) second_root: Key,
    pub(crate) intermediate: Key,
}

pub(crate) fn keys() -> &'static Keys
{
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| Keys {
        root: Key::from_seed([1; SEED_LEN]),
        signer: Key::from_seed([2; SEED_LEN]),
        stranger: Key::from_seed([3; SEED_LEN]),
        second_root: Key::from_seed([4; SEED_LEN]),
        intermediate: Key::from_seed([5; SEED_LEN]),
    })
}

/// The usage of a root that certifies: every role, and `CERTIFY`. It signs
/// no record itself.
pub(crate) const ROOT: Usage = Usage {
    roles: RoleSet::ALL,
    certify: true,
};

/// The usage of a root that signs records directly: every role, without
/// `CERTIFY`.
pub(crate) const SIGNING_ROOT: Usage = Usage {
    roles: RoleSet::ALL,
    certify: false,
};

/// The usage of a machine's local root, the one an anchor marked
/// `MACHINE_LOCAL` may carry at its widest: the machine-local roles, and
/// `CERTIFY`.
pub(crate) const MACHINE_ROOT: Usage = Usage {
    roles: RoleSet::MACHINE_LOCAL,
    certify: true,
};

/// A store of `anchors` (sorted here) and `revoked` (sorted here).
pub(crate) fn store(floor: u32, anchors: &[(&Key, Usage)], revoked: &[KeyId]) -> Vec<u8>
{
    let mut specs: Vec<AnchorSpec<'_>> = anchors
        .iter()
        .map(|(key, usage)| AnchorSpec {
            key: &key.public,
            usage: *usage,
            local: true,
            machine_local: false,
            label: "test root",
        })
        .collect();
    specs.sort_by_key(|spec| key_id(spec.key));
    let mut revoked = revoked.to_vec();
    revoked.sort_unstable();
    let mut out = vec![0u8; TrustStore::encoded_len(specs.len(), revoked.len()).unwrap()];
    TrustStore::encode(floor, BuiltinLock::NONE, &specs, &revoked, &mut out).unwrap();
    out
}

/// The version-2 certificate body naming `issuer_key_id` as the issuer of
/// `subject`, of `usage`, at security versions `min` to `max`, with no
/// prefix.
pub(crate) fn body(
    issuer_key_id: KeyId,
    subject: &'static Key,
    usage: Usage,
    min: u32,
    max: u32,
) -> CertificateBody<'static>
{
    CertificateBody {
        version: Version::V2,
        subject_key: &subject.public,
        issuer_key_id,
        serial: 7,
        usage,
        min_security_version: min,
        max_security_version: max,
        prefix: b"",
    }
}

/// The certificate of `body` with `issuer`'s signature, leaked.
pub(crate) fn issue(issuer: &Key, body: &CertificateBody<'_>) -> &'static [u8]
{
    let mut signed = vec![0u8; cert::MAX_LEN];
    let len = body.encode_signed(&mut signed).unwrap();
    let mut out = vec![0u8; cert::MAX_LEN];
    let len = body.encode(issuer.sign(&signed[..len]), &mut out).unwrap();
    out.truncate(len);
    out.leak()
}

/// The encoded certificate `issuer` issues to the signing key `subject`,
/// leaked.
pub(crate) fn certify(
    issuer: &Key,
    subject: &'static Key,
    roles: RoleSet,
    min: u32,
    max: u32,
) -> &'static [u8]
{
    certify_as(issuer, issuer.id(), subject, roles, min, max)
}

/// The encoded certificate `issuer` signs for the signing key `subject`
/// naming `issuer_key_id` as its issuer, leaked.
pub(crate) fn certify_as(
    issuer: &Key,
    issuer_key_id: KeyId,
    subject: &'static Key,
    roles: RoleSet,
    min: u32,
    max: u32,
) -> &'static [u8]
{
    let usage = Usage {
        roles,
        certify: false,
    };
    issue(issuer, &body(issuer_key_id, subject, usage, min, max))
}

/// The encoded certificates `links`, back to back as a record carries a
/// chain, leaked.
pub(crate) fn chain(links: &[&[u8]]) -> &'static [u8]
{
    links.concat().leak()
}

/// The attributes of `body` with the set of `roles`, named `name`, for
/// x86-64.
pub(crate) fn attrs<'n>(
    body: &[u8],
    roles: &[Role],
    name: &'n [u8],
    security_version: u32,
) -> Attributes<'n>
{
    Attributes {
        body_len: u64::try_from(body.len()).unwrap(),
        security_version,
        roles: RoleSet::of(roles),
        arch: Arch::X86_64,
        body_hash: crypto::sha512(body),
        name,
    }
}

/// A record of `attrs` signed by `key`, with the encoded `certificates` of
/// its chain (empty when `key` is an anchor).
pub(crate) fn record<'n>(
    key: &Key,
    certificates: &'static [u8],
    attrs: Attributes<'n>,
) -> RecordSpec<'n>
{
    let mut signed = vec![0u8; attrs.encoded_len().unwrap()];
    attrs.encode(&mut signed).unwrap();
    RecordSpec {
        signer_key_id: key.id(),
        attrs,
        certificates,
        signature: key.sign(&signed),
    }
}

/// `body` followed by the trailer of `records`.
pub(crate) fn object(body: &[u8], records: &[RecordSpec<'_>]) -> Vec<u8>
{
    let len = trailer_len(records).unwrap();
    let mut out = body.to_vec();
    out.resize(body.len() + len, 0);
    encode_trailer(body, records, &mut out[body.len()..]).unwrap();
    out
}
