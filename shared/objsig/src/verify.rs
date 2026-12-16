// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/verify.rs

//! The verifier: an object passes on the first record that chains to an
//! anchor of the trust store and passes every check of the policy
//! ([docs/signing.md](../../../docs/signing.md) § Verification).

use crate::attrs::{Attributes, HASH_LEN};
use crate::cert::Certificate;
use crate::store::Anchor;
use crate::trailer::{Chain, MAX_CERTIFICATES, Record, split};
use crate::trust::Anchors;
use crate::{Arch, KeyId, ParseError, PublicKey, RoleSet, composite, key_id, prefix};

/// What the caller expects of the object it loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expectation<'a>
{
    /// The roles the caller accepts: the record's set must hold one of
    /// them.
    pub roles: RoleSet,
    /// The slot name or install path the caller is loading.
    pub name: &'a [u8],
    /// The architecture the caller runs.
    pub arch: Arch,
}

/// An object the verifier accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified<'a, 's>
{
    /// The body: the only bytes a loader uses.
    pub body: &'a [u8],
    /// The signed attributes of the record that passed.
    pub attrs: Attributes<'a>,
    /// The anchor the record chained to.
    pub anchor: Anchor<'s>,
}

/// Why the verifier refused an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The object does not parse; no record was checked.
    Parse(ParseError),
    /// No record chained to an anchor.
    Untrusted,
    /// A record chained to an anchor and failed a check: the failure of the
    /// first such record.
    Failed(RecordFailure),
}

/// The check a record that chained to an anchor failed, in the order the
/// verifier checks them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordFailure
{
    /// The record carries no certificate and its anchor's usage holds
    /// `CERTIFY`: a root that certifies signs no record.
    SignerCertifies,
    /// The record's first certificate was issued by an anchor without
    /// `CERTIFY`.
    IssuerCannotCertify,
    /// A certificate after the first does not name the key id of the
    /// previous certificate's subject key as its issuer.
    IssuerMismatch,
    /// The record's `signer_key_id` is not the key id of its last
    /// certificate's subject key.
    SignerMismatch,
    /// The anchor's key id, an intermediate's, or the signing key's is
    /// revoked.
    Revoked,
    /// The signing key may not sign every role of the signed set: the
    /// anchor's usage, or a certificate's of the chain, lacks one.
    KeyUsage,
    /// The signed set holds no role the caller accepts.
    Role,
    /// A certificate's prefix does not lie under its issuer's.
    PrefixNotUnder,
    /// A certificate carries a non-empty prefix and its usage holds a role
    /// but app, which the prefix does not constrain.
    Prefix,
    /// The signed name is not the caller's.
    Name,
    /// The caller's name lies outside a certificate's prefix, or, for an
    /// app's seal ([`crate::app::verify_seal`]), a group of the seal does
    /// (checked after the signature): a key certified under a prefix signs
    /// only the identifiers under it.
    NamePrefix,
    /// The signed architecture is not the caller's.
    Arch,
    /// The signed `body_len` is not the body's length.
    BodyLength,
    /// The signed `body_hash` is not the body's SHA-512.
    BodyHash,
    /// The signed security version is below the store's floor, and the
    /// signed set holds a release-line role, which the floor binds
    /// (`RoleSet::binds_floor`).
    SecurityFloor,
    /// The signed security version is outside a certificate's range.
    SecurityRange,
    /// A certificate's composite signature does not verify under its
    /// issuer's key, the anchor's or the intermediate's: either half, or
    /// both, is invalid.
    CertificateSignature,
    /// The record's composite signature does not verify under the signing
    /// key: either half, or both, is invalid.
    Signature,
    /// For an app's seal ([`crate::app::verify_seal`]), checked after the
    /// signature: the record's anchor is not the root the caller expects.
    Root,
}

/// Why a record did not pass.
enum Miss
{
    /// It chained to no anchor.
    Untrusted,
    /// It chained to an anchor and failed a check.
    Failed(RecordFailure),
}

/// Verify `object` against `store` and what the caller expects.
///
/// Every record is parsed first, and a parse error anywhere refuses the
/// object. The records are then checked in order, and the object passes on
/// the first that passes.
///
/// # Errors
///
/// A [`Refusal`]: the object's parse error, `Untrusted` when no record
/// chained to an anchor, or the failure of the first record that did.
pub fn verify<'a, 's>(
    object: &'a [u8],
    store: &impl Anchors<'s>,
    expect: &Expectation<'_>,
) -> Result<Verified<'a, 's>, Refusal>
{
    verify_cached(object, store, expect, &mut CertificateCache::new())
}

/// [`verify`], taking a certificate's signature as verified when `cache`
/// holds the certificate under the same issuer key, and adding each
/// certificate whose signature verifies to `cache`.
///
/// A caller that verifies several objects keeps one cache across them, so the
/// certificate every object of one signer carries is verified once. The
/// result is the one [`verify`] returns: the signature check is a function
/// of the issuer key and the certificate alone, and every other check is made
/// for every record.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_cached<'a, 's>(
    object: &'a [u8],
    store: &impl Anchors<'s>,
    expect: &Expectation<'_>,
    cache: &mut CertificateCache,
) -> Result<Verified<'a, 's>, Refusal>
{
    verify_with(object, store, expect, cache, |_, _, _| {
        Ok::<_, Skip<core::convert::Infallible>>(())
    })
    .map(|(verified, ())| verified)
    .map_err(|stop| match stop
    {
        Stop::Refused(refusal) => refusal,
        Stop::Caller(never) => match never {},
    })
}

/// Why [`verify_with`] stopped: the verifier's refusal, or the caller's
/// error, which refuses the object whatever later records hold.
pub(crate) enum Stop<E>
{
    Refused(Refusal),
    Caller(E),
}

/// Why the caller's check in [`verify_with`] did not take a record: it
/// passes the record over with the check it failed, or refuses the object.
pub(crate) enum Skip<E>
{
    Record(RecordFailure),
    Object(E),
}

/// [`verify_cached`], with `admit`, the caller's check of a record that
/// passed every check of the verifier, its signature last, given the body,
/// the record's anchor and its chain: `Ok` with what it took from the body
/// passes the record, [`Skip::Record`] passes it over with the check it
/// failed, and [`Skip::Object`] refuses the object. So bytes no anchored key
/// signed never reach the caller's parse ([`crate::app::verify_seal`]).
///
/// # Errors
///
/// [`Stop::Refused`] as [`verify`], the failure of a record passed over
/// by `admit` counted as its own; [`Stop::Caller`] with the error of
/// [`Skip::Object`].
pub(crate) fn verify_with<'a, 's, T, E>(
    object: &'a [u8],
    store: &impl Anchors<'s>,
    expect: &Expectation<'_>,
    cache: &mut CertificateCache,
    mut admit: impl FnMut(&'a [u8], &Anchor<'s>, &Chain<'a>) -> Result<T, Skip<E>>,
) -> Result<(Verified<'a, 's>, T), Stop<E>>
{
    let signed = split(object).map_err(|error| Stop::Refused(Refusal::Parse(error)))?;
    let body = signed.body();
    let hash = crypto::sha512(body);
    let mut first_failure = None;
    for record in signed.records()
    {
        let failure = match check(&record, body, &hash, store, expect, cache)
        {
            Ok(anchor) => match admit(body, &anchor, &record.certificates)
            {
                Ok(taken) =>
                {
                    let verified = Verified {
                        body,
                        attrs: record.attrs,
                        anchor,
                    };
                    return Ok((verified, taken));
                }
                Err(Skip::Record(failure)) => failure,
                Err(Skip::Object(error)) => return Err(Stop::Caller(error)),
            },
            Err(Miss::Failed(failure)) => failure,
            Err(Miss::Untrusted) => continue,
        };
        first_failure.get_or_insert(failure);
    }
    Err(Stop::Refused(
        first_failure.map_or(Refusal::Untrusted, Refusal::Failed),
    ))
}

/// Check one record; returns the anchor it chained to when it passes.
///
/// The checks run in the order of [`RecordFailure`]: the chain's links,
/// revocation, roles, prefixes, the caller's name and its place under the
/// prefixes, the architecture, the body,
/// the security version, then the composite verifications, each
/// certificate's under its issuer's key and the record's under the signing
/// key, which cost the most.
fn check<'s>(
    record: &Record<'_>,
    body: &[u8],
    hash: &[u8; HASH_LEN],
    store: &impl Anchors<'s>,
    expect: &Expectation<'_>,
    cache: &mut CertificateCache,
) -> Result<Anchor<'s>, Miss>
{
    let fail = Miss::Failed;
    let attrs = &record.attrs;
    let chain = &record.certificates;
    let anchor = anchor_of(record, store)?;
    let subjects = linked_subjects(record).map_err(fail)?;
    // Without a certificate the signing key is the anchor, so its id is the
    // anchor's; with certificates, signer_key_id is the last subject's.
    if store.is_revoked(&anchor.key_id) || subjects.iter().flatten().any(|id| store.is_revoked(id))
    {
        return Err(fail(RecordFailure::Revoked));
    }
    let usable = chain.iter().fold(anchor.usage.roles, |roles, link| {
        roles.intersection(link.body.usage.roles)
    });
    if !attrs.roles.is_subset(usable)
    {
        return Err(fail(RecordFailure::KeyUsage));
    }
    if !attrs.roles.meets(expect.roles)
    {
        return Err(fail(RecordFailure::Role));
    }
    if let Some(failure) = prefix_failure(chain)
    {
        return Err(fail(failure));
    }
    if attrs.name != expect.name
    {
        return Err(fail(RecordFailure::Name));
    }
    if !crate::app::lies_under_all(expect.name, chain.iter().map(|link| link.body.prefix))
    {
        return Err(fail(RecordFailure::NamePrefix));
    }
    if attrs.arch != expect.arch
    {
        return Err(fail(RecordFailure::Arch));
    }
    if u64::try_from(body.len()) != Ok(attrs.body_len)
    {
        return Err(fail(RecordFailure::BodyLength));
    }
    if attrs.body_hash != *hash
    {
        return Err(fail(RecordFailure::BodyHash));
    }
    if attrs.roles.binds_floor() && attrs.security_version < store.security_floor()
    {
        return Err(fail(RecordFailure::SecurityFloor));
    }
    if !chain
        .iter()
        .all(|link| link.body.allows(attrs.security_version))
    {
        return Err(fail(RecordFailure::SecurityRange));
    }
    // Each certificate under its issuer's key; what remains is the signing
    // key's, the anchor's own without a certificate.
    let mut signing_key = anchor.key;
    for link in chain.iter()
    {
        if !cache.verify(signing_key, link)
        {
            return Err(fail(RecordFailure::CertificateSignature));
        }
        signing_key = link.body.subject_key;
    }
    composite::verify(signing_key, record.signed, record.signature)
        .map_err(|_| fail(RecordFailure::Signature))?;
    Ok(anchor)
}

/// The anchor `record` chains to: with no certificate, the anchor whose key
/// id is `signer_key_id`, which lacks `CERTIFY`; with certificates, the
/// anchor that issued the first, which holds it.
///
/// # Errors
///
/// `Untrusted` when no anchor has that key id; `SignerCertifies` or
/// `IssuerCannotCertify` when the anchor's `CERTIFY` is not as above.
fn anchor_of<'s>(record: &Record<'_>, store: &impl Anchors<'s>) -> Result<Anchor<'s>, Miss>
{
    match record.certificates.first()
    {
        None =>
        {
            let anchor = store.anchor(&record.signer_key_id).ok_or(Miss::Untrusted)?;
            if anchor.usage.certify
            {
                return Err(Miss::Failed(RecordFailure::SignerCertifies));
            }
            Ok(anchor)
        }
        Some(first) =>
        {
            let anchor = store
                .anchor(&first.body.issuer_key_id)
                .ok_or(Miss::Untrusted)?;
            if !anchor.usage.certify
            {
                return Err(Miss::Failed(RecordFailure::IssuerCannotCertify));
            }
            Ok(anchor)
        }
    }
}

/// The key id of each certificate's subject key in `record`'s chain, in
/// order (the intermediate's, then the signing key's), once each certificate
/// after the first names the previous subject as its issuer and
/// `signer_key_id` names the last subject.
///
/// # Errors
///
/// `IssuerMismatch` or `SignerMismatch` for a link that does not join.
fn linked_subjects(record: &Record<'_>)
-> Result<[Option<KeyId>; MAX_CERTIFICATES], RecordFailure>
{
    let chain = &record.certificates;
    let mut subjects: [Option<KeyId>; MAX_CERTIFICATES] = [None; MAX_CERTIFICATES];
    for (id, link) in subjects.iter_mut().zip(chain.iter())
    {
        *id = Some(key_id(link.body.subject_key));
    }
    let linked = chain
        .iter()
        .skip(1)
        .zip(subjects.iter().flatten())
        .all(|(link, issuer)| link.body.issuer_key_id == *issuer);
    if !linked
    {
        return Err(RecordFailure::IssuerMismatch);
    }
    if subjects
        .iter()
        .flatten()
        .next_back()
        .is_some_and(|signer| *signer != record.signer_key_id)
    {
        return Err(RecordFailure::SignerMismatch);
    }
    Ok(subjects)
}

/// The prefix check `chain` fails, if any, at its first link that fails
/// one (`prefix::link_refusal`): `PrefixNotUnder` for a certificate's prefix
/// not under its issuer's, `Prefix` for a non-empty prefix on a certificate
/// whose usage holds a role but app.
fn prefix_failure(chain: &Chain<'_>) -> Option<RecordFailure>
{
    // An anchor carries no prefix, so the first certificate's lies under the
    // empty one, which holds every prefix.
    let mut issuer_prefix: &[u8] = &[];
    for link in chain.iter()
    {
        match prefix::link_refusal(link.body.prefix, link.body.usage.roles, issuer_prefix)
        {
            Some(prefix::LinkRefusal::NotUnder) => return Some(RecordFailure::PrefixNotUnder),
            Some(prefix::LinkRefusal::Roles) => return Some(RecordFailure::Prefix),
            None => issuer_prefix = link.body.prefix,
        }
    }
    None
}

/// How many certificates a [`CertificateCache`] holds: the two of a
/// three-key chain for each of four signing keys.
pub const CERTIFICATE_CACHE_LEN: usize = 8;

/// Certificates whose signature has verified, each with the issuer key it
/// verified under ([`verify_cached`]).
///
/// It holds [`CERTIFICATE_CACHE_LEN`] entries, the oldest replaced first.
/// An entry is the SHA-512 of the issuer key followed by the certificate's
/// encoding, 64 bytes, so the cache holds no copy of a 1,984-byte key or a
/// certificate of up to 5,474 bytes. Each certificate of a chain is held
/// under its own issuer's key: an intermediate's under the anchor's, and the
/// signing key's under the intermediate's. An entry matches only the same
/// issuer key and the same certificate, signed bytes and signature, unless
/// SHA-512 collides, on which every signature already rests. It holds no
/// trust decision: the anchor, `CERTIFY`, link, revocation, usage, prefix
/// and range checks are made for every record.
#[derive(Clone, Copy, Debug)]
pub struct CertificateCache
{
    entries: [Option<[u8; HASH_LEN]>; CERTIFICATE_CACHE_LEN],
    next: usize,
}

impl CertificateCache
{
    /// An empty cache.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: [None; CERTIFICATE_CACHE_LEN],
            next: 0,
        }
    }

    /// Whether `certificate`'s signature verifies under `issuer_key`: true
    /// at once for a pair the cache holds; otherwise verified, and held when
    /// it verifies.
    fn verify(&mut self, issuer_key: &PublicKey, certificate: &Certificate<'_>) -> bool
    {
        let entry = Some(Self::entry(issuer_key, certificate));
        if self.entries.contains(&entry)
        {
            return true;
        }
        if composite::verify(issuer_key, certificate.signed(), certificate.signature).is_err()
        {
            return false;
        }
        if let Some(slot) = self.entries.get_mut(self.next)
        {
            *slot = entry;
        }
        self.next = self.next.wrapping_add(1) % CERTIFICATE_CACHE_LEN;
        true
    }
}

impl CertificateCache
{
    /// The entry of `certificate` under `issuer_key`: the SHA-512 of the key
    /// followed by the certificate's encoding.
    fn entry(issuer_key: &PublicKey, certificate: &Certificate<'_>) -> [u8; HASH_LEN]
    {
        let mut state = crypto::Sha512::new();
        state.update(issuer_key);
        state.update(certificate.as_bytes());
        state.finalize()
    }
}

impl Default for CertificateCache
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec::Vec;

    use super::*;
    use crate::cert::{self, CertificateBody, Version};
    use crate::store::TrustStore;
    use crate::testutil::{
        Key, ROOT, SIGNING_ROOT, attrs, body, certify, certify_as, chain, issue, keys, leak,
        object, record, store,
    };
    use crate::trailer::RecordSpec;
    use crate::{Role, Usage};
    use crypto_testkit::rng::Rng;

    const BODY: &[u8] = b"\x7fELF the body of a service image, any bytes at all";
    const NAME: &[u8] = b"/system/services/svcmgr";

    const EXPECT: Expectation<'static> = Expectation {
        roles: RoleSet::of(&[Role::Service]),
        name: NAME,
        arch: Arch::X86_64,
    };

    /// The store that trusts the root alone, as a root that certifies,
    /// floor 0.
    fn root_store() -> Vec<u8>
    {
        store(0, &[(&keys().root, ROOT)], &[])
    }

    /// The store that trusts the root alone, as a root that signs records
    /// directly, floor 0.
    fn signing_store() -> Vec<u8>
    {
        store(0, &[(&keys().root, SIGNING_ROOT)], &[])
    }

    /// A service record signed by the root directly.
    fn direct(security_version: u32) -> RecordSpec<'static>
    {
        record(
            &keys().root,
            &[],
            attrs(BODY, &[Role::Service], NAME, security_version),
        )
    }

    /// A service record signed by the signing key, certified by the root
    /// for services and drivers at security versions 2 to 5.
    fn certified(security_version: u32) -> RecordSpec<'static>
    {
        let k = keys();
        let cert = certify(
            &k.root,
            &k.signer,
            RoleSet::of(&[Role::Service, Role::Driver]),
            2,
            5,
        );
        record(
            &k.signer,
            cert,
            attrs(BODY, &[Role::Service], NAME, security_version),
        )
    }

    /// The usage of a key that may sign `roles` and certify.
    const fn certifying(roles: RoleSet) -> Usage
    {
        Usage {
            roles,
            certify: true,
        }
    }

    /// The usage of a key that may sign `roles` and certify none.
    const fn signing(roles: RoleSet) -> Usage
    {
        Usage {
            roles,
            certify: false,
        }
    }

    /// The root's version-3 certificate of the intermediate, holding
    /// `CERTIFY`, for `roles` at security versions `min` to `max`, with
    /// `prefix`.
    fn intermediate(roles: RoleSet, min: u32, max: u32, prefix: &'static [u8]) -> &'static [u8]
    {
        let k = keys();
        let grant = CertificateBody {
            version: Version::V3,
            prefix,
            ..body(k.root.id(), &k.intermediate, certifying(roles), min, max)
        };
        issue(&k.root, &grant)
    }

    /// The certificate `issuer` signs for the signing key, naming the
    /// intermediate as its issuer, for services and drivers at security
    /// versions 2 to 5, with `prefix` (version 3 when it is not empty).
    fn leaf(issuer: &Key, prefix: &'static [u8]) -> &'static [u8]
    {
        let k = keys();
        let roles = RoleSet::of(&[Role::Service, Role::Driver]);
        let grant = CertificateBody {
            version: if prefix.is_empty()
            {
                Version::V2
            }
            else
            {
                Version::V3
            },
            prefix,
            ..body(k.intermediate.id(), &k.signer, signing(roles), 2, 5)
        };
        issue(issuer, &grant)
    }

    /// A service record of the signing key under the three-key chain of
    /// `links`.
    fn chained_by(links: &[&[u8]], security_version: u32) -> RecordSpec<'static>
    {
        record(
            &keys().signer,
            chain(links),
            attrs(BODY, &[Role::Service], NAME, security_version),
        )
    }

    /// A service record of the signing key, certified by the intermediate
    /// for services and drivers at security versions 2 to 5, which the root
    /// certifies for every role at 0 to 9.
    fn chained(security_version: u32) -> RecordSpec<'static>
    {
        let k = keys();
        chained_by(
            &[
                intermediate(RoleSet::ALL, 0, 9, b""),
                leaf(&k.intermediate, b""),
            ],
            security_version,
        )
    }

    /// A service record signed by a root no store trusts.
    fn stranger() -> RecordSpec<'static>
    {
        record(
            &keys().stranger,
            &[],
            attrs(BODY, &[Role::Service], NAME, 3),
        )
    }

    fn run(
        store_bytes: &[u8],
        records: &[RecordSpec<'_>],
        expect: &Expectation<'_>,
    ) -> Result<(), Refusal>
    {
        let store = TrustStore::parse(store_bytes).unwrap();
        let bytes = object(BODY, records);
        verify(&bytes, &store, expect).map(|verified| {
            assert_eq!(verified.body, BODY);
            assert_eq!(verified.anchor.key, &keys().root.public);
        })
    }

    fn failed(failure: RecordFailure) -> Result<(), Refusal>
    {
        Err(Refusal::Failed(failure))
    }

    #[test]
    fn passes_a_record_of_a_root()
    {
        let store_bytes = signing_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let bytes = object(BODY, &[direct(3)]);
        let verified = verify(&bytes, &store, &EXPECT).unwrap();
        assert_eq!(verified.body, BODY);
        assert_eq!(verified.attrs, direct(3).attrs);
        assert_eq!(verified.anchor.key_id, keys().root.id());
    }

    #[test]
    fn passes_a_record_of_a_certified_key()
    {
        assert_eq!(run(&root_store(), &[certified(2)], &EXPECT), Ok(()));
        assert_eq!(run(&root_store(), &[certified(5)], &EXPECT), Ok(()));
    }

    #[test]
    fn passes_on_any_one_record()
    {
        assert_eq!(
            run(&signing_store(), &[stranger(), direct(3)], &EXPECT),
            Ok(())
        );
        let wrong_name = record(&keys().root, &[], attrs(BODY, &[Role::Service], b"/x", 3));
        assert_eq!(
            run(
                &root_store(),
                &[wrong_name, stranger(), certified(3)],
                &EXPECT
            ),
            Ok(())
        );
        assert_eq!(
            run(
                &root_store(),
                &[stranger(), certified(1), chained(3)],
                &EXPECT
            ),
            Ok(())
        );
        // A second trusted root: either record passes alone.
        let both = store(
            0,
            &[(&keys().root, ROOT), (&keys().second_root, SIGNING_ROOT)],
            &[],
        );
        let second = record(
            &keys().second_root,
            &[],
            attrs(BODY, &[Role::Service], NAME, 3),
        );
        let store_view = TrustStore::parse(&both).unwrap();
        let bytes = object(BODY, &[second]);
        let verified = verify(&bytes, &store_view, &EXPECT).unwrap();
        assert_eq!(verified.anchor.key, &keys().second_root.public);
    }

    #[test]
    fn refuses_records_of_untrusted_roots()
    {
        assert_eq!(
            run(&root_store(), &[stranger()], &EXPECT),
            Err(Refusal::Untrusted)
        );
        let k = keys();
        let cert = certify(&k.stranger, &k.signer, RoleSet::ALL, 0, 9);
        let by_stranger = record(&k.signer, cert, attrs(BODY, &[Role::Service], NAME, 3));
        assert_eq!(
            run(&root_store(), &[stranger(), by_stranger], &EXPECT),
            Err(Refusal::Untrusted)
        );
    }

    #[test]
    fn reports_the_first_trusted_failure()
    {
        let store = signing_store();
        let wrong_name = record(&keys().root, &[], attrs(BODY, &[Role::Service], b"/x", 3));
        let wrong_role = record(&keys().root, &[], attrs(BODY, &[Role::Driver], NAME, 3));
        assert_eq!(
            run(&store, &[stranger(), wrong_name, wrong_role], &EXPECT),
            failed(RecordFailure::Name)
        );
        assert_eq!(
            run(&store, &[wrong_role, stranger(), wrong_name], &EXPECT),
            failed(RecordFailure::Role)
        );
    }

    #[test]
    fn refuses_a_certificate_of_a_root_without_certify()
    {
        let store_bytes = signing_store();
        assert_eq!(run(&store_bytes, &[direct(3)], &EXPECT), Ok(()));
        assert_eq!(
            run(&store_bytes, &[certified(3)], &EXPECT),
            failed(RecordFailure::IssuerCannotCertify)
        );
        assert_eq!(
            run(&store_bytes, &[chained(3)], &EXPECT),
            failed(RecordFailure::IssuerCannotCertify)
        );
    }

    // Defect caught: a root that certifies signing a record itself, so it
    // cannot be kept offline by the check, whether its usage holds the
    // record's roles or not.
    #[test]
    fn refuses_a_record_a_root_that_certifies_signs()
    {
        assert_eq!(
            run(&root_store(), &[direct(3)], &EXPECT),
            failed(RecordFailure::SignerCertifies)
        );
        let drivers = Usage {
            roles: RoleSet::of(&[Role::Driver]),
            certify: true,
        };
        let narrow = store(0, &[(&keys().root, drivers)], &[]);
        assert_eq!(
            run(&narrow, &[direct(3)], &EXPECT),
            failed(RecordFailure::SignerCertifies)
        );
        assert_eq!(run(&root_store(), &[certified(3)], &EXPECT), Ok(()));
    }

    #[test]
    fn refuses_a_signer_id_other_than_the_subject_key()
    {
        let mut spec = certified(3);
        spec.signer_key_id = keys().root.id();
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::SignerMismatch)
        );
    }

    #[test]
    fn refuses_a_revoked_root_or_signing_key()
    {
        let k = keys();
        let revoked_root = [k.root.id()];
        let revoked_signer = [k.signer.id(), [0xff; 16]];
        let revoked_intermediate = [k.intermediate.id()];
        let signing = |revoked: &[KeyId]| store(0, &[(&k.root, SIGNING_ROOT)], revoked);
        let certifying = |revoked: &[KeyId]| store(0, &[(&k.root, ROOT)], revoked);
        assert_eq!(
            run(&signing(&revoked_root), &[direct(3)], &EXPECT),
            failed(RecordFailure::Revoked)
        );
        for spec in [certified(3), chained(3)]
        {
            assert_eq!(
                run(&certifying(&revoked_root), &[spec], &EXPECT),
                failed(RecordFailure::Revoked)
            );
            assert_eq!(
                run(&certifying(&revoked_signer), &[spec], &EXPECT),
                failed(RecordFailure::Revoked)
            );
        }
        assert_eq!(
            run(&signing(&revoked_signer), &[direct(3)], &EXPECT),
            Ok(())
        );
        assert_eq!(
            run(&certifying(&revoked_intermediate), &[chained(3)], &EXPECT),
            failed(RecordFailure::Revoked)
        );
        assert_eq!(
            run(&certifying(&revoked_intermediate), &[certified(3)], &EXPECT),
            Ok(())
        );
    }

    #[test]
    fn refuses_a_role_the_key_may_not_sign()
    {
        let k = keys();
        let programs = RoleSet::of(&[Role::Program]);
        let narrow = |certify| {
            store(
                0,
                &[(
                    &k.root,
                    Usage {
                        roles: programs,
                        certify,
                    },
                )],
                &[],
            )
        };
        assert_eq!(
            run(&narrow(false), &[direct(3)], &EXPECT),
            failed(RecordFailure::KeyUsage)
        );
        // The certificates allow services, but the anchor does not.
        for spec in [certified(3), chained(3)]
        {
            assert_eq!(
                run(&narrow(true), &[spec], &EXPECT),
                failed(RecordFailure::KeyUsage)
            );
        }
        // The issuer allows services, but the certificate does not.
        let drivers = certify(&k.root, &k.signer, RoleSet::of(&[Role::Driver]), 0, 9);
        let spec = record(&k.signer, drivers, attrs(BODY, &[Role::Service], NAME, 3));
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::KeyUsage)
        );
        // The anchor and the signing key's certificate allow services, but
        // the intermediate's does not: each link narrows the roles.
        let spec = chained_by(
            &[
                intermediate(programs, 0, 9, b""),
                leaf(&k.intermediate, b""),
            ],
            3,
        );
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::KeyUsage)
        );
    }

    #[test]
    fn refuses_what_the_caller_does_not_expect()
    {
        let store = signing_store();
        let drivers = Expectation {
            roles: RoleSet::of(&[Role::Driver, Role::Program]),
            ..EXPECT
        };
        assert_eq!(
            run(&store, &[direct(3)], &drivers),
            failed(RecordFailure::Role)
        );
        let other_name = Expectation {
            name: b"/system/services/svcmgr2",
            ..EXPECT
        };
        assert_eq!(
            run(&store, &[direct(3)], &other_name),
            failed(RecordFailure::Name)
        );
        let riscv = Expectation {
            arch: Arch::Riscv64,
            ..EXPECT
        };
        assert_eq!(
            run(&store, &[direct(3)], &riscv),
            failed(RecordFailure::Arch)
        );
    }

    /// A record of several roles needs every one in the key's usage: one
    /// role the key may not sign refuses it, whichever role the caller
    /// asks for.
    #[test]
    fn refuses_a_set_one_role_of_which_the_key_may_not_sign()
    {
        let k = keys();
        let both = &[Role::Service, Role::BootModule];
        let services = Usage {
            roles: RoleSet::of(&[Role::Service]),
            certify: false,
        };
        let narrow = store(0, &[(&k.root, services)], &[]);
        let spec = record(&k.root, &[], attrs(BODY, both, NAME, 3));
        assert_eq!(
            run(&narrow, &[spec], &EXPECT),
            failed(RecordFailure::KeyUsage)
        );
        assert_eq!(run(&signing_store(), &[spec], &EXPECT), Ok(()));
        // The certificate allows services and drivers, not boot modules.
        let cert = certify(
            &k.root,
            &k.signer,
            RoleSet::of(&[Role::Service, Role::Driver]),
            0,
            9,
        );
        let spec = record(&k.signer, cert, attrs(BODY, both, NAME, 3));
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::KeyUsage)
        );
    }

    /// A record of several roles passes for a caller whose set meets its
    /// own, in any one of them, and only for such a caller.
    #[test]
    fn accepts_a_caller_whose_set_meets_the_records()
    {
        let spec = record(
            &keys().root,
            &[],
            attrs(BODY, &[Role::Service, Role::BootModule], NAME, 3),
        );
        for accepted in [
            &[Role::Service][..],
            &[Role::BootModule],
            &[Role::Driver, Role::Service],
            &[Role::Service, Role::BootModule],
        ]
        {
            let expect = Expectation {
                roles: RoleSet::of(accepted),
                ..EXPECT
            };
            assert_eq!(
                run(&signing_store(), &[spec], &expect),
                Ok(()),
                "{accepted:?}"
            );
        }
        for refused in [&[Role::Driver, Role::Program][..], &[Role::Init], &[]]
        {
            let expect = Expectation {
                roles: RoleSet::of(refused),
                ..EXPECT
            };
            assert_eq!(
                run(&signing_store(), &[spec], &expect),
                failed(RecordFailure::Role),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn refuses_a_record_of_another_body()
    {
        let k = keys();
        let mut longer = attrs(BODY, &[Role::Service], NAME, 3);
        longer.body_len += 1;
        assert_eq!(
            run(&signing_store(), &[record(&k.root, &[], longer)], &EXPECT),
            failed(RecordFailure::BodyLength)
        );
        let mut other = BODY.to_vec();
        other[0] ^= 1;
        let spec = record(&k.root, &[], attrs(&other, &[Role::Service], NAME, 3));
        assert_eq!(
            run(&signing_store(), &[spec], &EXPECT),
            failed(RecordFailure::BodyHash)
        );
    }

    #[test]
    fn refuses_a_security_version_out_of_bounds()
    {
        let k = keys();
        let floor_4 = |usage| store(4, &[(&k.root, usage)], &[]);
        assert_eq!(
            run(&floor_4(SIGNING_ROOT), &[direct(3)], &EXPECT),
            failed(RecordFailure::SecurityFloor)
        );
        assert_eq!(run(&floor_4(SIGNING_ROOT), &[direct(4)], &EXPECT), Ok(()));
        for spec in [certified(3), chained(3)]
        {
            assert_eq!(
                run(&floor_4(ROOT), &[spec], &EXPECT),
                failed(RecordFailure::SecurityFloor)
            );
        }
        for spec in [certified(1), certified(6), chained(1), chained(6)]
        {
            assert_eq!(
                run(&root_store(), &[spec], &EXPECT),
                failed(RecordFailure::SecurityRange)
            );
        }
        // The signing key's certificate allows 2 to 5, the intermediate's 0
        // to 3: the version lies in every certificate's range or none.
        let narrow = |security_version| {
            chained_by(
                &[
                    intermediate(RoleSet::ALL, 0, 3, b""),
                    leaf(&k.intermediate, b""),
                ],
                security_version,
            )
        };
        assert_eq!(run(&root_store(), &[narrow(3)], &EXPECT), Ok(()));
        assert_eq!(
            run(&root_store(), &[narrow(4)], &EXPECT),
            failed(RecordFailure::SecurityRange)
        );
    }

    #[test]
    fn refuses_a_bad_certificate_signature()
    {
        let k = keys();
        let tampered = with_certificate_byte_flipped(certified(3), 0);
        assert_eq!(
            run(&root_store(), &[tampered], &EXPECT),
            failed(RecordFailure::CertificateSignature)
        );
        // A certificate the stranger signed that names the root as issuer.
        let forged = certify_as(&k.stranger, k.root.id(), &k.signer, RoleSet::ALL, 0, 9);
        let spec = record(&k.signer, forged, attrs(BODY, &[Role::Service], NAME, 3));
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::CertificateSignature)
        );
        // In a chain, the intermediate's certificate tampered, and the
        // signing key's signed by the stranger naming the intermediate.
        let tampered = with_certificate_byte_flipped(chained(3), 0);
        assert_eq!(
            run(&root_store(), &[tampered], &EXPECT),
            failed(RecordFailure::CertificateSignature)
        );
        let spec = chained_by(
            &[
                intermediate(RoleSet::ALL, 0, 9, b""),
                leaf(&k.stranger, b""),
            ],
            3,
        );
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::CertificateSignature)
        );
        // The signing key's certificate signed by the root, which it does
        // not name: verified under the intermediate's key, it fails.
        let spec = chained_by(
            &[intermediate(RoleSet::ALL, 0, 9, b""), leaf(&k.root, b"")],
            3,
        );
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::CertificateSignature)
        );
    }

    // Defect caught: a chain whose second certificate another key issued,
    // or whose record names another signer, taken as linked.
    #[test]
    fn refuses_a_chain_whose_links_do_not_join()
    {
        let k = keys();
        // The signing key's certificate names the root as its issuer.
        let skipped = certify_as(&k.intermediate, k.root.id(), &k.signer, RoleSet::ALL, 0, 9);
        let spec = chained_by(&[intermediate(RoleSet::ALL, 0, 9, b""), skipped], 3);
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::IssuerMismatch)
        );
        // The record names the intermediate, not the signing key.
        let mut spec = chained(3);
        spec.signer_key_id = k.intermediate.id();
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::SignerMismatch)
        );
    }

    #[test]
    fn passes_a_record_of_a_three_key_chain()
    {
        assert_eq!(run(&root_store(), &[chained(2)], &EXPECT), Ok(()));
        assert_eq!(run(&root_store(), &[chained(5)], &EXPECT), Ok(()));
        // A version-2 intermediate certificate: a certificate's version is
        // not its place in the chain.
        let k = keys();
        let v2 = issue(&k.root, &body(k.root.id(), &k.intermediate, ROOT, 0, 9));
        let spec = chained_by(&[v2, leaf(&k.intermediate, b"")], 3);
        assert_eq!(run(&root_store(), &[spec], &EXPECT), Ok(()));
    }

    // Defect caught: a non-empty prefix taken on a certificate whose usage
    // holds a role it does not constrain, so the prefix would read as a
    // limit on a service or a configuration key that it is not.
    #[test]
    fn refuses_a_prefix_beside_a_role_but_app()
    {
        let k = keys();
        let refuse = |links: &[&[u8]], failure| {
            assert_eq!(
                run(&root_store(), &[chained_by(links, 3)], &EXPECT),
                failed(failure),
                "{links:?}"
            );
        };
        // On a certificate for every role, and on one for services and
        // drivers under an issuer that carries none.
        let org = intermediate(RoleSet::ALL, 0, 9, b"org.example");
        refuse(
            &[org, leaf(&k.intermediate, b"org.example.signing")],
            RecordFailure::Prefix,
        );
        let open = intermediate(RoleSet::ALL, 0, 9, b"");
        refuse(
            &[open, leaf(&k.intermediate, b"org")],
            RecordFailure::Prefix,
        );
        // A signing key's prefix under an anchor, which carries none.
        let grant = CertificateBody {
            version: Version::V3,
            prefix: b"org",
            ..body(k.root.id(), &k.signer, SIGNING_ROOT, 0, 9)
        };
        let spec = record(
            &k.signer,
            issue(&k.root, &grant),
            attrs(BODY, &[Role::Service], NAME, 3),
        );
        assert_eq!(
            run(&root_store(), &[spec], &EXPECT),
            failed(RecordFailure::Prefix)
        );
        // An app-only certificate that carries one, under an intermediate
        // that grants app beside service, is refused at the intermediate.
        let wide = intermediate(RoleSet::of(&[Role::App, Role::Service]), 0, 9, b"org");
        let spec = app_record(&[wide, app_leaf(b"org.example")]);
        assert_eq!(
            run(&root_store(), &[spec], &APP),
            failed(RecordFailure::Prefix)
        );
    }

    // Defect caught: a prefix refused on a chain of app-only certificates,
    // which an app's signer is issued, so no app could be signed; or a
    // certificate's prefix that escapes its issuer's taken, so an
    // intermediate certifies identifiers its root did not grant it.
    #[test]
    fn takes_an_app_only_chain_whose_prefixes_lie_under_their_issuers()
    {
        let app = RoleSet::of(&[Role::App]);
        let org = intermediate(app, 0, 9, b"org.example");
        for prefix in [&b"org.example"[..], b"org.example.app"]
        {
            let spec = app_record(&[org, app_leaf(prefix)]);
            assert_eq!(run(&root_store(), &[spec], &APP), Ok(()), "{prefix:?}");
        }
        // A link whose prefix escapes its issuer's; an empty prefix holds
        // every identifier, so it is wider than its issuer's.
        for prefix in [&b"org.other"[..], b"org.examples", b""]
        {
            let spec = app_record(&[org, app_leaf(prefix)]);
            assert_eq!(
                run(&root_store(), &[spec], &APP),
                failed(RecordFailure::PrefixNotUnder),
                "{prefix:?}"
            );
        }
        // A chain whose prefix excludes the signed name.
        let spec = app_record(&[org, app_leaf(b"org.example.tool")]);
        assert_eq!(
            run(&root_store(), &[spec], &APP),
            failed(RecordFailure::NamePrefix)
        );
    }

    /// The body of the seal of `identifier` in `groups`, with no entry and no
    /// line.
    fn seal_body(identifier: &[u8], groups: &[&[u8]]) -> Vec<u8>
    {
        let spec = crate::app::SealSpec {
            library: false,
            identifier,
            version: b"1",
            groups,
            entries: &[],
            contents: crate::app::listing::ContentsSpec::Inline(&[]),
        };
        let mut out = [0u8; 1024];
        let len = crate::app::seal::encode_root(&spec, &mut out).unwrap();
        out[..len].to_vec()
    }

    /// The app-only chain of prefixes `org.example` and `leaf`.
    fn app_chain(leaf: &'static [u8]) -> &'static [u8]
    {
        let org = intermediate(RoleSet::of(&[Role::App]), 0, 9, b"org.example");
        chain(&[org, app_leaf(leaf)])
    }

    /// Verify the seal of `identifier` in `groups`, signed under `name` by
    /// one record for each chain of `leaves` (`app_chain`), as the seal of
    /// `expected`.
    fn verify_seal(
        identifier: &[u8],
        groups: &[&[u8]],
        name: &[u8],
        leaves: &[&'static [u8]],
        expected: &[u8],
    ) -> Result<KeyId, crate::app::SealRefusal>
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let body = seal_body(identifier, groups);
        let records: Vec<_> = leaves
            .iter()
            .map(|leaf| {
                record(
                    &keys().signer,
                    app_chain(leaf),
                    attrs(&body, &[Role::App], name, 3),
                )
            })
            .collect();
        let bytes = object(&body, &records);
        let admitted = crate::app::verify_seal(
            &bytes,
            &store,
            &crate::enrol::pin(&keys().root.public),
            expected,
            Arch::X86_64,
            &mut CertificateCache::new(),
        )?;
        assert_eq!(admitted.seal.identifier, identifier);
        assert_eq!(admitted.verified.body, &body[..]);
        Ok(admitted.verified.anchor.key_id)
    }

    // Defect caught: a seal taken with an identifier or a group outside a
    // prefix of the chain that signed it, matched inside a component, or
    // under a record signed for another identifier.
    #[test]
    fn a_seal_verifies_under_the_prefixes_of_its_records_chain()
    {
        use crate::app::{AppError, SealRefusal};
        let app: &'static [u8] = b"org.example.app";
        let refused = |failure| Err(SealRefusal::Verify(Refusal::Failed(failure)));
        assert_eq!(
            verify_seal(app, &[], app, &[app], app),
            Ok(keys().root.id())
        );
        let tool = b"org.example.app.tool";
        assert_eq!(
            verify_seal(tool, &[b"org.example.app.share"], tool, &[app], tool),
            Ok(keys().root.id())
        );
        for outside in [&b"org.example.apps"[..], b"org.example.other"]
        {
            assert_eq!(
                verify_seal(outside, &[], outside, &[app], outside),
                refused(RecordFailure::NamePrefix),
                "{outside:?}"
            );
        }
        assert_eq!(
            verify_seal(app, &[b"org.example.share"], app, &[app], app),
            refused(RecordFailure::NamePrefix)
        );
        let x = b"org.example.app.x";
        assert_eq!(
            verify_seal(app, &[], x, &[app], app),
            refused(RecordFailure::Name)
        );
        // A record signed for the identifier expected, over a root that names
        // another.
        assert_eq!(
            verify_seal(app, &[], x, &[app], x),
            Err(SealRefusal::Seal(AppError::Name))
        );
    }

    // Defect caught: a seal refused because a record whose chain's prefix
    // excludes its identifier, or one of its groups, comes before one that
    // keeps the rule, so another party's record, or a hostile one, on the same
    // seal blocks the app.
    #[test]
    fn a_record_outside_its_prefix_is_passed_over()
    {
        let app: &'static [u8] = b"org.example.app";
        let other: &'static [u8] = b"org.example.other";
        let refused = Err(crate::app::SealRefusal::Verify(Refusal::Failed(
            RecordFailure::NamePrefix,
        )));
        assert_eq!(
            verify_seal(app, &[], app, &[other, app], app),
            Ok(keys().root.id())
        );
        assert_eq!(verify_seal(app, &[], app, &[other], app), refused);
        // The first chain holds the identifier and not the group; the second,
        // under `org.example` alone, holds both.
        let groups: &[&[u8]] = &[b"org.example.share"];
        let org: &'static [u8] = b"org.example";
        assert_eq!(
            verify_seal(app, groups, app, &[app, org], app),
            Ok(keys().root.id())
        );
        assert_eq!(verify_seal(app, groups, app, &[app], app), refused);
    }

    // Defect caught: a seal refused because a record of another trusted root,
    // which co-signs it, comes before the record of the root the caller
    // expects, or taken on that other root's record.
    #[test]
    fn a_record_of_another_root_is_passed_over()
    {
        use crate::app::SealRefusal;
        let app: &'static [u8] = b"org.example.app";
        let k = keys();
        let store_bytes = store(0, &[(&k.root, ROOT), (&k.second_root, SIGNING_ROOT)], &[]);
        let store = TrustStore::parse(&store_bytes).unwrap();
        let body = seal_body(app, &[]);
        let other = record(&k.second_root, &[], attrs(&body, &[Role::App], app, 3));
        let ours = record(
            &k.signer,
            app_chain(app),
            attrs(&body, &[Role::App], app, 3),
        );
        let verify = |records: &[RecordSpec<'_>], root: &crate::enrol::Pin| {
            crate::app::verify_seal(
                &object(&body, records),
                &store,
                root,
                app,
                Arch::X86_64,
                &mut CertificateCache::new(),
            )
            .map(|admitted| admitted.verified.anchor.key_id)
        };
        let pin = crate::enrol::pin(&k.root.public);
        assert_eq!(verify(&[other, ours], &pin), Ok(k.root.id()));
        assert_eq!(
            verify(&[other], &pin),
            Err(SealRefusal::Verify(Refusal::Failed(RecordFailure::Root)))
        );
        let second = crate::enrol::pin(&k.second_root.public);
        assert_eq!(verify(&[ours, other], &second), Ok(k.second_root.id()));
    }

    // Defect caught: bytes no anchored key signed parsed as a seal root, or a
    // signed root that does not parse taken as a refusal of one record and
    // not of the object.
    #[test]
    fn a_seal_root_is_parsed_only_once_a_record_verifies()
    {
        use crate::app::{AppError, SealRefusal};
        let app: &'static [u8] = b"org.example.app";
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let body = b"a signed body that is no seal root";
        let verify = |name: &[u8]| {
            let spec = record(
                &keys().signer,
                app_chain(app),
                attrs(body, &[Role::App], name, 3),
            );
            let bytes = object(body, &[spec]);
            crate::app::verify_seal(
                &bytes,
                &store,
                &crate::enrol::pin(&keys().root.public),
                app,
                Arch::X86_64,
                &mut CertificateCache::new(),
            )
            .map(|admitted| admitted.verified.attrs.security_version)
        };
        assert_eq!(
            verify(b"org.example.app.x"),
            Err(SealRefusal::Verify(Refusal::Failed(RecordFailure::Name)))
        );
        assert_eq!(verify(app), Err(SealRefusal::Seal(AppError::Tag)));
    }

    /// The identifier the app records of these tests sign.
    const APP_NAME: &[u8] = b"org.example.app";

    /// The expectation of an app's seal of `APP_NAME`.
    const APP: Expectation<'static> = Expectation {
        roles: RoleSet::of(&[Role::App]),
        name: APP_NAME,
        arch: Arch::X86_64,
    };

    /// The certificate the intermediate signs for the signing key, for apps
    /// alone at security versions 2 to 5, with `prefix`.
    fn app_leaf(prefix: &'static [u8]) -> &'static [u8]
    {
        let k = keys();
        let grant = CertificateBody {
            version: Version::V3,
            prefix,
            ..body(
                k.intermediate.id(),
                &k.signer,
                signing(RoleSet::of(&[Role::App])),
                2,
                5,
            )
        };
        issue(&k.intermediate, &grant)
    }

    /// An app's seal of `NAME` by the signing key at security version 3,
    /// chained by `links`.
    fn app_record(links: &[&[u8]]) -> RecordSpec<'static>
    {
        record(
            &keys().signer,
            chain(links),
            attrs(BODY, &[Role::App], APP_NAME, 3),
        )
    }

    // Defect caught: the floor applied to a record of roles outside the
    // release line, which a machine's or an owner's signer signs at a
    // version of its own, or not applied to a set that holds a release-line
    // role beside such roles, which would let a stale service pass under a
    // second role.
    #[test]
    fn binds_the_floor_on_release_line_roles_alone()
    {
        let k = keys();
        let floor_4 = store(4, &[(&k.root, SIGNING_ROOT)], &[]);
        for roles in [
            &[Role::App][..],
            &[Role::MachineConfiguration],
            &[Role::OwnerTrust],
            &[Role::BootConfiguration],
            &[Role::MachineConfiguration, Role::BootConfiguration],
        ]
        {
            let expect = Expectation {
                roles: RoleSet::of(roles),
                ..EXPECT
            };
            let spec = record(&k.root, &[], attrs(BODY, roles, NAME, 1));
            assert_eq!(run(&floor_4, &[spec], &expect), Ok(()), "{roles:?}");
        }
        for roles in [
            &[Role::Service, Role::MachineConfiguration][..],
            &[Role::Configuration, Role::BootConfiguration],
            &[Role::Data, Role::OwnerTrust],
        ]
        {
            let expect = Expectation {
                roles: RoleSet::of(roles),
                ..EXPECT
            };
            let spec = record(&k.root, &[], attrs(BODY, roles, NAME, 1));
            assert_eq!(
                run(&floor_4, &[spec], &expect),
                failed(RecordFailure::SecurityFloor),
                "{roles:?}"
            );
        }
    }

    /// The cache entry of the certificate of a record that passes, under
    /// the root's key.
    fn held(security_version: u32) -> [u8; HASH_LEN]
    {
        let cert = Certificate::parse(certified(security_version).certificates).unwrap();
        CertificateCache::entry(&keys().root.public, &cert)
    }

    /// The record of `spec` with its first certificate's signature byte
    /// `at` flipped.
    fn with_certificate_byte_flipped(spec: RecordSpec<'static>, at: usize) -> RecordSpec<'static>
    {
        let mut certificates = spec.certificates.to_vec();
        let version = Version::of_domain(certificates.first_chunk().unwrap()).unwrap();
        certificates[version.signed_len() + at] ^= 1;
        RecordSpec {
            certificates: certificates.leak(),
            ..spec
        }
    }

    #[test]
    fn a_cache_holds_each_certificate_that_verifies_and_only_those()
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let mut cache = CertificateCache::new();
        let bytes = object(BODY, &[certified(3)]);
        verify_cached(&bytes, &store, &EXPECT, &mut cache).unwrap();
        assert_eq!(cache.entries[0], Some(held(3)));
        // The same certificate with another signature is no match, and is
        // refused and not held.
        let tampered = with_certificate_byte_flipped(certified(3), 0);
        let bytes = object(BODY, &[tampered]);
        assert_eq!(
            verify_cached(&bytes, &store, &EXPECT, &mut cache).map(|_| ()),
            failed(RecordFailure::CertificateSignature)
        );
        assert_eq!(cache.entries[1], None);
        // The held certificate under another issuer key is no match.
        let cert = Certificate::parse(certified(3).certificates).unwrap();
        assert!(!cache.verify(&keys().second_root.public, &cert));
        assert!(cache.verify(&keys().root.public, &cert));
    }

    // Defect caught: a chain's certificate held under another key than its
    // issuer's, which a later record of another chain could then match.
    #[test]
    fn a_cache_holds_each_certificate_of_a_chain_under_its_issuer()
    {
        let k = keys();
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let mut cache = CertificateCache::new();
        let spec = chained(3);
        let bytes = object(BODY, &[spec]);
        verify_cached(&bytes, &store, &EXPECT, &mut cache).unwrap();
        let (first, second) = spec.certificates.split_at(cert::LEN_V3);
        let first = Certificate::parse(first).unwrap();
        let second = Certificate::parse(second).unwrap();
        assert_eq!(
            cache.entries[0],
            Some(CertificateCache::entry(&k.root.public, &first))
        );
        assert_eq!(
            cache.entries[1],
            Some(CertificateCache::entry(&k.intermediate.public, &second))
        );
        assert_eq!(cache.entries[2], None);
    }

    #[test]
    fn a_held_certificate_is_not_verified_again()
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let tampered = with_certificate_byte_flipped(certified(3), 0);
        let bytes = object(BODY, &[tampered]);
        // A cache that holds the pair answers for it without the signature
        // check, which this signature would fail.
        let mut cache = CertificateCache::new();
        let cert = Certificate::parse(tampered.certificates).unwrap();
        cache.entries[0] = Some(CertificateCache::entry(&keys().root.public, &cert));
        verify_cached(&bytes, &store, &EXPECT, &mut cache).unwrap();
        assert_eq!(
            verify(&bytes, &store, &EXPECT).map(|_| ()),
            failed(RecordFailure::CertificateSignature)
        );
    }

    #[test]
    fn a_full_cache_replaces_its_oldest_certificate()
    {
        let k = keys();
        let issued: Vec<Certificate<'_>> = (9u32..)
            .take(CERTIFICATE_CACHE_LEN + 1)
            .map(|max| {
                Certificate::parse(certify(&k.root, &k.signer, RoleSet::ALL, 0, max)).unwrap()
            })
            .collect();
        let mut cache = CertificateCache::new();
        for cert in &issued
        {
            assert!(cache.verify(&k.root.public, cert));
        }
        let entry = |cert| CertificateCache::entry(&k.root.public, cert);
        let held: Vec<_> = cache.entries.iter().flatten().copied().collect();
        assert_eq!(held.len(), CERTIFICATE_CACHE_LEN);
        assert!(!held.contains(&entry(&issued[0])));
        assert!(issued[1..].iter().all(|cert| held.contains(&entry(cert))));
    }

    /// The refusal test of a record's composite signature: a record whose
    /// signature has either half invalid, the other half valid, is refused.
    #[test]
    fn refuses_a_record_signature_with_either_half_invalid()
    {
        for at in [0, 63, 64, 64 + 1700, crate::trailer::SIGNATURE_LEN - 1]
        {
            for (store_bytes, spec) in [
                (signing_store(), direct(3)),
                (root_store(), certified(3)),
                (root_store(), chained(3)),
            ]
            {
                let mut signature = *spec.signature;
                signature[at] ^= 0x10;
                let tampered = RecordSpec {
                    signature: leak(signature),
                    ..spec
                };
                assert_eq!(
                    run(&store_bytes, &[tampered], &EXPECT),
                    failed(RecordFailure::Signature),
                    "byte {at}"
                );
            }
        }
    }

    /// The refusal test of a certificate's composite signature: a record
    /// whose certificate's signature has either half invalid, the other half
    /// valid, is refused.
    #[test]
    fn refuses_a_certificate_signature_with_either_half_invalid()
    {
        for at in [0, 63, 64, 64 + 1700, crate::trailer::SIGNATURE_LEN - 1]
        {
            for spec in [certified(3), chained(3)]
            {
                let tampered = with_certificate_byte_flipped(spec, at);
                assert_eq!(
                    run(&root_store(), &[tampered], &EXPECT),
                    failed(RecordFailure::CertificateSignature),
                    "byte {at}"
                );
            }
        }
    }

    #[test]
    fn refuses_a_bad_record_signature()
    {
        let k = keys();
        // The stranger's signature under the root's key id.
        let mut forged = stranger();
        forged.signer_key_id = k.root.id();
        assert_eq!(
            run(&signing_store(), &[forged], &EXPECT),
            failed(RecordFailure::Signature)
        );
        // A record whose signature covers other attributes.
        let mut swapped = direct(3);
        swapped.signature = direct(4).signature;
        assert_eq!(
            run(&signing_store(), &[swapped], &EXPECT),
            failed(RecordFailure::Signature)
        );
        // The intermediate's signature under the signing key's id.
        let mut by_intermediate = record(
            &k.intermediate,
            chained(3).certificates,
            attrs(BODY, &[Role::Service], NAME, 3),
        );
        by_intermediate.signer_key_id = k.signer.id();
        assert_eq!(
            run(&root_store(), &[by_intermediate], &EXPECT),
            failed(RecordFailure::Signature)
        );
    }

    #[test]
    fn refuses_a_parse_error_beside_a_valid_record()
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let mut bytes = object(BODY, &[direct(3), stranger()]);
        // The second record's algorithm byte.
        let second = BODY.len()
            + usize::try_from(u32::from_le_bytes(
                bytes[BODY.len()..BODY.len() + 4].try_into().unwrap(),
            ))
            .unwrap();
        bytes[second + 4] = 1;
        assert_eq!(
            verify(&bytes, &store, &EXPECT),
            Err(Refusal::Parse(ParseError::Algorithm))
        );
        let mut bytes = object(BODY, &[direct(3)]);
        let end = bytes.len();
        bytes[end - 10] = 1;
        assert_eq!(
            verify(&bytes, &store, &EXPECT),
            Err(Refusal::Parse(ParseError::Version))
        );
        assert_eq!(
            verify(BODY, &store, &EXPECT),
            Err(Refusal::Parse(ParseError::Magic))
        );
    }

    /// Every bit of a signed object is bound: a flip anywhere refuses it.
    /// Each bit of the body, the record's fixed fields, its attributes, its
    /// certificate's fields and the footer is flipped. In the 1,984-byte
    /// subject key and the two 3,373-byte signatures, which the signature
    /// scheme binds rather than the format, one bit of the first and last
    /// byte and of every 61st byte between, the bit varying from byte to
    /// byte: one flip of each byte would be some 8,700 more composite
    /// verifications, minutes under the riscv64 test emulator. The
    /// either-half refusal tests cover both halves of both signatures.
    #[test]
    fn refuses_every_bit_flip()
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let good = object(BODY, &[certified(3)]);
        verify(&good, &store, &EXPECT).unwrap();
        let record = BODY.len();
        let cert = record + 24 + crate::attrs::FIXED_LEN + NAME.len();
        let key = cert + 16..cert + 16 + crate::composite::PUBLIC_KEY_LEN;
        let cert_signature = cert + cert::SIGNED_LEN_V2..cert + cert::LEN_V2;
        let signature = cert + cert::LEN_V2..good.len() - 16;
        for index in 0..good.len()
        {
            let sampled = [&key, &cert_signature, &signature]
                .into_iter()
                .find(|region| region.contains(&index));
            if let Some(region) = sampled
                && index != region.start
                && index != region.end - 1
                && (index - region.start) % 61 != 0
            {
                continue;
            }
            for bit in 0..8
            {
                if sampled.is_some() && bit != index % 8
                {
                    continue;
                }
                let mut bytes = good.clone();
                bytes[index] ^= 1 << bit;
                verify(&bytes, &store, &EXPECT).expect_err("a flipped bit verified");
            }
        }
    }

    /// Every bit of a version-3 intermediate certificate is bound: a flip of
    /// any bit of its fields other than the subject key and the signature,
    /// which [`refuses_every_bit_flip`] samples for a certificate, its
    /// prefix field included, refuses the record.
    #[test]
    fn refuses_every_bit_flip_of_an_intermediate_certificate()
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let k = keys();
        let spec = chained_by(
            &[
                intermediate(RoleSet::ALL, 0, 9, b""),
                leaf(&k.intermediate, b""),
            ],
            3,
        );
        let good = object(BODY, &[spec]);
        verify(&good, &store, &EXPECT).unwrap();
        let cert = BODY.len() + 24 + crate::attrs::FIXED_LEN + NAME.len();
        let fields = (cert..cert + 16).chain(cert + 2000..cert + cert::SIGNED_LEN_V3);
        for index in fields
        {
            for bit in 0..8
            {
                let mut bytes = good.clone();
                bytes[index] ^= 1 << bit;
                verify(&bytes, &store, &EXPECT).expect_err("a flipped bit verified");
            }
        }
    }

    /// The parsers are total: arbitrary and mutated inputs are refused or
    /// parsed, never a panic. A mutated object of one trusted record never
    /// verifies; one that also carries an untrusted record may, since nothing
    /// binds the bytes of a record no anchor vouches for.
    #[test]
    fn parsers_take_arbitrary_input()
    {
        let store_bytes = root_store();
        let store = TrustStore::parse(&store_bytes).unwrap();
        let single = object(BODY, &[certified(3)]);
        let pair = object(BODY, &[stranger(), chained(3)]);
        let mut rng = Rng::new(0x0b75_1960);
        for round in 0..4000
        {
            let good = if round % 2 == 0 { &single } else { &pair };
            let mut bytes = good.clone();
            for _ in 0..=rng.below(4)
            {
                match rng.below(4)
                {
                    0 => bytes.truncate(rng.below(bytes.len() + 1)),
                    1 => bytes.insert(rng.below(bytes.len() + 1), rng.array::<1>()[0]),
                    _ if !bytes.is_empty() =>
                    {
                        let index = rng.below(bytes.len());
                        bytes[index] = rng.array::<1>()[0];
                    }
                    _ =>
                    {}
                }
            }
            let verdict = verify(&bytes, &store, &EXPECT);
            if good == &single && bytes != single
            {
                verdict.expect_err("a mutated object verified");
            }
            let _ = split(&bytes);
            let _ = TrustStore::parse(&bytes);
            let _ = Attributes::parse(&bytes);
            let mut mutated_store = store_bytes.clone();
            let index = rng.below(mutated_store.len());
            mutated_store[index] = rng.array::<1>()[0];
            let _ = TrustStore::parse(&mutated_store);
            let noise_len = rng.below(512);
            let noise = rng.bytes(noise_len);
            verify(&noise, &store, &EXPECT).expect_err("noise verified");
            let _ = TrustStore::parse(&noise);
            let _ = Attributes::parse(&noise);
        }
    }
}
