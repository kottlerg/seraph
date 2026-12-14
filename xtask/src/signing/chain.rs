// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/signing/chain.rs

//! Keys and certificate chains no build holds, for the `signing` test case:
//! a root, the intermediates it certifies, the signing keys they certify,
//! certificates of either version, and objects signed with any chain of them
//! (docs/signing.md § Certificate Format, § Record).
//!
//! A build signs with its identity's key and that key's chain alone
//! ([`super::Signer`]), which verifies each object; nothing here verifies
//! what it writes, so a test can write the records each verifier refuses as well as
//! those it accepts. Every key is drawn fresh and lives only in the process.

use objsig::{
    AnchorSpec, BuiltinLock, CertificateBody, KeyId, PublicKey, RoleSet, Usage, cert, key_id,
};

use super::identity::Seed;
use super::{Claims, sign_body, store};
use crate::error::{Context as _, Result, bail, ensure, err};

/// A composite key the process holds the secret of.
pub struct Key
{
    seed: Seed,
    public: Box<PublicKey>,
}

/// What a certificate grants its subject: its version, the usage, the
/// security versions it may sign and the identifier prefix.
#[derive(Clone, Copy)]
pub struct Grant<'a>
{
    pub version: cert::Version,
    pub usage: Usage,
    pub min_security_version: u32,
    pub max_security_version: u32,
    pub prefix: &'a [u8],
}

impl Grant<'static>
{
    /// An intermediate's grant in version `version`: every role and
    /// `CERTIFY`, every security version, no prefix.
    pub fn issuing(version: cert::Version) -> Self
    {
        Self::every_role(
            version,
            Usage {
                roles: RoleSet::ALL,
                certify: true,
            },
        )
    }

    /// A signing key's grant in version `version`: every role without
    /// `CERTIFY`, every security version, no prefix.
    pub fn signing(version: cert::Version) -> Self
    {
        Self::every_role(
            version,
            Usage {
                roles: RoleSet::ALL,
                certify: false,
            },
        )
    }

    fn every_role(version: cert::Version, usage: Usage) -> Self
    {
        Self {
            version,
            usage,
            min_security_version: 0,
            max_security_version: u32::MAX,
            prefix: b"",
        }
    }
}

impl Key
{
    /// A key of two seeds `fill` draws.
    pub fn drawn(fill: &mut dyn FnMut(&mut [u8; 32])) -> Self
    {
        let seed = Seed::drawn(fill);
        let public = Box::new(seed.public_key());
        Self { seed, public }
    }

    /// The key's id.
    pub fn id(&self) -> KeyId
    {
        key_id(&self.public)
    }

    /// The certificate this key issues to `subject` with `grant`, encoded in
    /// `grant`'s version.
    ///
    /// # Errors
    ///
    /// When the certificate does not encode (a prefix in a version-2 body, or
    /// one past its bound) or the signature cannot be made.
    pub fn certify(&self, subject: &Self, grant: Grant<'_>) -> Result<Vec<u8>>
    {
        let body = CertificateBody {
            version: grant.version,
            subject_key: &subject.public,
            issuer_key_id: self.id(),
            serial: 1,
            usage: grant.usage,
            min_security_version: grant.min_security_version,
            max_security_version: grant.max_security_version,
            prefix: grant.prefix,
        };
        let encoding = |e| err!("encoding a certificate ({e:?})");
        let mut signed = vec![0u8; grant.version.signed_len()];
        body.encode_signed(&mut signed).map_err(encoding)?;
        let mut certificate = vec![0u8; grant.version.encoded_len()];
        body.encode(&self.seed.sign(&signed)?, &mut certificate)
            .map_err(encoding)?;
        Ok(certificate)
    }

    /// A trust store holding this key alone as an anchor of `usage`, under
    /// `label`, at the floor `super::SECURITY_VERSION`.
    ///
    /// # Errors
    ///
    /// When the store does not encode (a label past its bound).
    pub fn anchor_store(&self, usage: Usage, label: &str) -> Result<Vec<u8>>
    {
        let anchor = AnchorSpec {
            key: &self.public,
            usage,
            local: false,
            machine_local: false,
            label,
        };
        store::encode(super::SECURITY_VERSION, BuiltinLock::NONE, &[anchor], &[])
    }

    /// `body` signed by this key in `roles` under `name` for `arch`, at
    /// [`super::SECURITY_VERSION`]: `body` and a trailer of one record
    /// carrying `certificates`, the encoded certificates of the key's chain
    /// in chain order, back to back. Nothing is verified.
    ///
    /// # Errors
    ///
    /// When the record does not encode (more than two certificates, or bytes
    /// that are not whole certificates) or the signature cannot be made.
    pub fn sign(
        &self,
        body: &[u8],
        certificates: &[u8],
        roles: RoleSet,
        name: &str,
        arch: objsig::Arch,
    ) -> Result<Vec<u8>>
    {
        sign_body(
            body,
            Claims {
                roles,
                name,
                arch,
                security_version: super::SECURITY_VERSION,
            },
            self.id(),
            certificates,
            &|message| self.seed.sign(message).map(Box::new),
        )
    }
}

/// `object` with the certificate `old` its trailer carries replaced by
/// `new`, of the same length, and no other byte changed: a record the
/// encoder does not write, since it refuses a chain the parser refuses (a
/// lone certificate that holds `CERTIFY`, say), written over one it does.
///
/// # Errors
///
/// When the two differ in length, or `object` holds `old` other than once.
pub fn replace_certificate(object: &[u8], old: &[u8], new: &[u8]) -> Result<Vec<u8>>
{
    ensure!(
        !old.is_empty() && old.len() == new.len(),
        "a certificate is replaced only by one of its length"
    );
    let mut at = object
        .windows(old.len())
        .enumerate()
        .filter(|(_, window)| *window == old)
        .map(|(at, _)| at);
    let (Some(start), None) = (at.next(), at.next())
    else
    {
        bail!("the object does not carry the certificate exactly once");
    };
    let mut out = object.to_vec();
    out.get_mut(start..)
        .and_then(|rest| rest.get_mut(..new.len()))
        .context("the certificate lies within the object")?
        .copy_from_slice(new);
    Ok(out)
}

#[cfg(test)]
mod tests
{
    use objsig::{Expectation, ParseError, RecordFailure, Refusal, Role, TrustStore};

    use super::*;
    use crate::signing::testing::counter;

    /// A root of every role that certifies, two intermediates it certifies
    /// (the second revoked by [`store_of`]), and a signing key.
    struct Fixture
    {
        root: Key,
        intermediate: Key,
        revoked: Key,
        leaf: Key,
    }

    fn fixture() -> Fixture
    {
        let mut fill = counter(1);
        Fixture {
            root: Key::drawn(&mut fill),
            intermediate: Key::drawn(&mut fill),
            revoked: Key::drawn(&mut fill),
            leaf: Key::drawn(&mut fill),
        }
    }

    fn certifying() -> Usage
    {
        Usage {
            roles: RoleSet::ALL,
            certify: true,
        }
    }

    /// The store of `f`'s root, which certifies, with `f`'s second
    /// intermediate revoked.
    fn store_of(f: &Fixture) -> Vec<u8>
    {
        let root = f.root.anchor_store(certifying(), "chain root").unwrap();
        store::with_revoked(&root, f.revoked.id()).unwrap()
    }

    fn verdict(store: &[u8], object: &[u8]) -> Result<(), Refusal>
    {
        let store = TrustStore::parse(store).unwrap();
        let expect = Expectation {
            roles: RoleSet::of(&[Role::Service]),
            name: b"/services/chained",
            arch: objsig::Arch::X86_64,
        };
        objsig::verify(object, &store, &expect).map(|_| ())
    }

    fn signed(key: &Key, certificates: &[u8]) -> Vec<u8>
    {
        key.sign(
            b"a body",
            certificates,
            RoleSet::of(&[Role::Service]),
            "/services/chained",
            objsig::Arch::X86_64,
        )
        .unwrap()
    }

    #[test]
    fn a_three_key_chain_of_either_version_verifies_under_its_root()
    {
        let f = fixture();
        let store = store_of(&f);
        for (first, second) in [
            (cert::Version::V3, cert::Version::V2),
            (cert::Version::V2, cert::Version::V3),
        ]
        {
            let chain = [
                f.root
                    .certify(&f.intermediate, Grant::issuing(first))
                    .unwrap(),
                f.intermediate
                    .certify(&f.leaf, Grant::signing(second))
                    .unwrap(),
            ]
            .concat();
            assert_eq!(verdict(&store, &signed(&f.leaf, &chain)), Ok(()));
        }
    }

    #[test]
    fn each_refusal_the_signing_case_writes_is_the_one_it_expects()
    {
        let f = fixture();
        let store = store_of(&f);
        let v3 = Grant::issuing(cert::Version::V3);
        let v2 = Grant::signing(cert::Version::V2);
        let first = f.root.certify(&f.intermediate, v3).unwrap();
        let revoked = [
            f.root.certify(&f.revoked, v3).unwrap(),
            f.revoked.certify(&f.leaf, v2).unwrap(),
        ]
        .concat();
        assert_eq!(
            verdict(&store, &signed(&f.leaf, &revoked)),
            Err(Refusal::Failed(RecordFailure::Revoked))
        );
        assert_eq!(
            verdict(&store, &signed(&f.root, &[])),
            Err(Refusal::Failed(RecordFailure::SignerCertifies))
        );
        let stand_in = f
            .root
            .certify(&f.intermediate, Grant::signing(cert::Version::V3))
            .unwrap();
        let by_intermediate =
            replace_certificate(&signed(&f.intermediate, &stand_in), &stand_in, &first).unwrap();
        assert_eq!(
            verdict(&store, &by_intermediate),
            Err(Refusal::Parse(ParseError::CertificateCertify))
        );
        let misissued = [first.clone(), f.revoked.certify(&f.leaf, v2).unwrap()].concat();
        assert_eq!(
            verdict(&store, &signed(&f.leaf, &misissued)),
            Err(Refusal::Failed(RecordFailure::IssuerMismatch))
        );
        let prefixed = Grant {
            prefix: b"org.example",
            ..Grant::signing(cert::Version::V3)
        };
        let prefixed = [first, f.intermediate.certify(&f.leaf, prefixed).unwrap()].concat();
        assert_eq!(
            verdict(&store, &signed(&f.leaf, &prefixed)),
            Err(Refusal::Failed(RecordFailure::Prefix))
        );
    }

    #[test]
    fn a_prefix_in_a_version_2_certificate_is_refused()
    {
        let f = fixture();
        let grant = Grant {
            prefix: b"org.example",
            ..Grant::signing(cert::Version::V2)
        };
        f.root.certify(&f.leaf, grant).unwrap_err();
    }
}
