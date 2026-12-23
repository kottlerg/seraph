// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/cert.rs

//! The certificate: a fixed-layout record by which an issuer, a root or an
//! intermediate, lets a key sign objects in some roles within a range of
//! security versions, and, with `CERTIFY`, issue certificates itself
//! ([docs/signing.md](../../../docs/signing.md) § Certificate Format).
//!
//! Version 2 is 5,409 bytes; version 3, 5,474 bytes, adds the identifier
//! prefix ([`crate::prefix`]). A certificate's version is read from its
//! domain tag, and a version-2 certificate reads as one with an empty
//! prefix. A parsed [`Certificate`] borrows its key, prefix and signature
//! from the bytes it was parsed from, so a verifier copies none of them.

use crate::composite::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::prefix::{self, PREFIX_MAX};
use crate::wire::{Reader, Writer};
use crate::{EncodeError, KEY_ID_LEN, KeyId, ParseError, PublicKey, Signature, Usage};

/// The domain tag a version-2 certificate begins with: `seraph/cert/v2`,
/// padded with NUL bytes to 16.
pub const DOMAIN_V2: [u8; 16] = *b"seraph/cert/v2\0\0";

/// The domain tag a version-3 certificate begins with: `seraph/cert/v3`,
/// padded with NUL bytes to 16.
pub const DOMAIN_V3: [u8; 16] = *b"seraph/cert/v3\0\0";

/// The length of the fields both versions carry after the domain tag, at
/// the same offsets: the subject key, the issuer's key id, the serial, the
/// usage and the security-version range.
const SHARED_LEN: usize = PUBLIC_KEY_LEN + KEY_ID_LEN + 8 + 4 + 4 + 4;

/// The length of the bytes the issuer signs in a version-2 certificate:
/// everything before the signature, 2,036 bytes.
pub const SIGNED_LEN_V2: usize = DOMAIN_V2.len() + SHARED_LEN;

/// The length of a version-2 certificate, 5,409 bytes.
pub const LEN_V2: usize = SIGNED_LEN_V2 + SIGNATURE_LEN;

/// The length of the bytes the issuer signs in a version-3 certificate:
/// version 2's, then `prefix_len` and the 64-byte prefix field, 2,101 bytes.
pub const SIGNED_LEN_V3: usize = SIGNED_LEN_V2 + 1 + PREFIX_MAX;

/// The length of a version-3 certificate, 5,474 bytes.
pub const LEN_V3: usize = SIGNED_LEN_V3 + SIGNATURE_LEN;

/// The length of the longest certificate.
pub const MAX_LEN: usize = LEN_V3;

/// A certificate's format version, which its domain tag names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version
{
    /// Version 2: no prefix.
    V2,
    /// Version 3: an identifier prefix.
    V3,
}

impl Version
{
    /// The version whose domain tag `tag` is; `None` for any other bytes.
    #[must_use]
    pub fn of_domain(tag: &[u8; 16]) -> Option<Self>
    {
        if *tag == DOMAIN_V2
        {
            Some(Self::V2)
        }
        else if *tag == DOMAIN_V3
        {
            Some(Self::V3)
        }
        else
        {
            None
        }
    }

    /// The version's domain tag.
    #[must_use]
    pub const fn domain(self) -> [u8; 16]
    {
        match self
        {
            Self::V2 => DOMAIN_V2,
            Self::V3 => DOMAIN_V3,
        }
    }

    /// The length of a certificate of the version.
    #[must_use]
    pub const fn encoded_len(self) -> usize
    {
        match self
        {
            Self::V2 => LEN_V2,
            Self::V3 => LEN_V3,
        }
    }

    /// The length of the bytes the issuer signs in a certificate of the
    /// version.
    #[must_use]
    pub const fn signed_len(self) -> usize
    {
        match self
        {
            Self::V2 => SIGNED_LEN_V2,
            Self::V3 => SIGNED_LEN_V3,
        }
    }
}

/// What a certificate says: everything but the issuer's signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateBody<'a>
{
    /// The format version the certificate is encoded in.
    pub version: Version,
    /// The certified key's composite public key.
    pub subject_key: &'a PublicKey,
    /// The key id of the key that issued the certificate.
    pub issuer_key_id: KeyId,
    /// The issuer's serial number of the certificate.
    pub serial: u64,
    /// The roles the certified key may sign, and whether it may issue
    /// certificates (`CERTIFY`).
    pub usage: Usage,
    /// The lowest security version the key may sign.
    pub min_security_version: u32,
    /// The highest security version the key may sign.
    pub max_security_version: u32,
    /// The identifier prefix, in the form of [`prefix::is_prefix`]; empty
    /// in a version-2 certificate.
    pub prefix: &'a [u8],
}

impl CertificateBody<'_>
{
    /// Write into the start of `out` the bytes the issuer signs, everything
    /// before the signature; returns their length, the version's
    /// [`Version::signed_len`]. The encoders write into the caller's buffer:
    /// a certificate is larger than a stack frame of a `shared/` crate may
    /// hold.
    ///
    /// # Errors
    ///
    /// `Certificate` for a body the parser refuses: an empty
    /// security-version range, a prefix not in its form, or a prefix in a
    /// version-2 body; `BufferTooSmall` when `out` is shorter.
    pub fn encode_signed(&self, out: &mut [u8]) -> Result<usize, EncodeError>
    {
        let mut writer = Writer::new(out);
        self.write_signed(&mut writer)?;
        Ok(writer.len())
    }

    /// Write into the start of `out` the certificate of this body with the
    /// issuer's `signature` over the bytes [`Self::encode_signed`] writes;
    /// returns its length, the version's [`Version::encoded_len`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::encode_signed`].
    pub fn encode(&self, signature: &Signature, out: &mut [u8]) -> Result<usize, EncodeError>
    {
        let mut writer = Writer::new(out);
        self.write_signed(&mut writer)?;
        writer.put(signature)?;
        Ok(writer.len())
    }

    /// Append the signed bytes, refusing a body the parser refuses.
    fn write_signed(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>
    {
        let prefix_fits = match self.version
        {
            Version::V2 => self.prefix.is_empty(),
            Version::V3 => prefix::is_prefix(self.prefix),
        };
        if !prefix_fits || self.max_security_version < self.min_security_version
        {
            return Err(EncodeError::Certificate);
        }
        writer.put(&self.version.domain())?;
        writer.put(self.subject_key)?;
        writer.put(&self.issuer_key_id)?;
        writer.put(&self.serial.to_le_bytes())?;
        writer.put(&self.usage.to_bits().to_le_bytes())?;
        writer.put(&self.min_security_version.to_le_bytes())?;
        writer.put(&self.max_security_version.to_le_bytes())?;
        if self.version == Version::V3
        {
            let mut field = [0u8; PREFIX_MAX];
            for (slot, byte) in field.iter_mut().zip(self.prefix)
            {
                *slot = *byte;
            }
            // is_prefix bounds the prefix at PREFIX_MAX, which fits a u8.
            let len = u8::try_from(self.prefix.len()).map_err(|_| EncodeError::Certificate)?;
            writer.put(&[len])?;
            writer.put(&field)?;
        }
        Ok(())
    }

    /// Whether `version` lies in the certificate's security-version range.
    #[must_use]
    pub const fn allows(&self, version: u32) -> bool
    {
        self.min_security_version <= version && version <= self.max_security_version
    }
}

/// A decoded certificate, borrowing the bytes it was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate<'a>
{
    /// What the certificate says.
    pub body: CertificateBody<'a>,
    /// The issuer's composite signature over [`Self::signed`].
    pub signature: &'a Signature,
    bytes: &'a [u8],
    signed: &'a [u8],
}

impl<'a> Certificate<'a>
{
    /// Decode a certificate: `bytes` is exactly one certificate of the
    /// version its domain tag names.
    ///
    /// `CERTIFY` is not judged here: an intermediate's certificate holds it
    /// and a signing key's does not, which the record checks of the chain it
    /// carries (`crate::trailer`).
    ///
    /// # Errors
    ///
    /// The [`ParseError`] of the first rule `bytes` breaks:
    /// `CertificateDomain` when it does not begin with a version's domain
    /// tag, `CertificateLength` when it is not that version's length, then
    /// `CertificateUsage`, `CertificateRange` and, for version 3,
    /// `CertificatePrefix`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError>
    {
        let version = bytes
            .first_chunk::<16>()
            .and_then(Version::of_domain)
            .ok_or(ParseError::CertificateDomain)?;
        // Each arm compares the length with its version's constant and
        // decodes under that version alone, so a proof over bytes of one
        // length follows one version's reads (docs/testing.md § Bounded
        // verification).
        match version
        {
            Version::V2 if bytes.len() == LEN_V2 => Self::decode(bytes, Version::V2),
            Version::V3 if bytes.len() == LEN_V3 => Self::decode(bytes, Version::V3),
            Version::V2 | Version::V3 => Err(ParseError::CertificateLength),
        }
    }

    /// Decode `bytes`, of `version`'s length, as a certificate of
    /// `version`; [`Certificate::parse`] judges the tag and the length.
    fn decode(bytes: &'a [u8], version: Version) -> Result<Self, ParseError>
    {
        // The reads below cannot run short: bytes is the version's length,
        // the sum of the fields read.
        let short = ParseError::CertificateLength;
        let (signed, signature) = bytes.split_at_checked(version.signed_len()).ok_or(short)?;
        let signature = <&Signature>::try_from(signature).map_err(|_| short)?;
        let mut reader = Reader::new(signed);
        reader.take(16).ok_or(short)?;
        let subject_key = reader.array_ref::<PUBLIC_KEY_LEN>().ok_or(short)?;
        let issuer_key_id = reader.array().ok_or(short)?;
        let serial = reader.u64().ok_or(short)?;
        let usage = reader.u32().ok_or(short)?;
        let min_security_version = reader.u32().ok_or(short)?;
        let max_security_version = reader.u32().ok_or(short)?;
        let usage = Usage::from_bits(usage).ok_or(ParseError::CertificateUsage)?;
        if max_security_version < min_security_version
        {
            return Err(ParseError::CertificateRange);
        }
        let prefix = match version
        {
            Version::V2 => &[][..],
            Version::V3 =>
            {
                let len = reader.u8().ok_or(short)?;
                let field = reader.array_ref::<PREFIX_MAX>().ok_or(short)?;
                parse_prefix(len, field)?
            }
        };
        Ok(Self {
            body: CertificateBody {
                version,
                subject_key,
                issuer_key_id,
                serial,
                usage,
                min_security_version,
                max_security_version,
                prefix,
            },
            signature,
            bytes,
            signed,
        })
    }

    /// The bytes the issuer signed: the certificate less its signature.
    #[must_use]
    pub const fn signed(&self) -> &'a [u8]
    {
        self.signed
    }

    /// The certificate's encoding, as it was parsed.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8]
    {
        self.bytes
    }
}

/// The prefix of a version-3 certificate's `prefix_len` and 64-byte prefix
/// field: the first `len` bytes, in the prefix form, with NUL bytes after
/// them.
///
/// # Errors
///
/// `CertificatePrefix` when `len` is past the field, a byte after the
/// prefix is not NUL, or the prefix is not in its form.
fn parse_prefix(len: u8, field: &[u8; PREFIX_MAX]) -> Result<&[u8], ParseError>
{
    let len = usize::from(len);
    if prefix::is_prefix_field(len, field)
    {
        field.get(..len).ok_or(ParseError::CertificatePrefix)
    }
    else
    {
        Err(ParseError::CertificatePrefix)
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::{Role, RoleSet};

    static SUBJECT: PublicKey = [0x11; PUBLIC_KEY_LEN];
    static SIGNATURE: Signature = [0x33; SIGNATURE_LEN];

    fn sample(version: Version) -> CertificateBody<'static>
    {
        CertificateBody {
            version,
            subject_key: &SUBJECT,
            issuer_key_id: [0x22; 16],
            serial: 0x0102_0304_0506_0708,
            usage: Usage {
                roles: RoleSet::of(&[Role::Service, Role::Driver]),
                certify: false,
            },
            min_security_version: 3,
            max_security_version: 9,
            prefix: match version
            {
                Version::V2 => b"",
                Version::V3 => b"org.example",
            },
        }
    }

    fn encoded(body: &CertificateBody<'_>) -> Vec<u8>
    {
        let mut out = vec![0u8; MAX_LEN];
        let len = body.encode(&SIGNATURE, &mut out).unwrap();
        out.truncate(len);
        out
    }

    #[test]
    fn layout_matches_the_specification()
    {
        assert_eq!((SIGNED_LEN_V2, LEN_V2), (2036, 5409));
        assert_eq!((SIGNED_LEN_V3, LEN_V3), (2101, 5474));
        for version in [Version::V2, Version::V3]
        {
            let bytes = encoded(&sample(version));
            assert_eq!(bytes.len(), version.encoded_len());
            assert_eq!(&bytes[14..16], b"\0\0");
            assert_eq!(&bytes[16..2000], &SUBJECT[..]);
            assert_eq!(&bytes[2000..2016], &[0x22; 16]);
            assert_eq!(&bytes[2016..2024], &0x0102_0304_0506_0708u64.to_le_bytes());
            assert_eq!(&bytes[2024..2028], &((1u32 << 4) | (1 << 5)).to_le_bytes());
            assert_eq!(&bytes[2028..2032], &3u32.to_le_bytes());
            assert_eq!(&bytes[2032..2036], &9u32.to_le_bytes());
            assert_eq!(&bytes[version.signed_len()..], &SIGNATURE[..]);
            let mut signed = vec![0u8; MAX_LEN];
            let len = sample(version).encode_signed(&mut signed).unwrap();
            assert_eq!(signed[..len], bytes[..version.signed_len()]);
        }
        let v2 = encoded(&sample(Version::V2));
        assert_eq!(&v2[0..16], b"seraph/cert/v2\0\0");
        let v3 = encoded(&sample(Version::V3));
        assert_eq!(&v3[0..16], b"seraph/cert/v3\0\0");
        assert_eq!(v3[2036], 11, "prefix_len");
        assert_eq!(&v3[2037..2048], b"org.example");
        assert_eq!(&v3[2048..2101], &[0; 53]);
    }

    // Defect caught: a certificate of either version that decodes to fields
    // other than those encoded, or a version-2 one read with a prefix.
    #[test]
    fn round_trips()
    {
        for version in [Version::V2, Version::V3]
        {
            let bytes = encoded(&sample(version));
            let cert = Certificate::parse(&bytes).unwrap();
            assert_eq!(cert.body, sample(version));
            assert_eq!(cert.signature, &SIGNATURE);
            assert_eq!(cert.as_bytes(), &bytes[..]);
            assert_eq!(cert.signed(), &bytes[..version.signed_len()]);
            let mut equal = sample(version);
            equal.max_security_version = equal.min_security_version;
            equal.usage.certify = true;
            let bytes = encoded(&equal);
            assert_eq!(Certificate::parse(&bytes).unwrap().body, equal);
        }
        let mut empty = sample(Version::V3);
        empty.prefix = b"";
        let bytes = encoded(&empty);
        assert_eq!(Certificate::parse(&bytes).unwrap().body.prefix, b"");
    }

    // Defect caught: a malformed field of either version taken, or refused
    // as another rule than the one it breaks.
    #[test]
    fn refuses_each_malformed_field()
    {
        for version in [Version::V2, Version::V3]
        {
            let good = encoded(&sample(version));
            let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
                let mut bytes = good.clone();
                edit(&mut bytes);
                assert_eq!(Certificate::parse(&bytes), Err(error), "{version:?}");
            };
            refuse(&|b| b[0] = b'x', ParseError::CertificateDomain);
            // Version 1, the retired Ed25519 format, and a version not
            // defined.
            refuse(&|b| b[13] = b'1', ParseError::CertificateDomain);
            refuse(&|b| b[13] = b'4', ParseError::CertificateDomain);
            refuse(&|b| b[15] = 1, ParseError::CertificateDomain);
            refuse(&|b| b.truncate(15), ParseError::CertificateDomain);
            refuse(&|b| b.truncate(b.len() - 1), ParseError::CertificateLength);
            refuse(&|b| b.push(0), ParseError::CertificateLength);
            refuse(&|b| b[2024] |= 1, ParseError::CertificateUsage);
            // Bit 14, which no role has yet.
            refuse(&|b| b[2025] |= 0x40, ParseError::CertificateUsage);
            refuse(&|b| b[2027] |= 0x40, ParseError::CertificateUsage);
            refuse(&|b| b[2032] = 2, ParseError::CertificateRange);
        }
        // A version-2 certificate as long as a version-3 one, and the
        // reverse: the tag names the length.
        let mut v2 = encoded(&sample(Version::V2));
        v2.resize(LEN_V3, 0);
        assert_eq!(Certificate::parse(&v2), Err(ParseError::CertificateLength));
        let v3 = encoded(&sample(Version::V3));
        assert_eq!(
            Certificate::parse(&v3[..LEN_V2]),
            Err(ParseError::CertificateLength)
        );
    }

    // Defect caught: a prefix field whose length, padding or text breaks the
    // form taken, so a later check would judge an identifier against bytes
    // the issuer did not mean as its prefix.
    #[test]
    fn refuses_a_malformed_prefix()
    {
        let good = encoded(&sample(Version::V3));
        let refuse = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(
                Certificate::parse(&bytes),
                Err(ParseError::CertificatePrefix)
            );
        };
        refuse(&|b| b[2036] = 65);
        refuse(&|b| b[2036] = 0xff);
        // A length shorter than the text leaves a byte in the padding.
        refuse(&|b| b[2036] = 10);
        // A length longer than the text takes a NUL into the prefix.
        refuse(&|b| b[2036] = 12);
        refuse(&|b| b[2100] = 1);
        refuse(&|b| b[2037] = b'O');
        refuse(&|b| b[2040] = b'/');
        refuse(&|b| b[2047] = b'.');
        let mut full = sample(Version::V3);
        let longest = [b'a'; PREFIX_MAX];
        full.prefix = &longest;
        let bytes = encoded(&full);
        assert_eq!(
            Certificate::parse(&bytes).unwrap().body.prefix,
            &longest[..]
        );
    }

    #[test]
    fn allows_its_range_only()
    {
        let body = sample(Version::V2);
        assert!(!body.allows(2));
        assert!(body.allows(3));
        assert!(body.allows(9));
        assert!(!body.allows(10));
    }

    // Defect caught: an encoder that writes a certificate its parser
    // refuses, which every verifier would then refuse.
    #[test]
    fn encoder_refuses_what_the_parser_refuses()
    {
        let mut out = vec![0u8; MAX_LEN];
        let mut empty = sample(Version::V3);
        empty.max_security_version = 2;
        let mut v2_prefix = sample(Version::V2);
        v2_prefix.prefix = b"org";
        let mut bad_prefix = sample(Version::V3);
        bad_prefix.prefix = b"org..example";
        let mut long_prefix = sample(Version::V3);
        let long = [b'a'; PREFIX_MAX + 1];
        long_prefix.prefix = &long;
        for body in [empty, v2_prefix, bad_prefix, long_prefix]
        {
            assert_eq!(
                body.encode(&SIGNATURE, &mut out),
                Err(EncodeError::Certificate)
            );
            assert_eq!(body.encode_signed(&mut out), Err(EncodeError::Certificate));
        }
        assert_eq!(
            sample(Version::V3).encode(&SIGNATURE, &mut out[..LEN_V3 - 1]),
            Err(EncodeError::BufferTooSmall)
        );
    }
}

/// Bounded proofs of the certificate's parse (docs/testing.md § Bounded
/// verification, Parser proofs). A certificate of each version is of one
/// length, read at fixed offsets, so one proof per version covers every input
/// of its length, and a third covers every other length.
#[cfg(kani)]
mod proofs
{
    use super::{LEN_V2, LEN_V3};
    use crate::property;

    /// Every 5,409 bytes hold the certificate's contract: a version-2
    /// certificate, or the refusal of one; the tag compares cover a version-3
    /// tag on bytes of version 2's length. Loops: the compares of the 16-byte
    /// domain tags.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_certificate_of_version_2_length_holds_the_contract()
    {
        let bytes: [u8; LEN_V2] = kani::any();
        let _ = property::certificate_holds(&bytes);
    }

    /// Every 5,474 bytes hold the certificate's contract: a version-3
    /// certificate with its prefix at its place, or the refusal of one.
    /// Loops: the compares of the 16-byte domain tags, and the passes over the
    /// 64-byte prefix field, the parse's and the reading's, each of every
    /// byte.
    #[kani::proof]
    #[kani::unwind(67)]
    fn every_certificate_of_version_3_length_holds_the_contract()
    {
        let bytes: [u8; LEN_V3] = kani::any();
        let _ = property::certificate_holds(&bytes);
    }

    /// Every input of at most 17 bytes holds the certificate's contract:
    /// each is shorter than either version, so it is refused for its tag or
    /// its length, and 17 bytes hold a whole tag and a byte past it. An input
    /// of any other length is judged by the same two compares, its length
    /// against the tag's version. Loops: the 18 lengths, each a constant of
    /// its pass, so the proof follows the refusal and no version's reads, and
    /// the tag compares.
    #[kani::proof]
    #[kani::unwind(19)]
    fn every_short_input_is_refused_as_a_certificate()
    {
        let bytes: [u8; 17] = kani::any();
        for len in 0..=bytes.len()
        {
            let _ = property::certificate_holds(bytes.get(..len).unwrap_or_default());
        }
    }
}
