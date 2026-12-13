// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/trailer.rs

//! The signed object, `body || records || footer`: [`split`] parses it,
//! [`encode_trailer`] writes the trailer a body is followed by
//! ([docs/signing.md](../../../docs/signing.md) § Signed Object Format).
//!
//! [`split`] is also the parse-only split a consumer of a verified data
//! module takes its body through: it applies every parse check and no
//! signature check.

use crate::attrs::Attributes;
use crate::cert::{Certificate, LEN_V2, LEN_V3, Version};
use crate::composite;
use crate::wire::{Reader, Writer};
use crate::{EncodeError, KeyId, ParseError, Signature};

/// The footer's magic.
pub const MAGIC: [u8; 8] = *b"SERAPHSG";

/// The trailer format's version.
pub const VERSION: u16 = 2;

/// The length of the footer.
pub const FOOTER_LEN: usize = 16;

/// The most records one object carries: a bound on the verifier's work per
/// object, up to three composite verifications a record that chains to a
/// trusted root.
pub const MAX_RECORDS: u16 = 8;

/// The most certificates one record carries: a chain of a root, at most one
/// intermediate, and the signing key.
pub const MAX_CERTIFICATES: usize = 2;

/// The length of a record's fixed header.
pub const RECORD_HEADER_LEN: usize = 24;

/// The length of a record's signature, a composite signature.
pub const SIGNATURE_LEN: usize = composite::SIGNATURE_LEN;

/// The length of a record less its attributes and certificates.
const RECORD_FIXED_LEN: usize = RECORD_HEADER_LEN + SIGNATURE_LEN;

/// The `algorithm` of a record: the composite of Ed25519 and ML-DSA-65, the
/// one algorithm a record carries. Value 1, Ed25519 alone, is retired and
/// refused like any other.
pub const ALGORITHM_ED25519_ML_DSA_65: u8 = 2;

/// A decoded record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a>
{
    /// The key id of the key that made [`Self::signature`].
    pub signer_key_id: KeyId,
    /// The decoded signed attributes.
    pub attrs: Attributes<'a>,
    /// The encoded signed attributes: the bytes the signature covers.
    pub signed: &'a [u8],
    /// The certificates from an anchor to the signing key, none when the
    /// signing key is an anchor.
    pub certificates: Chain<'a>,
    /// The composite signature over [`Self::signed`].
    pub signature: &'a Signature,
}

impl<'a> Record<'a>
{
    /// The record as an encoder input, to write it into another trailer.
    #[must_use]
    pub const fn spec(&self) -> RecordSpec<'a>
    {
        RecordSpec {
            signer_key_id: self.signer_key_id,
            attrs: self.attrs,
            certificates: self.certificates.as_bytes(),
            signature: self.signature,
        }
    }
}

/// The certificates of a record, in chain order: none, when an anchor signed
/// the record; the anchor's certificate of the signing key; or the anchor's
/// certificate of an intermediate, which holds `CERTIFY`, then the
/// intermediate's of the signing key, which does not
/// ([docs/signing.md](../../../docs/signing.md) § Record).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Chain<'a>
{
    bytes: &'a [u8],
    links: [Option<Certificate<'a>>; MAX_CERTIFICATES],
}

impl<'a> Chain<'a>
{
    /// The certificates' encodings, back to back, as the record holds them.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8]
    {
        self.bytes
    }

    /// The certificates, from the one an anchor issued to the one of the
    /// signing key.
    pub fn iter(&self) -> impl Iterator<Item = &Certificate<'a>>
    {
        self.links.iter().flatten()
    }

    /// The number of certificates, 0 to [`MAX_CERTIFICATES`].
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.iter().count()
    }

    /// Whether the record carries no certificate: an anchor signed it.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.first().is_none()
    }

    /// The certificate an anchor issued, the chain's first.
    #[must_use]
    pub fn first(&self) -> Option<&Certificate<'a>>
    {
        self.iter().next()
    }

    /// The signing key's certificate, the chain's last.
    #[must_use]
    pub fn signing(&self) -> Option<&Certificate<'a>>
    {
        self.iter().last()
    }
}

/// A record to encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordSpec<'a>
{
    /// The key id of the key that made [`Self::signature`].
    pub signer_key_id: KeyId,
    /// The signed attributes.
    pub attrs: Attributes<'a>,
    /// The encoded certificates from an anchor to the signing key, back to
    /// back in chain order; empty when the signing key is an anchor.
    pub certificates: &'a [u8],
    /// The composite signature over the encoded [`Self::attrs`].
    pub signature: &'a Signature,
}

impl RecordSpec<'_>
{
    /// The record's encoded length, 3,397 + `attrs_len` + the
    /// certificates' lengths.
    fn encoded_len(&self) -> Result<usize, EncodeError>
    {
        self.attrs
            .encoded_len()?
            .checked_add(RECORD_FIXED_LEN)
            .and_then(|len| len.checked_add(self.certificates.len()))
            .ok_or(EncodeError::TooLong)
    }

    /// Append the record.
    fn write(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>
    {
        let record_len = u32::try_from(self.encoded_len()?).map_err(|_| EncodeError::TooLong)?;
        let attrs_len =
            u16::try_from(self.attrs.encoded_len()?).map_err(|_| EncodeError::TooLong)?;
        let cert_count = encodable_chain(self.certificates)?;
        writer.put(&record_len.to_le_bytes())?;
        writer.put(&[ALGORITHM_ED25519_ML_DSA_65, cert_count])?;
        writer.put(&attrs_len.to_le_bytes())?;
        writer.put(&self.signer_key_id)?;
        self.attrs.write(writer)?;
        writer.put(self.certificates)?;
        writer.put(self.signature)
    }
}

/// A parsed signed object: its body and its checked records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed<'a>
{
    body: &'a [u8],
    block: &'a [u8],
    count: u16,
}

impl<'a> Signed<'a>
{
    /// The body: the object less its trailer.
    #[must_use]
    pub const fn body(&self) -> &'a [u8]
    {
        self.body
    }

    /// The records, in order.
    #[must_use]
    pub const fn records(&self) -> Records<'a>
    {
        Records {
            rest: self.block,
            remaining: self.count,
        }
    }
}

/// The records of a [`Signed`] object, in order.
#[derive(Clone, Debug)]
pub struct Records<'a>
{
    rest: &'a [u8],
    remaining: u16,
}

impl<'a> Iterator for Records<'a>
{
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Record<'a>>
    {
        self.remaining = self.remaining.checked_sub(1)?;
        // split has parsed every record, so these parses cannot fail; a
        // failure would end the iteration, never yield a record.
        let (parts, rest) = record_parts(self.rest).ok()?;
        let record = record_of(parts).ok()?;
        self.rest = rest;
        Some(record)
    }
}

/// Parse a signed object: the footer, then every record, strictly.
///
/// # Errors
///
/// The [`ParseError`] of the first rule the object breaks: the footer's
/// (`TooShort`, `Magic`, `Version`, `RecordCount`, `RecordsLength`),
/// then each record's in order (the errors of [`record_parts`], then those
/// of [`record_of`]), `RecordBlock` for bytes of the block no record uses,
/// then `NestedTrailer`.
pub fn split(object: &[u8]) -> Result<Signed<'_>, ParseError>
{
    let (body, block, count) = parse_footer(object)?;
    let mut cursor = block;
    for _ in 0..count
    {
        let (parts, tail) = record_parts(cursor)?;
        record_of(parts)?;
        cursor = tail;
    }
    close(body, cursor)?;
    Ok(Signed { body, block, count })
}

/// Read the footer of `object`: returns the body, the record block and the
/// number of records the footer gives.
///
/// # Errors
///
/// `TooShort`, `Magic`, `Version`, `RecordCount` or `RecordsLength`, as
/// [`split`] orders them.
pub(crate) fn parse_footer(object: &[u8]) -> Result<(&[u8], &[u8], u16), ParseError>
{
    let (rest, footer) = object
        .split_last_chunk::<FOOTER_LEN>()
        .ok_or(ParseError::TooShort)?;
    let mut reader = Reader::new(footer);
    // The reads cannot run short: their lengths add up to FOOTER_LEN.
    let records_len = reader.u32().ok_or(ParseError::TooShort)?;
    let count = reader.u16().ok_or(ParseError::TooShort)?;
    let version = reader.u16().ok_or(ParseError::TooShort)?;
    let magic = reader.array::<8>().ok_or(ParseError::TooShort)?;
    if magic != MAGIC
    {
        return Err(ParseError::Magic);
    }
    if version != VERSION
    {
        return Err(ParseError::Version);
    }
    if count == 0 || count > MAX_RECORDS
    {
        return Err(ParseError::RecordCount);
    }
    let body_len = usize::try_from(records_len)
        .ok()
        .and_then(|records_len| rest.len().checked_sub(records_len))
        .ok_or(ParseError::RecordsLength)?;
    let (body, block) = rest
        .split_at_checked(body_len)
        .ok_or(ParseError::RecordsLength)?;
    Ok((body, block, count))
}

/// The checks after the walk of the records: `rest`, the bytes of the
/// block after the last record, is empty, and `body` does not end in the
/// footer magic.
///
/// # Errors
///
/// `RecordBlock`, then `NestedTrailer`.
pub(crate) fn close(body: &[u8], rest: &[u8]) -> Result<(), ParseError>
{
    if !rest.is_empty()
    {
        return Err(ParseError::RecordBlock);
    }
    if body.ends_with(&MAGIC)
    {
        return Err(ParseError::NestedTrailer);
    }
    Ok(())
}

/// The fields of a record, each at its place and of its length, not yet
/// decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordParts<'a>
{
    /// The key id of the key that made the signature.
    pub(crate) signer_key_id: KeyId,
    /// The encoded signed attributes.
    pub(crate) signed: &'a [u8],
    /// The certificates' bytes, back to back.
    pub(crate) chain: &'a [u8],
    /// Each certificate's bytes, in chain order, of its version's length;
    /// empty past the record's `cert_count`.
    pub(crate) certificates: [&'a [u8]; MAX_CERTIFICATES],
    /// The composite signature.
    pub(crate) signature: &'a Signature,
}

/// Read the header of the record at the start of `block` and cut the
/// record into its fields; returns them and the bytes after the record.
///
/// The record is the first `record_len` bytes of the block. After its
/// header come `attrs_len` bytes of attributes, then `cert_count`
/// certificates, each as long as the version its domain tag names, then the
/// signature, which ends the record exactly: `record_len` is 3,397 +
/// `attrs_len` + the certificates' lengths.
///
/// # Errors
///
/// `RecordBlock` for a header or a record past the block, `Algorithm`,
/// `CertificateCount` for more than [`MAX_CERTIFICATES`], then, inside the
/// record, `RecordLength` for a field past its end or bytes after the
/// signature, and `CertificateDomain` for a certificate whose tag names no
/// version.
pub(crate) fn record_parts(block: &[u8]) -> Result<(RecordParts<'_>, &[u8]), ParseError>
{
    let mut reader = Reader::new(block);
    let short = ParseError::RecordBlock;
    let record_len = reader.u32().ok_or(short)?;
    let algorithm = reader.u8().ok_or(short)?;
    let cert_count = reader.u8().ok_or(short)?;
    let attrs_len = reader.u16().ok_or(short)?;
    let signer_key_id = reader.array().ok_or(short)?;
    if algorithm != ALGORITHM_ED25519_ML_DSA_65
    {
        return Err(ParseError::Algorithm);
    }
    let count = usize::from(cert_count);
    if count > MAX_CERTIFICATES
    {
        return Err(ParseError::CertificateCount);
    }
    let (record, rest) = usize::try_from(record_len)
        .ok()
        .and_then(|len| block.split_at_checked(len))
        .ok_or(short)?;
    let inside = ParseError::RecordLength;
    let mut fields = Reader::new(record.get(RECORD_HEADER_LEN..).ok_or(inside)?);
    let signed = fields.take(usize::from(attrs_len)).ok_or(inside)?;
    let after_attrs = fields.rest();
    let mut certificates = [&[][..]; MAX_CERTIFICATES];
    for slot in certificates.iter_mut().take(count)
    {
        let (certificate, tail) = cut_certificate(fields.rest())?;
        *slot = certificate;
        fields = Reader::new(tail);
    }
    let chain_len = after_attrs.len().saturating_sub(fields.rest().len());
    let chain = after_attrs.get(..chain_len).ok_or(inside)?;
    let signature = fields.array_ref::<SIGNATURE_LEN>().ok_or(inside)?;
    if !fields.rest().is_empty()
    {
        return Err(inside);
    }
    let parts = RecordParts {
        signer_key_id,
        signed,
        chain,
        certificates,
        signature,
    };
    Ok((parts, rest))
}

/// The certificate at the start of `bytes`, as long as the version its
/// domain tag names, and the bytes after it.
///
/// # Errors
///
/// `RecordLength` when the tag or the certificate runs past `bytes`;
/// `CertificateDomain` when the tag names no version.
fn cut_certificate(bytes: &[u8]) -> Result<(&[u8], &[u8]), ParseError>
{
    let tag = bytes.first_chunk::<16>().ok_or(ParseError::RecordLength)?;
    // Each version's length is cut in its own arm, so the bytes after the
    // certificate begin at one of two places, never at a computed one, which
    // keeps a proof's read of the next tag at fixed offsets (docs/testing.md
    // § Bounded verification).
    match Version::of_domain(tag).ok_or(ParseError::CertificateDomain)?
    {
        Version::V2 => bytes.split_at_checked(LEN_V2),
        Version::V3 => bytes.split_at_checked(LEN_V3),
    }
    .ok_or(ParseError::RecordLength)
}

/// Decode the fields of a record.
///
/// # Errors
///
/// The errors of [`Attributes::parse`], then those of [`decode_chain`].
pub(crate) fn record_of(parts: RecordParts<'_>) -> Result<Record<'_>, ParseError>
{
    Ok(Record {
        signer_key_id: parts.signer_key_id,
        attrs: Attributes::parse(parts.signed)?,
        signed: parts.signed,
        certificates: decode_chain(parts.chain, parts.certificates)?,
        signature: parts.signature,
    })
}

/// The chain of the certificates `certificates` holds, in order up to the
/// first empty one, whose encodings `bytes` holds back to back.
///
/// # Errors
///
/// The errors of [`Certificate::parse`], in chain order; then
/// `CertificateCertify` unless every certificate but the last holds
/// `CERTIFY` and the last does not: an intermediate certifies the next key,
/// and the signing key certifies none.
pub(crate) fn decode_chain<'a>(
    bytes: &'a [u8],
    certificates: [&'a [u8]; MAX_CERTIFICATES],
) -> Result<Chain<'a>, ParseError>
{
    let mut links = [None; MAX_CERTIFICATES];
    let mut count = 0usize;
    for (link, &raw) in links.iter_mut().zip(certificates.iter())
    {
        if raw.is_empty()
        {
            break;
        }
        *link = Some(Certificate::parse(raw)?);
        count = count.saturating_add(1);
    }
    let placed = links
        .iter()
        .flatten()
        .enumerate()
        .all(|(at, link)| link.body.usage.certify == (at.saturating_add(1) < count));
    if !placed
    {
        return Err(ParseError::CertificateCertify);
    }
    Ok(Chain { bytes, links })
}

/// The number of certificates of the chain `bytes` encodes, back to back,
/// when the parser takes it as a record's.
///
/// # Errors
///
/// `Certificate` when `bytes` holds more than [`MAX_CERTIFICATES`]
/// certificates, bytes no certificate fills, or a chain [`decode_chain`]
/// refuses.
fn encodable_chain(bytes: &[u8]) -> Result<u8, EncodeError>
{
    let mut certificates = [&[][..]; MAX_CERTIFICATES];
    let mut rest = bytes;
    let mut count = 0u8;
    for slot in &mut certificates
    {
        if rest.is_empty()
        {
            break;
        }
        let (certificate, tail) = cut_certificate(rest).map_err(|_| EncodeError::Certificate)?;
        *slot = certificate;
        rest = tail;
        count = count.saturating_add(1);
    }
    if !rest.is_empty()
    {
        return Err(EncodeError::Certificate);
    }
    decode_chain(bytes, certificates).map_err(|_| EncodeError::Certificate)?;
    Ok(count)
}

/// The length of the trailer of `records`.
///
/// # Errors
///
/// `RecordCount` for no record or more than [`MAX_RECORDS`]; the errors of
/// [`Attributes::encoded_len`]; `TooLong` when the record block is longer
/// than `records_len` holds.
pub fn trailer_len(records: &[RecordSpec<'_>]) -> Result<usize, EncodeError>
{
    if records.is_empty() || records.len() > usize::from(MAX_RECORDS)
    {
        return Err(EncodeError::RecordCount);
    }
    let mut records_len = 0usize;
    for record in records
    {
        records_len = records_len
            .checked_add(record.encoded_len()?)
            .ok_or(EncodeError::TooLong)?;
    }
    u32::try_from(records_len).map_err(|_| EncodeError::TooLong)?;
    records_len
        .checked_add(FOOTER_LEN)
        .ok_or(EncodeError::TooLong)
}

/// Encode the trailer of `records` at the start of `out`, to follow
/// `body`; returns its length. `body` followed by the trailer parses with
/// [`split`].
///
/// # Errors
///
/// `NestedTrailer` when `body` ends in the footer magic; the errors of
/// [`trailer_len`]; `Certificate` for a record's certificates that are
/// not a chain the parser takes (more than [`MAX_CERTIFICATES`], bytes no
/// certificate fills, a certificate [`Certificate::parse`] refuses, or
/// `CERTIFY` out of its place); `BufferTooSmall` when `out` is shorter
/// than the trailer.
pub fn encode_trailer(
    body: &[u8],
    records: &[RecordSpec<'_>],
    out: &mut [u8],
) -> Result<usize, EncodeError>
{
    if body.ends_with(&MAGIC)
    {
        return Err(EncodeError::NestedTrailer);
    }
    let len = trailer_len(records)?;
    let records_len =
        u32::try_from(len.saturating_sub(FOOTER_LEN)).map_err(|_| EncodeError::TooLong)?;
    let count = u16::try_from(records.len()).map_err(|_| EncodeError::RecordCount)?;
    let mut writer = Writer::new(out);
    for record in records
    {
        record.write(&mut writer)?;
    }
    writer.put(&records_len.to_le_bytes())?;
    writer.put(&count.to_le_bytes())?;
    writer.put(&VERSION.to_le_bytes())?;
    writer.put(&MAGIC)?;
    Ok(len)
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::sync::OnceLock;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::cert::{self, CertificateBody, LEN_V2, LEN_V3};
    use crate::composite::PUBLIC_KEY_LEN;
    use crate::{Arch, Role, RoleSet, Usage};

    const BODY: &[u8] = b"\x7fELF and the rest of an image";

    static SUBJECT: crate::PublicKey = [0x55; PUBLIC_KEY_LEN];
    static INTERMEDIATE: crate::PublicKey = [0x5a; PUBLIC_KEY_LEN];
    static SIGNATURE: Signature = [0x99; SIGNATURE_LEN];

    fn attrs(name: &[u8]) -> Attributes<'_>
    {
        Attributes {
            body_len: 31,
            security_version: 2,
            roles: RoleSet::of(&[Role::Kernel]),
            arch: Arch::X86_64,
            body_hash: [0x44; 64],
            name,
        }
    }

    /// Every role, and `CERTIFY`: an intermediate's usage.
    const CERTIFIES: Usage = Usage {
        roles: RoleSet::ALL,
        certify: true,
    };

    /// Every role, without `CERTIFY`: a signing key's usage.
    const SIGNS: Usage = Usage {
        roles: RoleSet::ALL,
        certify: false,
    };

    /// The encoding of a certificate of `version` for `subject`, of `usage`.
    fn encode(version: cert::Version, subject: &crate::PublicKey, usage: Usage) -> Vec<u8>
    {
        let body = CertificateBody {
            version,
            subject_key: subject,
            issuer_key_id: [0x66; 16],
            serial: 1,
            usage,
            min_security_version: 0,
            max_security_version: u32::MAX,
            prefix: b"",
        };
        let mut out = vec![0u8; cert::MAX_LEN];
        let len = body.encode(&[0x77; SIGNATURE_LEN], &mut out).unwrap();
        out.truncate(len);
        out
    }

    /// A version-2 certificate of a signing key.
    fn certificate() -> &'static [u8]
    {
        static CERT: OnceLock<Vec<u8>> = OnceLock::new();
        CERT.get_or_init(|| encode(cert::Version::V2, &SUBJECT, SIGNS))
    }

    /// A three-key chain: a version-3 certificate of an intermediate, which
    /// holds `CERTIFY`, then a version-2 one of a signing key.
    fn chain() -> &'static [u8]
    {
        static CHAIN: OnceLock<Vec<u8>> = OnceLock::new();
        CHAIN.get_or_init(|| {
            [
                encode(cert::Version::V3, &INTERMEDIATE, CERTIFIES),
                encode(cert::Version::V2, &SUBJECT, SIGNS),
            ]
            .concat()
        })
    }

    fn record<'a>(name: &'a [u8], certificates: &'a [u8]) -> RecordSpec<'a>
    {
        RecordSpec {
            signer_key_id: [0x88; 16],
            attrs: attrs(name),
            certificates,
            signature: &SIGNATURE,
        }
    }

    /// `BODY` followed by the trailer of `records`.
    fn object(records: &[RecordSpec<'_>]) -> Vec<u8>
    {
        let mut out = BODY.to_vec();
        let len = trailer_len(records).unwrap();
        out.resize(BODY.len() + len, 0);
        assert_eq!(
            encode_trailer(BODY, records, &mut out[BODY.len()..]),
            Ok(len)
        );
        out
    }

    #[test]
    fn layout_matches_the_specification()
    {
        let bytes = object(&[record(b"kernel", certificate())]);
        let record_len = 3397 + 99 + 6 + 5409;
        assert_eq!(record_len, 24 + 105 + LEN_V2 + SIGNATURE_LEN);
        assert_eq!(bytes.len(), BODY.len() + record_len + 16);
        let r = &bytes[BODY.len()..];
        assert_eq!(&r[0..4], &u32::try_from(record_len).unwrap().to_le_bytes());
        assert_eq!(r[4], 2, "algorithm");
        assert_eq!(r[5], 1, "cert_count");
        assert_eq!(&r[6..8], &105u16.to_le_bytes());
        assert_eq!(&r[8..24], &[0x88; 16]);
        assert_eq!(&r[24..40], &crate::attrs::DOMAIN);
        assert_eq!(&r[123..129], b"kernel");
        assert_eq!(&r[129..5538], certificate());
        assert_eq!(&r[5538..8911], &SIGNATURE[..]);
        let footer = &r[8911..];
        assert_eq!(
            &footer[0..4],
            &u32::try_from(record_len).unwrap().to_le_bytes()
        );
        assert_eq!(&footer[4..6], &1u16.to_le_bytes());
        assert_eq!(&footer[6..8], &2u16.to_le_bytes());
        assert_eq!(&footer[8..16], b"SERAPHSG");
    }

    // Defect caught: a record of two certificates whose length, count or
    // chain order differs from the specification's, so another verifier
    // would read its certificates at other offsets.
    #[test]
    fn a_three_key_chain_lies_in_chain_order()
    {
        let bytes = object(&[record(b"kernel", chain())]);
        let record_len = 3397 + 105 + LEN_V3 + LEN_V2;
        let r = &bytes[BODY.len()..];
        assert_eq!(&r[0..4], &u32::try_from(record_len).unwrap().to_le_bytes());
        assert_eq!(r[5], 2, "cert_count");
        assert_eq!(&r[129..129 + LEN_V3], &chain()[..LEN_V3]);
        assert_eq!(&r[129 + LEN_V3 + 16..129 + LEN_V3 + 2000], &SUBJECT[..]);
        assert_eq!(&r[record_len - SIGNATURE_LEN..record_len], &SIGNATURE[..]);
        let signed = split(&bytes).unwrap();
        let parsed = signed.records().next().unwrap();
        let links: Vec<_> = parsed.certificates.iter().collect();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].body.subject_key, &INTERMEDIATE);
        assert!(links[0].body.usage.certify);
        assert_eq!(
            parsed.certificates.signing().unwrap().body.subject_key,
            &SUBJECT
        );
        assert_eq!(parsed.certificates.as_bytes(), chain());
    }

    #[test]
    fn round_trips()
    {
        let names: Vec<Vec<u8>> = (0..8u8)
            .map(|i| vec![b'a' + i; usize::from(i) + 1])
            .collect();
        let specs: Vec<RecordSpec<'_>> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let certificates: &[u8] = match i % 3
                {
                    0 => &[],
                    1 => certificate(),
                    _ => chain(),
                };
                record(name, certificates)
            })
            .collect();
        for count in 1..=specs.len()
        {
            let bytes = object(&specs[..count]);
            let signed = split(&bytes).unwrap();
            assert_eq!(signed.body(), BODY);
            let records: Vec<Record<'_>> = signed.records().collect();
            assert_eq!(records.len(), count);
            for (record, spec) in records.iter().zip(&specs)
            {
                assert_eq!(record.spec(), *spec);
                let mut encoded = vec![0u8; spec.attrs.encoded_len().unwrap()];
                spec.attrs.encode(&mut encoded).unwrap();
                assert_eq!(record.signed, encoded.as_slice());
            }
            // A trailer re-encoded from the parsed records is the same bytes.
            let respecs: Vec<RecordSpec<'_>> = records.iter().map(Record::spec).collect();
            assert_eq!(object(&respecs), bytes);
        }
    }

    #[test]
    fn refuses_each_malformed_footer_field()
    {
        let good = object(&[record(b"kernel", &[])]);
        let end = good.len();
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(split(&bytes), Err(error));
        };
        assert_eq!(split(&good[end - 15..]), Err(ParseError::TooShort));
        assert_eq!(split(&[]), Err(ParseError::TooShort));
        refuse(&|b| b[end - 1] = b'g', ParseError::Magic);
        // Version 1, the retired Ed25519 format, and a version not defined.
        refuse(&|b| b[end - 10] = 1, ParseError::Version);
        refuse(&|b| b[end - 10] = 3, ParseError::Version);
        refuse(
            &|b| b[end - 12..end - 10].copy_from_slice(&0u16.to_le_bytes()),
            ParseError::RecordCount,
        );
        refuse(
            &|b| b[end - 12..end - 10].copy_from_slice(&9u16.to_le_bytes()),
            ParseError::RecordCount,
        );
        refuse(
            &|b| b[end - 16..end - 12].copy_from_slice(&u32::MAX.to_le_bytes()),
            ParseError::RecordsLength,
        );
        let available = u32::try_from(end - 16 + 1).unwrap();
        refuse(
            &|b| b[end - 16..end - 12].copy_from_slice(&available.to_le_bytes()),
            ParseError::RecordsLength,
        );
        // A record count above the records the block holds.
        refuse(&|b| b[end - 12] = 2, ParseError::RecordBlock);
        // A block longer than its records: the body's last byte joins it.
        let longer = u32::try_from(end - 16 - BODY.len() + 1).unwrap();
        refuse(
            &|b| b[end - 16..end - 12].copy_from_slice(&longer.to_le_bytes()),
            ParseError::Algorithm,
        );
        // A block shorter than its records.
        let shorter = u32::try_from(end - 16 - BODY.len() - 1).unwrap();
        refuse(
            &|b| b[end - 16..end - 12].copy_from_slice(&shorter.to_le_bytes()),
            ParseError::Algorithm,
        );
    }

    #[test]
    fn refuses_unused_bytes_of_the_block()
    {
        // Two records whose footer claims one: the second is unused.
        let mut bytes = object(&[record(b"kernel", &[]), record(b"init", &[])]);
        let end = bytes.len();
        bytes[end - 12] = 1;
        assert_eq!(split(&bytes), Err(ParseError::RecordBlock));
    }

    #[test]
    fn refuses_each_malformed_record_field()
    {
        let good = object(&[record(b"kernel", certificate())]);
        let at = BODY.len();
        let cert_at = at + 129;
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(split(&bytes), Err(error));
        };
        // record_len one short and one past the record: the signature does
        // not end it, and a record past the block.
        refuse(&|b| b[at] -= 1, ParseError::RecordLength);
        refuse(&|b| b[at] += 1, ParseError::RecordBlock);
        refuse(&|b| b[at + 3] = 0x80, ParseError::RecordBlock);
        // A record_len shorter than the header.
        refuse(
            &|b| b[at..at + 4].copy_from_slice(&3u32.to_le_bytes()),
            ParseError::RecordLength,
        );
        refuse(&|b| b[at + 4] = 0, ParseError::Algorithm);
        // Algorithm 1, Ed25519 alone, is retired.
        refuse(&|b| b[at + 4] = 1, ParseError::Algorithm);
        refuse(&|b| b[at + 4] = 3, ParseError::Algorithm);
        refuse(&|b| b[at + 5] = 3, ParseError::CertificateCount);
        // No certificate counted: the certificate's bytes follow the
        // signature.
        refuse(&|b| b[at + 5] = 0, ParseError::RecordLength);
        // Two counted: the second's tag is the signature's first bytes.
        refuse(&|b| b[at + 5] = 2, ParseError::CertificateDomain);
        // attrs_len one more, record_len to match: the record overruns the
        // block by a byte.
        refuse(
            &|b| {
                b[at + 6] += 1;
                b[at] += 1;
            },
            ParseError::RecordBlock,
        );
        refuse(&|b| b[at + 24] = 0, ParseError::AttributesDomain);
        refuse(&|b| b[at + 24 + 28] = 9, ParseError::Roles);
        refuse(&|b| b[at + 24 + 98] = 9, ParseError::Arch);
        refuse(&|b| b[cert_at] = 0, ParseError::CertificateDomain);
        // A version-3 tag on a version-2 certificate's bytes: the record's
        // length no longer holds it.
        refuse(&|b| b[cert_at + 13] = b'3', ParseError::RecordLength);
        refuse(&|b| b[cert_at + 2024] = 1, ParseError::CertificateUsage);
        refuse(
            &|b| {
                b[cert_at + 2028] = 1;
                b[cert_at + 2032..cert_at + 2036].fill(0);
            },
            ParseError::CertificateRange,
        );
    }

    // Defect caught: a chain whose `CERTIFY` bits are out of place taken,
    // so a key that may certify signs an object, or a key that may not
    // certifies the signing key.
    #[test]
    fn refuses_certify_out_of_its_place()
    {
        let single = object(&[record(b"kernel", certificate())]);
        let mut certifying = single.clone();
        certifying[BODY.len() + 129 + 2027] |= 0x80;
        assert_eq!(split(&certifying), Err(ParseError::CertificateCertify));
        let pair = object(&[record(b"kernel", chain())]);
        let first = BODY.len() + 129;
        let second = first + LEN_V3;
        for edit in [first + 2027, second + 2027]
        {
            let mut bytes = pair.clone();
            bytes[edit] ^= 0x80;
            assert_eq!(
                split(&bytes),
                Err(ParseError::CertificateCertify),
                "byte {edit}"
            );
        }
    }

    #[test]
    fn refuses_a_nested_trailer()
    {
        let inner = object(&[record(b"init", &[])]);
        let records = [record(b"init", &[])];
        let len = trailer_len(&records).unwrap();
        let mut out = vec![0u8; len];
        assert_eq!(
            encode_trailer(&inner, &records, &mut out),
            Err(EncodeError::NestedTrailer)
        );
        let mut nested = inner.clone();
        nested.extend_from_slice(&inner[BODY.len()..]);
        assert_eq!(split(&nested), Err(ParseError::NestedTrailer));
    }

    #[test]
    fn encoder_refuses_what_the_parser_refuses()
    {
        let one = [record(b"kernel", &[])];
        assert_eq!(trailer_len(&[]), Err(EncodeError::RecordCount));
        assert_eq!(trailer_len(&[one[0]; 9]), Err(EncodeError::RecordCount));
        assert_eq!(
            trailer_len(&[record(b"", &[])]),
            Err(EncodeError::EmptyName)
        );
        // A signing key's certificate holding CERTIFY, three certificates,
        // a certificate cut short, bytes past the certificates, and a chain
        // whose intermediate lacks CERTIFY.
        let certify = encode(cert::Version::V2, &SUBJECT, CERTIFIES);
        let three = [chain(), certificate()].concat();
        let short = &certificate()[..LEN_V2 - 1];
        let trailing = [certificate(), &[0u8][..]].concat();
        let flat = [certificate(), certificate()].concat();
        for certificates in [&certify[..], &three, short, &trailing, &flat]
        {
            let records = [record(b"kernel", certificates)];
            let mut out = vec![0u8; trailer_len(&records).unwrap()];
            assert_eq!(
                encode_trailer(BODY, &records, &mut out),
                Err(EncodeError::Certificate)
            );
        }
        let len = trailer_len(&one).unwrap();
        let mut out = vec![0u8; len];
        assert_eq!(
            encode_trailer(BODY, &one, &mut out[..len - 1]),
            Err(EncodeError::BufferTooSmall)
        );
    }
}

/// Bounded proofs of the signed object's parse (docs/testing.md § Bounded
/// verification, Parser proofs), each on every input up to the bounds its
/// comment states.
///
/// How they compose into the property's check of [`split`]
/// (`property::split_holds`). The walk of the records is a loop whose step
/// is [`record_parts`] then [`record_of`], its state the rest of the block,
/// and it is proven by induction: the footer proof shows that the walk
/// starts on the block the footer gives, the bytes between the body and the
/// footer; the record-cut proofs, one for a header that names no
/// certificate or too many and one for a header that names one or two, run
/// the step's cut on any block, so the rest it hands the next step is the
/// block after the record, wherever the record ends; the record-decode proofs run its decode on any fields of each
/// certificate count and length; and the close proof checks what the walk
/// leaves. The attributes and the certificates the decode reads are proven on
/// any input by the proofs of `attrs.rs` and `cert.rs`. What lies outside
/// the proofs is the loop that drives the steps, `count` times in [`split`]
/// and one step a call in [`Records::next`]; the fuzz target `objsig`, the
/// replay of the checked-in inputs and the unit tests check it.
#[cfg(kani)]
mod proofs
{
    use super::{MAX_CERTIFICATES, RecordParts};
    use crate::{cert, property};

    /// Every object of at most 40 bytes holds the footer's contract: shorter
    /// than the footer, each refusal of its fields, and a block of up to 24
    /// bytes after a body of up to 24, a records length past them among them.
    /// The footer's fields are read at fixed offsets from the end, so 40 bytes
    /// reach each; the length check is one subtraction from the bytes before
    /// the footer, of any count.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_footer_reads_as_its_fields()
    {
        let bytes: [u8; 40] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::footer_holds(&bytes[..len]);
    }

    /// Every block of at most 3,498 bytes whose header names no certificate,
    /// or more than two, is cut into the fields of the record at its start,
    /// or refused as the record's header and length judge it: 3,498 bytes
    /// hold a record of no certificate whose attributes are 100 bytes (the
    /// fixed part and a one-byte name), and one byte after it, so each
    /// refusal of the header, a record of no certificate at every attributes'
    /// length, a record overrunning the block and one leaving bytes after it
    /// are reached. [`a_block_of_certificates_cuts_into_its_record_fields`]
    /// proves the counts of one and two. Loops: none past the header's reads.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_block_cuts_into_its_record_fields()
    {
        let bytes: [u8; 3_498] = kani::any();
        kani::assume(bytes[5] == 0 || usize::from(bytes[5]) > MAX_CERTIFICATES);
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::parts_holds(&bytes[..len]);
    }

    /// Every block of at most 14,446 bytes whose header names one or two
    /// certificates and 100 bytes of attributes is cut into the fields of the
    /// record at its start, or refused as its header, its length and the
    /// certificates' tags judge it: 14,446 bytes hold a record of two
    /// version-3 certificates and one byte after it, so a record of one
    /// certificate and of two of each pair of versions, each refusal of a
    /// certificate's tag and length, a record overrunning the block and one
    /// leaving bytes after it are reached. The attributes' length only moves
    /// where the first certificate starts, a cut
    /// [`every_block_cuts_into_its_record_fields`] proves at every length,
    /// and each certificate is cut by one step from where the one before it
    /// ends. The cut reads no byte but the header's and the tags', so those
    /// are any bytes and every other byte is zero, which stands for any.
    /// Loops: the cut of at most two certificates, and in each the compares
    /// of its 16-byte tag with the two versions' tags.
    #[kani::proof]
    #[kani::unwind(17)]
    fn a_block_of_certificates_cuts_into_its_record_fields()
    {
        let mut bytes = [0u8; 14_446];
        let header: [u8; 24] = kani::any();
        kani::assume(header[5] == 1 || header[5] == 2);
        bytes[..24].copy_from_slice(&header);
        bytes[6..8].copy_from_slice(&100u16.to_le_bytes());
        // The first tag after the attributes, and the second after a first
        // certificate of either version.
        for at in [124, 124 + cert::LEN_V2, 124 + cert::LEN_V3]
        {
            let tag: [u8; 16] = kani::any();
            bytes[at..at + 16].copy_from_slice(&tag);
        }
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::parts_holds(&bytes[..len]);
    }

    /// A record's fields of any signer, any signature, the certificates of
    /// `certificates` (empty past the record's count) back to back as its
    /// chain, and attributes of any of at most 103 bytes (the fixed part, a
    /// name of up to 3 and one more: every refusal of `Attributes::parse` but
    /// the one of a length past 65,535, a compare the unit tests check at the
    /// bound), decode into the record of their decodes, or the first refusal.
    fn record_decodes_its_fields<const N: usize>(
        chain: &[u8],
        certificates: [&[u8]; MAX_CERTIFICATES],
    )
    {
        let signed: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= signed.len());
        let signature: crate::Signature = kani::any();
        let parts = RecordParts {
            signer_key_id: kani::any(),
            signed: &signed[..len],
            chain,
            certificates,
            signature: &signature,
        };
        let _ = property::record_of_holds(parts);
    }

    /// [`record_decodes_its_fields`] for a record without a certificate.
    #[kani::proof]
    #[kani::unwind(65)]
    fn a_record_without_a_certificate_decodes_its_fields()
    {
        record_decodes_its_fields::<103>(&[], [&[], &[]]);
    }

    /// [`record_decodes_its_fields`] for a record of one certificate of any
    /// bytes of version 2's length, which [`super::record_parts`] cuts for a
    /// version-2 tag.
    #[kani::proof]
    #[kani::unwind(65)]
    fn a_record_with_a_version_2_length_certificate_decodes_its_fields()
    {
        let certificate: [u8; cert::LEN_V2] = kani::any();
        record_decodes_its_fields::<103>(&certificate, [&certificate, &[]]);
    }

    /// [`record_decodes_its_fields`] for a record of one certificate of any
    /// bytes of version 3's length, prefix field included.
    #[kani::proof]
    #[kani::unwind(67)]
    fn a_record_with_a_version_3_length_certificate_decodes_its_fields()
    {
        let certificate: [u8; cert::LEN_V3] = kani::any();
        record_decodes_its_fields::<103>(&certificate, [&certificate, &[]]);
    }

    /// [`record_decodes_its_fields`] for a record of two certificates of any
    /// bytes, each of version 2's length: the chain's `CERTIFY` rule judges
    /// the pair whatever their versions, which the proofs of one certificate
    /// of each length decode.
    #[kani::proof]
    #[kani::unwind(65)]
    fn a_record_with_two_certificates_decodes_its_fields()
    {
        let chain: [u8; 2 * cert::LEN_V2] = kani::any();
        let (first, second) = chain.split_at(cert::LEN_V2);
        record_decodes_its_fields::<103>(&chain, [first, second]);
    }

    /// [`record_decodes_its_fields`] for a certificate of neither length,
    /// which [`super::record_parts`] never cuts: one byte stands for any.
    #[kani::proof]
    #[kani::unwind(65)]
    fn a_certificate_of_another_length_is_refused()
    {
        let certificate: [u8; 1] = kani::any();
        record_decodes_its_fields::<103>(&certificate, [&certificate, &[]]);
    }

    /// Every body of at most 9 bytes and every rest of at most one holds the
    /// close's contract: the magic is 8 bytes, so 9 hold a body ending in it
    /// after another byte, and one byte stands for any rest left.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_close_holds()
    {
        let body: [u8; 9] = kani::any();
        let body_len: usize = kani::any();
        kani::assume(body_len <= body.len());
        let rest: [u8; 1] = kani::any();
        let rest_len: usize = kani::any();
        kani::assume(rest_len <= rest.len());
        let _ = property::close_holds(&body[..body_len], &rest[..rest_len]);
    }
}
