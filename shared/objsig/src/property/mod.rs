// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/property/mod.rs

//! The contract of the crate's parsers as one property over any input,
//! [`objsig_holds`], which the fuzz target `objsig` (`xtask/fuzz/targets`)
//! drives and the replay test of the checked-in inputs under `fuzz/objsig/`
//! runs on every `cargo xtask test`; the `proofs` modules of the parsers'
//! files prove its checks of each structure on every input up to their bounds
//! (docs/testing.md § Fuzzing, § Bounded verification). Each check judges a
//! parser against a reading of the format at its fixed offsets, written apart
//! from the parser's with the values docs/signing.md gives (§ Signed Object
//! Format, § Signed Attributes, § Certificate Format, § Trust Store,
//! § Configuration, Directory index): the
//! first rule the input breaks, in the order the parser documents, and every
//! field of what it accepts, each slice at its place in the input.

use core::ptr;

pub(crate) mod app;
pub(crate) mod trust;

pub use app::app_holds;
pub use trust::trust_holds;

use crate::attrs::Attributes;
use crate::cert::Certificate;
use crate::enrol::{self, EnrolError, EnrolledStore, Layout, Lists, Lock, TrustRequest};
use crate::index::{Digest, Index, IndexError, Names};
use crate::store::{self, ANCHOR_LEN, BuiltinLock, Enrolment, TrustStore};
use crate::trailer::{self, MAX_CERTIFICATES, Record, RecordParts};
use crate::{KeyId, ParseError, StoreError, Usage, key_id};

/// Check the contract of every parser of the crate on `input`: read as a
/// signed object, as signed attributes, as a certificate (its first 5,409 or
/// 5,474 bytes, as its tag names a version, or the whole input for any other
/// tag), as a trust store, as an enrolled store, as a trust request, as a
/// key file (the input past its first 64 bytes, under the pin those bytes
/// give), as an index of a directory and of the bundle, and as a trust file,
/// an anchor set and a statement index ([`trust_holds`]).
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn objsig_holds(input: &[u8])
{
    split_holds(input);
    let _ = attributes_holds(input);
    let _ = certificate_holds(
        certificate_len(input)
            .and_then(|len| input.get(..len))
            .unwrap_or(input),
    );
    trust_store_holds(input);
    enrolled_store_holds(input);
    trust_request_holds(input);
    let _ = key_file_holds(
        &bytes_at::<64>(input, 0),
        input.get(64..).unwrap_or_default(),
    );
    index_holds(input, Names::Directory);
    index_holds(input, Names::Bundle);
    trust_holds(input);
}

// ── Readings ────────────────────────────────────────────────────────────────

/// The `N` bytes of `bytes` at `at`, or zeros when they pass its end.
fn bytes_at<const N: usize>(bytes: &[u8], at: usize) -> [u8; N]
{
    bytes
        .get(at..)
        .and_then(<[u8]>::first_chunk::<N>)
        .copied()
        .unwrap_or([0; N])
}

/// The little-endian `u16` of `bytes` at `at`.
fn u16_at(bytes: &[u8], at: usize) -> u16
{
    u16::from_le_bytes(bytes_at(bytes, at))
}

/// The little-endian `u32` of `bytes` at `at`.
fn u32_at(bytes: &[u8], at: usize) -> u32
{
    u32::from_le_bytes(bytes_at(bytes, at))
}

/// The little-endian `u64` of `bytes` at `at`.
fn u64_at(bytes: &[u8], at: usize) -> u64
{
    u64::from_le_bytes(bytes_at(bytes, at))
}

/// The bytes of `bytes` from `from` for `len` bytes, empty when they pass
/// its end.
fn range(bytes: &[u8], from: usize, len: usize) -> &[u8]
{
    bytes
        .get(from..from.saturating_add(len))
        .unwrap_or_default()
}

/// Whether a usage mask holds a bit no role and not `CERTIFY` (bit 31) has:
/// the roles are bits 1 to 13.
const fn usage_is_foreign(bits: u32) -> bool
{
    bits & !(0x3ffe | 0x8000_0000) != 0
}

/// Whether a usage mask holds a role a `MACHINE_LOCAL` anchor may not: any
/// but machine-configuration (bit 11), owner-trust (bit 12) and
/// boot-configuration (bit 13), `CERTIFY` (bit 31) aside.
const fn usage_exceeds_machine_local(bits: u32) -> bool
{
    bits & !(0x3800 | 0x8000_0000) != 0
}

/// Whether a usage mask holds `CERTIFY` (bit 31).
const fn usage_certifies(bits: u32) -> bool
{
    bits & 0x8000_0000 != 0
}

/// The length of the certificate whose domain tag `bytes` begins with:
/// 5,409 for `seraph/cert/v2`, 5,474 for `seraph/cert/v3`, `None` for any
/// other 16 bytes or fewer than 16.
fn certificate_len(bytes: &[u8]) -> Option<usize>
{
    match bytes.first_chunk::<16>()
    {
        Some(b"seraph/cert/v2\0\0") => Some(5409),
        Some(b"seraph/cert/v3\0\0") => Some(5474),
        _ => None,
    }
}

/// Whether two slices are one place: the same slice, or both empty.
fn same_place(left: &[u8], right: &[u8]) -> bool
{
    ptr::eq(left, right) || (left.is_empty() && right.is_empty())
}

// ── The signed object ───────────────────────────────────────────────────────

/// A footer as read: the body, the record block, and the record count.
type Footer<'a> = (&'a [u8], &'a [u8], u16);

/// The footer of `object`, read at its offsets from the end: `records_len`,
/// `record_count`, `version`, the magic `SERAPHSG`.
fn footer_reading(object: &[u8]) -> Result<Footer<'_>, ParseError>
{
    let Some(at) = object.len().checked_sub(16)
    else
    {
        return Err(ParseError::TooShort);
    };
    let records_len = u32_at(object, at);
    let count = u16_at(object, at.saturating_add(4));
    if bytes_at::<8>(object, at.saturating_add(8)) != *b"SERAPHSG"
    {
        return Err(ParseError::Magic);
    }
    if u16_at(object, at.saturating_add(6)) != 2
    {
        return Err(ParseError::Version);
    }
    if !(1..=8).contains(&count)
    {
        return Err(ParseError::RecordCount);
    }
    let Some(body_len) = usize::try_from(records_len)
        .ok()
        .and_then(|len| at.checked_sub(len))
    else
    {
        return Err(ParseError::RecordsLength);
    };
    Ok((
        range(object, 0, body_len),
        range(object, body_len, at.saturating_sub(body_len)),
        count,
    ))
}

/// [`trailer::parse_footer`] reads the footer of `object` as its reading
/// does: the same refusal, or the body, the block and the count, each slice
/// at its place. Returns the reading.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn footer_holds(object: &[u8]) -> Result<Footer<'_>, ParseError>
{
    let expected = footer_reading(object);
    match (trailer::parse_footer(object), expected)
    {
        (Ok((body, block, count)), Ok((want_body, want_block, want_count))) =>
        {
            assert!(
                ptr::eq(body, want_body) && ptr::eq(block, want_block) && count == want_count,
                "a footer read as another body, block or count"
            );
        }
        (read, expected) =>
        {
            assert_eq!(
                read.err(),
                expected.err(),
                "a footer judged against its reading"
            );
        }
    }
    expected
}

/// The record at the start of `block`, read at its offsets: `record_len`,
/// `algorithm` (2), `cert_count` (0 to 2), `attrs_len` and the signer's key
/// id; the record, the block's first `record_len` bytes; and in it the
/// attributes, each certificate (as long as its tag's version) and the
/// signature (3,373 bytes), which ends the record.
fn parts_reading(block: &[u8]) -> Result<(RecordParts<'_>, &[u8]), ParseError>
{
    if block.len() < 24
    {
        return Err(ParseError::RecordBlock);
    }
    let [algorithm, cert_count] = bytes_at(block, 4);
    let attrs_len = usize::from(u16_at(block, 6));
    if algorithm != 2
    {
        return Err(ParseError::Algorithm);
    }
    if cert_count > 2
    {
        return Err(ParseError::CertificateCount);
    }
    let Some((record, rest)) = usize::try_from(u32_at(block, 0))
        .ok()
        .and_then(|len| block.split_at_checked(len))
    else
    {
        return Err(ParseError::RecordBlock);
    };
    let chain_at = attrs_len.saturating_add(24);
    if record.len() < chain_at
    {
        return Err(ParseError::RecordLength);
    }
    let mut tail = range(record, chain_at, record.len().saturating_sub(chain_at));
    let mut certificates = [&[][..]; 2];
    for slot in certificates.iter_mut().take(usize::from(cert_count))
    {
        if tail.len() < 16
        {
            return Err(ParseError::RecordLength);
        }
        // Each version's length is cut in its own arm, so the bytes after
        // the certificate begin at one of two places, which a proof reads
        // the next tag at.
        let cut = match certificate_len(tail)
        {
            None => return Err(ParseError::CertificateDomain),
            Some(5409) => tail.split_at_checked(5409),
            Some(_) => tail.split_at_checked(5474),
        };
        let Some((certificate, after)) = cut
        else
        {
            return Err(ParseError::RecordLength);
        };
        *slot = certificate;
        tail = after;
    }
    let Ok(signature) = <&[u8; 3373]>::try_from(tail)
    else
    {
        return Err(ParseError::RecordLength);
    };
    let chain_len = record.len().saturating_sub(chain_at).saturating_sub(3373);
    let parts = RecordParts {
        signer_key_id: bytes_at(block, 8),
        signed: range(record, 24, attrs_len),
        chain: range(record, chain_at, chain_len),
        certificates,
        signature,
    };
    Ok((parts, rest))
}

/// [`trailer::record_parts`] cuts the record at the start of `block` as its
/// reading does: the same refusal, or the same fields, each slice at its
/// place, and the same bytes after it. Returns the reading.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn parts_holds(block: &[u8]) -> Result<(RecordParts<'_>, &[u8]), ParseError>
{
    let expected = parts_reading(block);
    match (trailer::record_parts(block), expected)
    {
        (Ok((parts, rest)), Ok((want, want_rest))) =>
        {
            assert!(
                parts.signer_key_id == want.signer_key_id
                    && ptr::eq(parts.signed, want.signed)
                    && ptr::eq(parts.chain, want.chain)
                    && parts
                        .certificates
                        .iter()
                        .zip(want.certificates.iter())
                        .all(|(cut, read)| same_place(cut, read))
                    && ptr::eq(parts.signature, want.signature)
                    && ptr::eq(rest, want_rest),
                "a record cut into other fields"
            );
        }
        (read, expected) =>
        {
            assert_eq!(
                read.err(),
                expected.err(),
                "a record judged against its reading"
            );
        }
    }
    expected
}

/// [`trailer::record_of`] decodes a record's fields into the record of its
/// attributes as [`attributes_holds`] judges them and its certificates, the
/// non-empty ones in order, as [`Certificate::parse`] decodes each (which
/// [`certificate_holds`] judges on its own): the attributes' refusal first,
/// then each certificate's, then `CertificateCertify` unless the usage of
/// every certificate but the last holds `CERTIFY` and the last's does not.
/// Returns the record.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn record_of_holds(parts: RecordParts<'_>) -> Result<Record<'_>, ParseError>
{
    let record = trailer::record_of(parts);
    let expected = attributes_holds(parts.signed).and_then(|attrs| {
        let mut links = [None; MAX_CERTIFICATES];
        let count = parts
            .certificates
            .iter()
            .take_while(|raw| !raw.is_empty())
            .count();
        for (link, &raw) in links.iter_mut().zip(parts.certificates.iter()).take(count)
        {
            *link = Some(Certificate::parse(raw)?);
        }
        for (at, raw) in parts.certificates.iter().take(count).enumerate()
        {
            let last = at.saturating_add(1) == count;
            if usage_certifies(u32_at(raw, 2024)) == last
            {
                return Err(ParseError::CertificateCertify);
            }
        }
        Ok((attrs, links))
    });
    match (&record, expected)
    {
        (Ok(record), Ok((attrs, links))) =>
        {
            let mut decoded = record.certificates.iter();
            assert!(
                record.signer_key_id == parts.signer_key_id
                    && same_attributes(&record.attrs, &attrs)
                    && ptr::eq(record.signed, parts.signed)
                    && ptr::eq(record.certificates.as_bytes(), parts.chain)
                    && links
                        .iter()
                        .all(|link| same_certificate(decoded.next().copied(), *link))
                    && decoded.next().is_none()
                    && ptr::eq(record.signature, parts.signature),
                "a record decoded as other fields"
            );
        }
        (read, expected) =>
        {
            assert_eq!(
                read.as_ref().err(),
                expected.as_ref().err(),
                "a record judged against its fields"
            );
        }
    }
    record
}

/// Whether two attributes are one decode: their fields equal, the name at
/// one place.
fn same_attributes(left: &Attributes<'_>, right: &Attributes<'_>) -> bool
{
    left.body_len == right.body_len
        && left.security_version == right.security_version
        && left.roles == right.roles
        && left.arch == right.arch
        && left.body_hash == right.body_hash
        && ptr::eq(left.name, right.name)
}

/// Whether two certificates, or none, are one decode: their fields equal,
/// each slice at one place.
fn same_certificate(left: Option<Certificate<'_>>, right: Option<Certificate<'_>>) -> bool
{
    match (left, right)
    {
        (None, None) => true,
        (Some(left), Some(right)) =>
        {
            let (one, other) = (&left.body, &right.body);
            ptr::eq(left.as_bytes(), right.as_bytes())
                && ptr::eq(left.signed(), right.signed())
                && ptr::eq(left.signature, right.signature)
                && ptr::eq(one.subject_key, other.subject_key)
                && one.issuer_key_id == other.issuer_key_id
                && one.serial == other.serial
                && one.usage == other.usage
                && one.min_security_version == other.min_security_version
                && one.max_security_version == other.max_security_version
                && one.version == other.version
                && ptr::eq(one.prefix, other.prefix)
        }
        _ => false,
    }
}

/// [`trailer::close`] refuses exactly bytes of the block past the last
/// record, then a body ending in the magic `SERAPHSG`.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn close_holds(body: &[u8], rest: &[u8]) -> Result<(), ParseError>
{
    let expected = if !rest.is_empty()
    {
        Err(ParseError::RecordBlock)
    }
    else if body.len() >= 8 && bytes_at::<8>(body, body.len().saturating_sub(8)) == *b"SERAPHSG"
    {
        Err(ParseError::NestedTrailer)
    }
    else
    {
        Ok(())
    };
    assert_eq!(
        trailer::close(body, rest),
        expected,
        "a close judged otherwise"
    );
    expected
}

/// The walk of a signed object by the checks above: its footer, each record
/// in turn from the start of the block, then the close.
fn split_walk(object: &[u8]) -> Result<Footer<'_>, ParseError>
{
    let (body, block, count) = footer_holds(object)?;
    let mut cursor = block;
    for _ in 0..count
    {
        let (parts, tail) = parts_holds(cursor)?;
        record_of_holds(parts)?;
        cursor = tail;
    }
    close_holds(body, cursor)?;
    Ok((body, block, count))
}

/// [`trailer::split`] takes exactly the objects whose walk passes, with the
/// walk's body and its records in order, and refuses the others with the
/// walk's first refusal; and the trailer the records encode to is as long as
/// the object less its body.
pub(crate) fn split_holds(object: &[u8])
{
    match (trailer::split(object), split_walk(object))
    {
        (Ok(signed), Ok((body, block, count))) =>
        {
            assert!(
                ptr::eq(signed.body(), body),
                "an object split at another body"
            );
            let mut records = signed.records();
            let mut cursor = block;
            // The trailer's length: the footer's 16 bytes and each record's,
            // as the encoder gives a trailer of that record alone.
            let mut encoded: Result<usize, crate::EncodeError> = Ok(16);
            for _ in 0..count
            {
                let walked = trailer::record_parts(cursor).and_then(|(parts, tail)| {
                    cursor = tail;
                    trailer::record_of(parts)
                });
                let record = records.next();
                assert_eq!(
                    record.ok_or(ParseError::RecordBlock),
                    walked,
                    "a record yielded out of the walk"
                );
                if let Some(record) = record
                {
                    let alone = trailer::trailer_len(&[record.spec()]);
                    encoded =
                        encoded.and_then(|len| Ok(len.saturating_add(alone?.saturating_sub(16))));
                }
            }
            assert!(records.next().is_none(), "a record yielded past the count");
            assert_eq!(
                encoded,
                Ok(object.len().saturating_sub(body.len())),
                "the records encode to a trailer of another length"
            );
        }
        (read, walked) =>
        {
            assert_eq!(
                read.err(),
                walked.err(),
                "an object judged against its walk"
            );
        }
    }
}

// ── Attributes and certificate ──────────────────────────────────────────────

/// Signed attributes as read.
struct AttributesReading<'a>
{
    body_len: u64,
    security_version: u32,
    roles: u32,
    body_hash: [u8; 64],
    arch: u8,
    name: &'a [u8],
}

/// The signed attributes `bytes` fills, read at their offsets: the domain
/// tag `seraph/obj/v3`, `body_len`, `security_version`, `roles`,
/// `body_hash`, `name_len` and `arch`, then the name, 99 to 355 bytes in all,
/// a name of at most 256. A role set holds bits 1 to 13 only, at least one,
/// and kernel (1), init (2), enrolment (9) or app (10) only alone; `arch` is 1
/// or 2.
fn attributes_reading(bytes: &[u8]) -> Result<AttributesReading<'_>, ParseError>
{
    if !(99..=355).contains(&bytes.len())
    {
        return Err(ParseError::AttributesLength);
    }
    if bytes_at::<16>(bytes, 0) != *b"seraph/obj/v3\0\0\0"
    {
        return Err(ParseError::AttributesDomain);
    }
    let roles = u32_at(bytes, 28);
    let alone = (1 << 1) | (1 << 2) | (1 << 9) | (1 << 10);
    if roles & !0x3ffe != 0 || roles == 0 || (roles & alone != 0 && roles.count_ones() != 1)
    {
        return Err(ParseError::Roles);
    }
    let [arch] = bytes_at(bytes, 98);
    if !matches!(arch, 1 | 2)
    {
        return Err(ParseError::Arch);
    }
    let name_len = usize::from(u16_at(bytes, 96));
    if name_len == 0
    {
        return Err(ParseError::EmptyName);
    }
    if bytes.len() != name_len.saturating_add(99)
    {
        return Err(ParseError::AttributesLength);
    }
    Ok(AttributesReading {
        body_len: u64_at(bytes, 16),
        security_version: u32_at(bytes, 24),
        roles,
        body_hash: bytes_at(bytes, 32),
        arch,
        name: bytes.get(99..).unwrap_or_default(),
    })
}

/// [`Attributes::parse`] decodes `bytes` as its reading does: the same
/// refusal, or the same fields, the name at its place; and attributes it
/// takes encode to as many bytes. Returns the parse.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn attributes_holds(bytes: &[u8]) -> Result<Attributes<'_>, ParseError>
{
    let parsed = Attributes::parse(bytes);
    match (&parsed, attributes_reading(bytes))
    {
        (Ok(attrs), Ok(want)) =>
        {
            assert!(
                attrs.body_len == want.body_len
                    && attrs.security_version == want.security_version
                    && attrs.roles.bits() == want.roles
                    && attrs.body_hash == want.body_hash
                    && attrs.arch as u8 == want.arch
                    && ptr::eq(attrs.name, want.name),
                "attributes decoded as other fields"
            );
            assert_eq!(
                attrs.encoded_len(),
                Ok(bytes.len()),
                "attributes taken encode to another length"
            );
        }
        (read, expected) =>
        {
            assert_eq!(
                read.as_ref().err(),
                expected.as_ref().err(),
                "attributes judged against their reading"
            );
        }
    }
    parsed
}

/// The refusal of a certificate, read at its offsets: the domain tag
/// `seraph/cert/v2` or `seraph/cert/v3`, a length of that version's 5,409 or
/// 5,474 bytes, a usage of no foreign bit, a security-version range `min` (at
/// 2,028) to `max` (at 2,032) not empty, and for version 3 a prefix
/// ([`prefix_reading`]).
fn certificate_refusal(bytes: &[u8]) -> Option<ParseError>
{
    let Some(len) = certificate_len(bytes)
    else
    {
        return Some(ParseError::CertificateDomain);
    };
    // The length is compared with each version's constant, so a proof over
    // bytes of one length reads them by that length alone.
    if !matches!((len, bytes.len()), (5409, 5409) | (5474, 5474))
    {
        Some(ParseError::CertificateLength)
    }
    else if usage_is_foreign(u32_at(bytes, 2024))
    {
        Some(ParseError::CertificateUsage)
    }
    else if u32_at(bytes, 2032) < u32_at(bytes, 2028)
    {
        Some(ParseError::CertificateRange)
    }
    else if bytes.len() == 5474 && prefix_reading(bytes).is_none()
    {
        Some(ParseError::CertificatePrefix)
    }
    else
    {
        None
    }
}

/// The prefix of a version-3 certificate, read at its offsets: `prefix_len`
/// at 2,036 and the 64-byte field at 2,037, judged as [`prefix_form_reading`]
/// says; the prefix at its place, or `None` for any other field.
fn prefix_reading(bytes: &[u8]) -> Option<&[u8]>
{
    let len = usize::from(*bytes.get(2036)?);
    (bytes.len() >= 2101 && prefix_form_reading(len, &bytes_at::<64>(bytes, 2037)))
        .then(|| range(bytes, 2037, len))
}

/// Whether a 64-byte prefix field holds a prefix of `len` bytes: `len` at
/// most 64, NUL bytes after the prefix, and the prefix of the form
/// `crate::prefix` defines: empty, or components of `a` to `z`, `0` to `9`
/// and `-`, neither beginning nor ending with `-`, joined by single `.`.
fn prefix_form_reading(len: usize, field: &[u8; 64]) -> bool
{
    if len > 64
    {
        return false;
    }
    // Scan the whole field byte by byte, every byte judged: past the prefix
    // a NUL; in it a component's byte, or a `.` between two components; a
    // `-` neither after nor before a boundary.
    let mut held = true;
    let mut boundary = true;
    for (at, &byte) in field.iter().enumerate()
    {
        let next = field
            .get(at.saturating_add(1))
            .copied()
            .filter(|_| at.saturating_add(1) < len);
        held &= if at >= len
        {
            byte == 0
        }
        else
        {
            match byte
            {
                b'a'..=b'z' | b'0'..=b'9' => true,
                b'-' => !boundary && next.is_some_and(|next| next != b'.'),
                b'.' => !boundary && next.is_some(),
                _ => false,
            }
        };
        boundary = byte == b'.';
    }
    held
}

/// [`Certificate::parse`] refuses `bytes` as its reading does, and decodes
/// a certificate it takes as its fields at their offsets: the version its tag
/// names, the subject key at 16, the issuer's key id at 2,000, the serial at
/// 2,016, the usage, the range, the prefix (empty for version 2), and the
/// signature after the 2,036 or 2,101 signed bytes, each slice at its place.
/// Returns the parse.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn certificate_holds(bytes: &[u8]) -> Result<Certificate<'_>, ParseError>
{
    let parsed = Certificate::parse(bytes);
    match (&parsed, certificate_refusal(bytes))
    {
        (Ok(certificate), None) =>
        {
            let body = &certificate.body;
            let v3 = bytes.len() == 5474;
            let signed_len = if v3 { 2101 } else { 2036 };
            let prefix = if v3
            {
                prefix_reading(bytes)
            }
            else
            {
                Some(range(bytes, 0, 0))
            };
            assert!(
                (body.version == crate::cert::Version::V3) == v3
                    && ptr::eq(body.subject_key.as_slice(), range(bytes, 16, 1984))
                    && body.issuer_key_id == bytes_at::<16>(bytes, 2000)
                    && body.serial == u64_at(bytes, 2016)
                    && body.usage.to_bits() == u32_at(bytes, 2024)
                    && body.min_security_version == u32_at(bytes, 2028)
                    && body.max_security_version == u32_at(bytes, 2032)
                    && prefix.is_some_and(|prefix| same_place(body.prefix, prefix))
                    && ptr::eq(
                        certificate.signature.as_slice(),
                        range(bytes, signed_len, 3373)
                    )
                    && ptr::eq(certificate.signed(), range(bytes, 0, signed_len))
                    && ptr::eq(certificate.as_bytes(), bytes),
                "a certificate decoded as other fields"
            );
        }
        (read, refusal) =>
        {
            assert_eq!(
                read.as_ref().err().copied(),
                refusal,
                "a certificate judged against its reading"
            );
        }
    }
    parsed
}

// ── Trust stores ────────────────────────────────────────────────────────────

/// The key id of an anchor's encoding: that of its first 1,984 bytes.
fn anchor_key_id(raw: &[u8; ANCHOR_LEN]) -> KeyId
{
    raw.first_chunk().map_or([0; 16], key_id)
}

/// The label of an anchor's 32-byte field, read from its end: the text
/// before its trailing NUL bytes, which holds no NUL, at least one byte, and
/// is UTF-8.
fn label_reading(field: &[u8]) -> Option<&str>
{
    let end = field
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |at| at.saturating_add(1));
    let text = field.get(..end).unwrap_or_default();
    if text.is_empty() || text.contains(&0)
    {
        return None;
    }
    core::str::from_utf8(text).ok()
}

/// [`store::anchor_parts`] cuts an anchor into its fields where they lie:
/// the key at 0, the usage and flags words at 1,984 and 1,988, the label
/// field at 1,992. Returns the words and the label field.
pub(crate) fn anchor_parts_holds(raw: &[u8; ANCHOR_LEN]) -> (u32, u32, &[u8; 32])
{
    let parts = store::anchor_parts(raw);
    assert!(
        parts.is_some_and(|(key, usage, flags, label)| {
            ptr::eq(key.as_slice(), range(raw, 0, 1984))
                && usage == u32_at(raw, 1984)
                && flags == u32_at(raw, 1988)
                && ptr::eq(label.as_slice(), range(raw, 1992, 32))
        }),
        "an anchor cut elsewhere"
    );
    parts.map_or((0, 0, &[0; 32]), |(_, usage, flags, label)| {
        (usage, flags, label)
    })
}

/// [`store::anchor_checks`] judges an anchor's words and label field, of any
/// length, as a reading of them does: a usage of no foreign bit, flags of no
/// bit but `LOCAL` and `MACHINE_LOCAL` and not both, for a `MACHINE_LOCAL`
/// anchor a usage of no role but machine-configuration, owner-trust and
/// boot-configuration (`CERTIFY` aside), then a label in its form; and decodes
/// those it takes as that usage, those flags and label, the label in its
/// place. Returns whether the anchor is `MACHINE_LOCAL`.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's step"
)]
pub(crate) fn anchor_checks_holds(usage: u32, flags: u32, field: &[u8])
-> Result<bool, StoreError>
{
    let label = label_reading(field);
    let expected = if usage_is_foreign(usage)
    {
        Err(StoreError::AnchorUsage)
    }
    else if flags & !3 != 0 || flags == 3
    {
        Err(StoreError::AnchorFlags)
    }
    else if flags == 2 && usage_exceeds_machine_local(usage)
    {
        Err(StoreError::MachineLocalUsage)
    }
    else if label.is_none()
    {
        Err(StoreError::Label)
    }
    else
    {
        Ok(flags == 2)
    };
    let checked = store::anchor_checks(usage, flags, field);
    assert_eq!(
        checked.map(|(_, _, machine_local, _)| machine_local),
        expected,
        "an anchor's fields judged against their reading"
    );
    if let (Ok((read_usage, local, machine_local, text)), Some(label)) = (checked, label)
    {
        assert!(
            read_usage.to_bits() == usage
                && local == (flags == 1)
                && machine_local == (flags == 2)
                && ptr::eq(text, label),
            "an anchor's fields decoded otherwise"
        );
    }
    expected
}

/// [`store::in_order`] takes `id` exactly when it is above `previous`, or
/// nothing comes before it.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn in_order_holds(previous: Option<KeyId>, id: KeyId) -> Result<KeyId, StoreError>
{
    let expected = if previous.is_none_or(|before| before < id)
    {
        Ok(id)
    }
    else
    {
        Err(StoreError::AnchorOrder)
    };
    assert_eq!(
        store::in_order(previous, id),
        expected,
        "an order judged otherwise"
    );
    expected
}

/// Whether a decoded anchor's usage, `local` and `machine_local` are those the
/// usage and flags `words` hold: the usage bit for bit, `LOCAL` flag 1 and
/// `MACHINE_LOCAL` flag 2.
fn words_hold(words: (u32, u32), decoded: (Usage, bool, bool)) -> bool
{
    let (usage, local, machine_local) = decoded;
    usage.to_bits() == words.0 && local == (words.1 == 1) && machine_local == (words.1 == 2)
}

/// The step of the walk of a store's anchors, as the loops of
/// [`TrustStore::parse`] and `enrol::parse_blob` take it: the anchor's
/// parts, their checks, then the order of `id` after `previous`; returns
/// `id` and whether the anchor is `MACHINE_LOCAL`, which the walk judges
/// next ([`one_machine_local_holds`]). And
/// the lookups' walk ([`store::decoded`]) decodes an anchor the checks take
/// as those fields, the usage and the flags as its words hold them and the key
/// and the label at their places, and skips one they refuse.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn anchor_holds(
    previous: Option<KeyId>,
    raw: &[u8; ANCHOR_LEN],
    id: KeyId,
) -> Result<(KeyId, bool), StoreError>
{
    let (usage, flags, field) = anchor_parts_holds(raw);
    let checked = anchor_checks_holds(usage, flags, field);
    let decoded = store::decoded(core::slice::from_ref(raw)).next();
    assert_eq!(
        decoded.is_some(),
        checked.is_ok(),
        "an anchor decoded against its checks"
    );
    if let (Some(anchor), Some(label)) = (decoded, label_reading(field))
    {
        assert!(
            ptr::eq(anchor.key.as_slice(), range(raw, 0, 1984))
                && words_hold(
                    (usage, flags),
                    (anchor.usage, anchor.local, anchor.machine_local),
                )
                && ptr::eq(anchor.label, label),
            "an anchor decoded as other fields"
        );
    }
    let marked = checked?;
    Ok((in_order_holds(previous, id)?, marked))
}

/// [`store::one_machine_local`] takes an anchor marked `MACHINE_LOCAL`
/// exactly when none before it was; returns whether one now has been.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`seen` and `marked` are data: whether an earlier anchor of the walk carried \
              MACHINE_LOCAL, and whether this one does"
)]
pub(crate) fn one_machine_local_holds(seen: bool, marked: bool) -> Result<bool, StoreError>
{
    let expected = if seen && marked
    {
        Err(StoreError::MachineLocal)
    }
    else
    {
        Ok(seen || marked)
    };
    assert_eq!(
        store::one_machine_local(seen, marked),
        expected,
        "a second MACHINE_LOCAL judged otherwise"
    );
    expected
}

/// [`store::ascending`] holds exactly for key ids each below the next.
pub(crate) fn ascending_holds(ids: &[KeyId]) -> bool
{
    let expected = (1..ids.len()).all(|at| ids.get(at.saturating_sub(1)) < ids.get(at));
    assert_eq!(store::ascending(ids), expected, "an order judged otherwise");
    expected
}

/// The built-in lock three bytes give, read apart from the parser's: each
/// flag 0 or 1, the enrolment 0 `console`, 1 `signed` or 2 `closed`.
fn builtin_lock_reading([secure, enrolment, knobs]: [u8; 3]) -> Option<BuiltinLock>
{
    let flag = |byte: u8| match byte
    {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let enrolment = match enrolment
    {
        0 => Enrolment::Console,
        1 => Enrolment::Signed,
        2 => Enrolment::Closed,
        _ => return None,
    };
    Some(BuiltinLock {
        secure_boot_required: flag(secure)?,
        enrolment,
        debug_knobs_refused: flag(knobs)?,
    })
}

/// A store's anchors and revoked key ids, cut out as read.
type Cut<'a> = (&'a [u8], &'a [u8]);

/// The anchors and revoked key ids of a blob whose header is `header` bytes
/// long and holds the anchor count at `counts_at` and the revoked count
/// after it: 2,024 bytes an anchor and 16 a key id, filling the rest of the
/// blob exactly.
fn cut_reading(bytes: &[u8], header: usize, counts_at: usize) -> Option<Cut<'_>>
{
    let anchors = usize::from(u16_at(bytes, counts_at)).saturating_mul(2024);
    let revoked = usize::from(u16_at(bytes, counts_at.saturating_add(2))).saturating_mul(16);
    (bytes.len() == header.saturating_add(anchors).saturating_add(revoked)).then(|| {
        (
            range(bytes, header, anchors),
            range(bytes, header.saturating_add(anchors), revoked),
        )
    })
}

/// [`store::store_layout`] reads a trust store's header as its reading does:
/// at least 21 bytes, the magic `SRPHTRST`, version 3, the lock's three
/// bytes in their ranges, an anchor, and as long as its counts give; the
/// floor, the lock, the anchors and the revoked key ids at their places.
/// Returns the layout.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn store_layout_holds(bytes: &[u8]) -> Result<TrustStore<'_>, StoreError>
{
    let layout = store::store_layout(bytes);
    let lock = builtin_lock_reading(bytes_at::<3>(bytes, 18));
    let expected = if bytes.len() < 21
    {
        Err(StoreError::Length)
    }
    else if bytes_at::<8>(bytes, 0) != *b"SRPHTRST"
    {
        Err(StoreError::Magic)
    }
    else if u16_at(bytes, 8) != 3
    {
        Err(StoreError::Version)
    }
    else if lock.is_none()
    {
        Err(StoreError::Lock)
    }
    else if u16_at(bytes, 10) == 0
    {
        Err(StoreError::NoAnchor)
    }
    else
    {
        cut_reading(bytes, 21, 10).ok_or(StoreError::Length)
    };
    match (&layout, expected)
    {
        (Ok(store), Ok((anchors, revoked))) =>
        {
            assert!(
                store.security_floor() == u32_at(bytes, 14)
                    && Some(store.lock()) == lock
                    && ptr::eq(store.raw_anchors().as_flattened(), anchors)
                    && ptr::eq(store.revoked().as_flattened(), revoked),
                "a store laid out as other lists"
            );
        }
        (read, expected) =>
        {
            assert_eq!(
                read.as_ref().err(),
                expected.err().as_ref(),
                "a store judged against its reading"
            );
        }
    }
    layout
}

/// The walk of a trust store by the checks above: its layout, each anchor
/// in turn and a second `MACHINE_LOCAL`, then the revoked key ids' order.
fn store_walk(bytes: &[u8]) -> Result<TrustStore<'_>, StoreError>
{
    let store = store_layout_holds(bytes)?;
    let mut previous = None;
    let mut seen = false;
    for raw in store.raw_anchors()
    {
        let (id, marked) = anchor_holds(previous, raw, anchor_key_id(raw))?;
        previous = Some(id);
        seen = one_machine_local_holds(seen, marked)?;
    }
    if !ascending_holds(store.revoked())
    {
        return Err(StoreError::RevokedOrder);
    }
    Ok(store)
}

/// [`TrustStore::parse`] takes exactly the stores whose walk passes, as the
/// walk's store, and refuses the others with the walk's refusal; and a store
/// it takes finds each of its anchors by key id and each revoked key id.
pub(crate) fn trust_store_holds(bytes: &[u8])
{
    match (TrustStore::parse(bytes), store_walk(bytes))
    {
        (Ok(store), Ok(walked)) =>
        {
            assert_eq!(store, walked, "a store taken as another");
            for (anchor, raw) in store.anchors().zip(store.raw_anchors())
            {
                assert!(
                    anchor.key_id == anchor_key_id(raw)
                        && store.anchor(&anchor.key_id) == Some(anchor),
                    "an anchor not found by its key id"
                );
            }
            assert_eq!(store.anchors().count(), store.raw_anchors().len());
            for id in store.revoked()
            {
                assert!(store.is_revoked(id), "a revoked key id not found");
            }
        }
        (read, walked) =>
        {
            assert_eq!(read.err(), walked.err(), "a store judged against its walk");
        }
    }
}

/// The lock 91 bytes give, read apart from the parser's: the built-in lock's
/// three bytes, `lock_root` at 3 (64 zero bytes for none), `machine_id` at
/// 67, `generation` at 83.
fn lock_reading(bytes: &[u8]) -> Option<Lock>
{
    let level = builtin_lock_reading(bytes_at::<3>(bytes, 0))?;
    let root = bytes_at::<64>(bytes, 3);
    Some(Lock {
        level,
        lock_root: root.iter().any(|&byte| byte != 0).then_some(root),
        machine_id: bytes_at::<16>(bytes, 67),
        generation: u64_at(bytes, 83),
    })
}

/// [`Lock::decode`] reads a lock as its reading does. Returns the lock.
pub(crate) fn lock_holds(bytes: &[u8; enrol::LOCK_LEN]) -> Option<Lock>
{
    let expected = lock_reading(bytes);
    assert_eq!(Lock::decode(bytes), expected, "a lock read otherwise");
    expected
}

/// A blob's header as read: its header length, its lock, and its item
/// lengths after it, the anchors', the revoked key ids' and the keys'.
type Header = (usize, Option<Lock>, [usize; 3]);

/// The header of a blob begun by `magic`, read at its offsets: version 1 of
/// either format (14 bytes), version 2 of the enrolled store (105 bytes, the
/// lock at 14, pinned anchors of 104 bytes) or of a request (108 bytes, the
/// key count at 14, `lock_present` at 16 and the lock field at 17, all zero
/// when it is 0).
fn header_reading(bytes: &[u8], magic: [u8; 8]) -> Result<Header, EnrolError>
{
    if bytes.len() < 10
    {
        return Err(EnrolError::Length);
    }
    if bytes_at::<8>(bytes, 0) != magic
    {
        return Err(EnrolError::Magic);
    }
    let store = magic == *b"SRPHENRL";
    let header = match (u16_at(bytes, 8), store)
    {
        (1, _) => 14,
        (2, true) => 105,
        (2, false) => 108,
        _ => return Err(EnrolError::Version),
    };
    if bytes.len() < header
    {
        return Err(EnrolError::Length);
    }
    let anchors = usize::from(u16_at(bytes, 10));
    let revoked = usize::from(u16_at(bytes, 12));
    match header
    {
        14 => Ok((
            14,
            None,
            [anchors.saturating_mul(2024), revoked.saturating_mul(16), 0],
        )),
        105 =>
        {
            let lock = lock_holds(&bytes_at::<91>(bytes, 14)).ok_or(EnrolError::Lock)?;
            Ok((
                105,
                Some(lock),
                [anchors.saturating_mul(104), revoked.saturating_mul(16), 0],
            ))
        }
        _ =>
        {
            let field = range(bytes, 17, 91);
            let lock = match bytes_at::<1>(bytes, 16)
            {
                [0] if field.iter().all(|&byte| byte == 0) => None,
                [1] => Some(lock_holds(&bytes_at::<91>(bytes, 17)).ok_or(EnrolError::Lock)?),
                _ => return Err(EnrolError::Lock),
            };
            let keys = usize::from(u16_at(bytes, 14));
            Ok((
                108,
                lock,
                [
                    anchors.saturating_mul(2024),
                    revoked.saturating_mul(16),
                    keys.saturating_mul(1984),
                ],
            ))
        }
    }
}

/// [`enrol::layout`] reads the header of a blob begun by `magic` as its
/// reading does ([`header_reading`]), and as long as its counts give: the
/// lock, the anchors or pinned anchors, the revoked key ids and the keys at
/// their places. Returns the layout.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn layout_holds(bytes: &[u8], magic: [u8; 8]) -> Result<Layout<'_>, EnrolError>
{
    let layout = enrol::layout(bytes, magic);
    let expected = header_reading(bytes, magic).and_then(|(header, lock, [a, r, k])| {
        let total = header.saturating_add(a).saturating_add(r).saturating_add(k);
        if bytes.len() == total
        {
            Ok((
                lock,
                header == 105,
                range(bytes, header, a),
                range(bytes, header.saturating_add(a), r),
                range(bytes, header.saturating_add(a).saturating_add(r), k),
            ))
        }
        else
        {
            Err(EnrolError::Length)
        }
    });
    match (&layout, expected)
    {
        (Ok(read), Ok((lock, pinned, anchors, revoked, keys))) =>
        {
            let (taken, empty) = if pinned
            {
                (
                    read.lists.pinned.as_flattened(),
                    read.lists.anchors.is_empty(),
                )
            }
            else
            {
                (
                    read.lists.anchors.as_flattened(),
                    read.lists.pinned.is_empty(),
                )
            };
            assert!(
                read.lock == lock
                    && empty
                    && same_place(taken, anchors)
                    && same_place(read.lists.revoked.as_flattened(), revoked)
                    && same_place(read.lists.keys.as_flattened(), keys),
                "a blob laid out as other lists"
            );
        }
        (read, expected) =>
        {
            assert_eq!(
                read.as_ref().err(),
                expected.err().as_ref(),
                "a blob judged against its reading"
            );
        }
    }
    layout
}

/// [`enrol::pinned_parts`] cuts a pinned anchor into its fields where they
/// lie: the pin at 0, the usage and flags words at 64 and 68, the label field
/// at 72. Returns the words and the label field.
pub(crate) fn pinned_parts_holds(raw: &[u8; enrol::PINNED_LEN]) -> (u32, u32, &[u8; 32])
{
    let parts = enrol::pinned_parts(raw);
    assert!(
        parts.is_some_and(|(pin, usage, flags, label)| {
            ptr::eq(pin.as_slice(), range(raw, 0, 64))
                && usage == u32_at(raw, 64)
                && flags == u32_at(raw, 68)
                && ptr::eq(label.as_slice(), range(raw, 72, 32))
        }),
        "a pinned anchor cut elsewhere"
    );
    parts.map_or((0, 0, &[0; 32]), |(_, usage, flags, label)| {
        (usage, flags, label)
    })
}

/// The step of the walk of a pinned anchor, as [`anchor_holds`] is an
/// anchor's: its parts, their checks, then the order of its key id, the
/// first 16 bytes of its pin, after `previous`; and the lookups' walk
/// ([`enrol::decoded_pinned`]) decodes one the checks take as those fields.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the reading it hands the walk's next step"
)]
pub(crate) fn pinned_holds(
    previous: Option<KeyId>,
    raw: &[u8; enrol::PINNED_LEN],
) -> Result<(KeyId, bool), StoreError>
{
    let (usage, flags, field) = pinned_parts_holds(raw);
    let checked = anchor_checks_holds(usage, flags, field);
    let decoded = enrol::decoded_pinned(core::slice::from_ref(raw)).next();
    assert_eq!(
        decoded.is_some(),
        checked.is_ok(),
        "a pinned anchor decoded against its checks"
    );
    if let (Some(entry), Some(label)) = (decoded, label_reading(field))
    {
        assert!(
            entry.pin == bytes_at::<64>(raw, 0)
                && entry.key_id == bytes_at::<16>(raw, 0)
                && entry.key.is_none()
                && words_hold(
                    (usage, flags),
                    (entry.usage, entry.local, entry.machine_local),
                )
                && ptr::eq(entry.label, label),
            "a pinned anchor decoded as other fields"
        );
    }
    let marked = checked?;
    Ok((in_order_holds(previous, bytes_at::<16>(raw, 0))?, marked))
}

/// [`Lists::is_revoked`] holds exactly for a key id among the revoked ones,
/// sorted strictly ascending as a parsed blob holds them.
pub(crate) fn revoked_holds(lists: &Lists<'_>, id: &KeyId) -> bool
{
    let expected = lists.revoked.iter().any(|revoked| revoked == id);
    assert_eq!(
        lists.is_revoked(id),
        expected,
        "a key id judged revoked otherwise"
    );
    expected
}

/// [`enrol::within_bound`] holds exactly for an enrolled store (`magic`
/// `SRPHENRL`) of
/// version 1 of at most 3 anchors and 120 revoked key ids, any request of
/// version 1, and a blob of any other version of at most 16 anchors, 396
/// revoked key ids and 17 keys.
pub(crate) fn bound_holds(version: u16, magic: [u8; 8], lists: &Lists<'_>) -> bool
{
    let anchors = lists.anchors.len().saturating_add(lists.pinned.len());
    let expected = match (version, magic == *b"SRPHENRL")
    {
        (1, true) => anchors <= 3 && lists.revoked.len() <= 120,
        (1, false) => true,
        _ => anchors <= 16 && lists.revoked.len() <= 396 && lists.keys.len() <= 17,
    };
    assert_eq!(
        enrol::within_bound(version, magic, lists),
        expected,
        "a bound judged otherwise"
    );
    expected
}

/// [`enrol::anchor_error`] maps the refusal of an anchor's step to the
/// blob's: `AnchorOrder` to the blob's own, any other within `Anchor`.
/// Returns the blob's refusal.
pub(crate) fn anchor_error_holds(error: StoreError) -> EnrolError
{
    let expected = match error
    {
        StoreError::AnchorOrder => EnrolError::AnchorOrder,
        StoreError::Length
        | StoreError::Magic
        | StoreError::Version
        | StoreError::Lock
        | StoreError::NoAnchor
        | StoreError::AnchorUsage
        | StoreError::AnchorFlags
        | StoreError::Label
        | StoreError::RevokedOrder
        | StoreError::MachineLocal
        | StoreError::MachineLocalUsage => EnrolError::Anchor(error),
    };
    assert_eq!(
        enrol::anchor_error(error),
        expected,
        "an anchor's refusal mapped otherwise"
    );
    expected
}

/// [`enrol::keys_ascending`] holds exactly for keys each of a key id below
/// the next's.
fn keys_ascending_holds(keys: &[crate::PublicKey]) -> bool
{
    let expected = (1..keys.len())
        .all(|at| keys.get(at.saturating_sub(1)).map(key_id) < keys.get(at).map(key_id));
    assert_eq!(
        enrol::keys_ascending(keys),
        expected,
        "keys' order judged otherwise"
    );
    expected
}

/// The walk of a blob of either format by the checks above: its layout, each
/// anchor and pinned anchor in turn with a second `MACHINE_LOCAL`, the
/// revoked key ids' order, each anchor against the revoked key ids, the
/// keys' order, then the bound.
fn blob_walk(bytes: &[u8], magic: [u8; 8]) -> Result<Layout<'_>, EnrolError>
{
    let layout = layout_holds(bytes, magic)?;
    let lists = layout.lists;
    let mut previous = None;
    let mut seen = false;
    for raw in lists.anchors
    {
        let (id, marked) =
            anchor_holds(previous, raw, anchor_key_id(raw)).map_err(anchor_error_holds)?;
        previous = Some(id);
        seen = one_machine_local_holds(seen, marked).map_err(anchor_error_holds)?;
    }
    for raw in lists.pinned
    {
        let (id, marked) = pinned_holds(previous, raw).map_err(anchor_error_holds)?;
        previous = Some(id);
        seen = one_machine_local_holds(seen, marked).map_err(anchor_error_holds)?;
    }
    if !ascending_holds(lists.revoked)
    {
        return Err(EnrolError::RevokedOrder);
    }
    if lists
        .anchors
        .iter()
        .any(|raw| revoked_holds(&lists, &anchor_key_id(raw)))
        || lists
            .pinned
            .iter()
            .any(|raw| revoked_holds(&lists, &bytes_at::<16>(raw, 0)))
    {
        return Err(EnrolError::RevokedAnchor);
    }
    if !keys_ascending_holds(lists.keys)
    {
        return Err(EnrolError::KeyOrder);
    }
    if !bound_holds(layout.version, magic, &lists)
    {
        return Err(EnrolError::Bound);
    }
    Ok(layout)
}

/// [`EnrolledStore::parse`] takes exactly the blobs whose walk passes, and
/// refuses the others with the walk's refusal; a store it takes holds the
/// walk's version, lock and revoked key ids, each found, and its anchors in
/// order: each of a version-1 store with its key in place and the pin its
/// SHA-512, each pinned one with its pin in place and no key, and each with
/// the usage and the flags its words hold.
pub(crate) fn enrolled_store_holds(bytes: &[u8])
{
    match (EnrolledStore::parse(bytes), blob_walk(bytes, *b"SRPHENRL"))
    {
        (Ok(store), Ok(walked)) =>
        {
            assert!(
                store.version() == walked.version
                    && store.lock() == walked.lock
                    && ptr::eq(store.revoked(), walked.lists.revoked),
                "a store taken as another"
            );
            let mut count = 0usize;
            let mut anchors = walked.lists.anchors.iter();
            let mut pinned = walked.lists.pinned.iter();
            for entry in store.entries()
            {
                let decoded = (entry.usage, entry.local, entry.machine_local);
                let as_read = if let Some(raw) = anchors.next()
                {
                    entry
                        .key
                        .is_some_and(|key| ptr::eq(key.as_slice(), range(raw, 0, 1984)))
                        && entry.key_id == anchor_key_id(raw)
                        && entry.pin == crypto::sha512(range(raw, 0, 1984))
                        && words_hold((u32_at(raw, 1984), u32_at(raw, 1988)), decoded)
                }
                else
                {
                    pinned.next().is_some_and(|raw| {
                        entry.key.is_none()
                            && entry.pin == bytes_at::<64>(raw, 0)
                            && entry.key_id == bytes_at::<16>(raw, 0)
                            && words_hold((u32_at(raw, 64), u32_at(raw, 68)), decoded)
                    })
                };
                assert!(as_read, "an anchor taken as another");
                count = count.saturating_add(1);
            }
            assert_eq!(
                count,
                walked
                    .lists
                    .anchors
                    .len()
                    .saturating_add(walked.lists.pinned.len()),
                "anchors taken as another number"
            );
            for id in store.revoked()
            {
                assert!(store.is_revoked(id), "a revoked key id not found");
            }
        }
        (read, walked) =>
        {
            assert_eq!(
                read.err(),
                walked.err(),
                "an enrolled store judged against its walk"
            );
        }
    }
}

/// [`enrol::key_file_key`] takes exactly the key files of 1,984 bytes whose
/// SHA-512 is `pin`, as the key in their place, and refuses every other;
/// [`enrol::key_file_matches`] judges the same. Returns whether the file is
/// taken.
pub(crate) fn key_file_holds(pin: &enrol::Pin, bytes: &[u8]) -> bool
{
    let expected = bytes.len() == 1984 && crypto::sha512(bytes) == *pin;
    let taken = enrol::key_file_key(pin, bytes);
    assert!(
        match taken
        {
            Some(key) => expected && ptr::eq(key.as_slice(), bytes),
            None => !expected,
        },
        "a key file judged against its pin otherwise"
    );
    assert_eq!(
        enrol::key_file_matches(pin, bytes),
        expected,
        "a key file matched otherwise"
    );
    expected
}

/// [`TrustRequest::parse`] takes exactly the blobs whose walk passes, and
/// refuses the others with the walk's refusal; a request it takes holds the
/// walk's version, lock, anchors, key ids and keys, each in place.
pub(crate) fn trust_request_holds(bytes: &[u8])
{
    match (TrustRequest::parse(bytes), blob_walk(bytes, *b"SRPHTREQ"))
    {
        (Ok(request), Ok(walked)) =>
        {
            assert!(
                request.version() == walked.version
                    && request.lock() == walked.lock
                    && ptr::eq(request.revocations(), walked.lists.revoked)
                    && ptr::eq(request.keys(), walked.lists.keys),
                "a request taken as another"
            );
            let mut count = 0usize;
            for (anchor, raw) in request.additions().zip(walked.lists.anchors)
            {
                assert!(
                    ptr::eq(anchor.key.as_slice(), range(raw, 0, 1984))
                        && anchor.key_id == anchor_key_id(raw)
                        && words_hold(
                            (u32_at(raw, 1984), u32_at(raw, 1988)),
                            (anchor.usage, anchor.local, anchor.machine_local),
                        ),
                    "an anchor taken as another"
                );
                count = count.saturating_add(1);
            }
            assert_eq!(
                count,
                walked.lists.anchors.len(),
                "anchors taken as another number"
            );
        }
        (read, walked) =>
        {
            assert_eq!(
                read.err(),
                walked.err(),
                "a trust request judged against its walk"
            );
        }
    }
}

// ── Index ───────────────────────────────────────────────────────────────────

/// The line `line` holds, read at its offsets from its end: a name, one
/// space, and 128 lowercase hex digits, the digest; `None` when it is not
/// that shape.
fn index_line_reading(line: &[u8]) -> Option<(&[u8], Digest)>
{
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let at = line.len().checked_sub(129)?;
    let (name, rest) = line.split_at(at);
    let (space, hex) = rest.split_first()?;
    if *space != b' '
    {
        return None;
    }
    let mut digest = [0u8; 64];
    for (out, pair) in digest.iter_mut().zip(hex.chunks(2))
    {
        let mut value = 0u8;
        for digit in pair
        {
            let nibble = HEX.iter().position(|hex| hex == digit)?;
            value = (value << 4) | u8::try_from(nibble).ok()?;
        }
        *out = value;
    }
    Some((name, digest))
}

/// The refusal of the name `name` of a line of an index of `names`: a
/// directory's names one path component, never `index`; the bundle's `init`
/// or an install path.
fn index_name_reading(name: &[u8], names: Names) -> Option<IndexError>
{
    match names
    {
        Names::Directory if !crate::name_is_component(name) => Some(IndexError::Name),
        Names::Statement if !crate::name_is_relative_path(name) => Some(IndexError::Name),
        Names::Directory | Names::Statement if name == b"index" => Some(IndexError::SelfNamed),
        Names::Bundle if name != b"init" && !crate::name_is_install_path(name) =>
        {
            Some(IndexError::Name)
        }
        Names::Directory | Names::Bundle | Names::Statement => None,
    }
}

/// The lines of `bytes` in order, each without its `\n`, through `each`,
/// which stops the walk with its error; an index that does not end in `\n`
/// is refused `Unterminated` first. Returns the number of lines.
fn index_lines<'a>(
    bytes: &'a [u8],
    mut each: impl FnMut(&'a [u8]) -> Result<(), IndexError>,
) -> Result<usize, IndexError>
{
    if bytes.last().is_some_and(|last| *last != b'\n')
    {
        return Err(IndexError::Unterminated);
    }
    let mut rest = bytes;
    let mut count = 0usize;
    while let Some(at) = rest.iter().position(|byte| *byte == b'\n')
    {
        let (line, tail) = rest.split_at(at);
        each(line)?;
        count = count.saturating_add(1);
        rest = tail.get(1..).unwrap_or_default();
    }
    Ok(count)
}

/// The walk of an index of `names` by its reading: `Unterminated`, then each
/// line's shape, its name and its order after the one before it. Returns the
/// number of lines.
fn index_walk(bytes: &[u8], names: Names) -> Result<usize, IndexError>
{
    let mut previous: Option<&[u8]> = None;
    index_lines(bytes, |line| {
        let (name, _) = index_line_reading(line).ok_or(IndexError::Digest)?;
        if let Some(error) = index_name_reading(name, names)
        {
            return Err(error);
        }
        if previous.is_some_and(|before| before >= name)
        {
            return Err(IndexError::Order);
        }
        previous = Some(name);
        Ok(())
    })
}

/// [`Index::parse_as`] under `names` takes exactly the indexes whose walk
/// passes and refuses the others with the walk's first refusal; an index it
/// takes yields each line's name, at its place in `bytes`, and digest in
/// order, counts its lines, and finds each line by its name and digest.
pub(crate) fn index_holds(bytes: &[u8], names: Names)
{
    match (Index::parse_as(bytes, names), index_walk(bytes, names))
    {
        (Ok(index), Ok(count)) =>
        {
            let mut entries = index.entries();
            let walked = index_lines(bytes, |line| {
                let reading = index_line_reading(line);
                let entry = entries.next();
                assert!(
                    entry.zip(reading).is_some_and(|(entry, (name, digest))| {
                        ptr::eq(entry.name, name) && entry.digest == digest
                    }),
                    "an index line yielded as another entry"
                );
                if let Some(entry) = entry
                {
                    assert!(
                        index.find(entry.name) == Some(entry)
                            && index.matches_digest(entry.name, &entry.digest),
                        "an index entry not found by its name and digest"
                    );
                }
                Ok(())
            });
            assert!(
                entries.next().is_none(),
                "an index entry yielded past its lines"
            );
            assert_eq!(
                walked,
                Ok(count),
                "an index walked as another number of lines"
            );
            assert_eq!(
                index.len(),
                count,
                "an index counted as another number of lines"
            );
            assert_eq!(
                index.is_empty(),
                count == 0,
                "an index judged empty otherwise"
            );
        }
        (read, walked) =>
        {
            assert_eq!(read.err(), walked.err(), "an index judged against its walk");
        }
    }
}
