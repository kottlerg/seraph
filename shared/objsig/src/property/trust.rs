// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/property/trust.rs

//! The contract of the trust-file, anchor-set and statement-index parsers
//! ([`trust_holds`]), each judged against a reading of its format written
//! apart from the parser's (docs/signing.md § Scopes, § Trust Store): a trust
//! file at the anchor layout's fixed offsets, an anchor set over a store that
//! may answer a key id with another key than the root's, and a statement index
//! as a `sequence` line before an index under the statement names rule.

use core::ptr;

use super::{anchor_key_id, bytes_at, index_holds, range, u32_at, usage_is_foreign};
use crate::index::{Index, IndexError, Names, Statement};
use crate::store::{ANCHOR_LEN, Anchor, decoded};
use crate::trust::{AnchorSet, Anchors, SET_MAX, TRUST_ROLES, TrustError, parse_trust_file};
use crate::{KEY_ID_LEN, KeyId, Role, Usage};

/// Where an anchor's usage word, its flags word and its label field lie: the
/// key fills the 1,984 bytes before them.
const KEY_LEN: usize = 1984;
const USAGE_AT: usize = KEY_LEN;
const FLAGS_AT: usize = KEY_LEN + 4;
const LABEL_AT: usize = KEY_LEN + 8;
const LABEL_LEN: usize = 32;

/// The usage bit of the app role (bit 10), and the bits of every role
/// (bits 1 to 13).
const APP_BIT: u32 = 1 << 10;
const ROLE_BITS: u32 = 0x3ffe;

/// The anchor of a crafted-store entry the input ends before.
static ABSENT: [u8; ANCHOR_LEN] = [0; ANCHOR_LEN];

/// The bytes of one crafted-store entry in an anchor-set input: a key id and
/// an anchor.
const ENTRY_LEN: usize = KEY_ID_LEN + ANCHOR_LEN;

/// Check the contract of the trust-file, anchor-set and statement-index
/// parsers on `input`: read as a trust file, as the layout of an anchor set
/// (its count, its crafted store and its roots), and as a statement index.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn trust_holds(input: &[u8])
{
    trust_usage_holds(u32_at(input, USAGE_AT));
    let _ = trust_file_holds(input);
    let _ = anchor_set_holds(input);
    let _ = statement_holds(input);
}

// ── Trust files ─────────────────────────────────────────────────────────────

/// The refusal of `input` as a trust file, or its label: `Length` unless it
/// is exactly one anchor; then `Usage` when the usage has a bit no role and
/// not `CERTIFY` has, a role bit but app's, or no app bit; then `Flags` when
/// the flags are not zero; then `Label` when the label field's first byte is
/// NUL, its bytes before its first NUL are not UTF-8, or a byte after that
/// NUL is nonzero. The order is that of `trust_anchor` in `trust.rs`.
fn trust_file_reading(input: &[u8]) -> Result<&str, TrustError>
{
    if input.len() != ANCHOR_LEN
    {
        return Err(TrustError::Length);
    }
    let usage = u32_at(input, USAGE_AT);
    if usage_is_foreign(usage) || usage & ROLE_BITS & !APP_BIT != 0 || usage & APP_BIT == 0
    {
        return Err(TrustError::Usage);
    }
    if u32_at(input, FLAGS_AT) != 0
    {
        return Err(TrustError::Flags);
    }
    let field = range(input, LABEL_AT, LABEL_LEN);
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    let (text, padding) = field.split_at(end);
    if text.is_empty() || padding.iter().any(|&byte| byte != 0)
    {
        return Err(TrustError::Label);
    }
    core::str::from_utf8(text).map_err(|_| TrustError::Label)
}

/// [`parse_trust_file`] takes exactly the inputs [`trust_file_reading`]
/// takes and refuses the others with its refusal; the root it takes holds the
/// key, the usage and the label at their places in `input`, and no flag.
/// Returns the parser's verdict.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the verdict it hands the caller"
)]
pub(crate) fn trust_file_holds(input: &[u8]) -> Result<(), TrustError>
{
    let parsed = parse_trust_file(input);
    match (&parsed, trust_file_reading(input))
    {
        (Ok(root), Ok(label)) =>
        {
            assert!(
                ptr::eq(root.key.as_slice(), range(input, 0, KEY_LEN)),
                "a trust file's key read from elsewhere"
            );
            assert_eq!(
                root.usage.to_bits(),
                u32_at(input, USAGE_AT),
                "a trust file's usage read as another"
            );
            assert_eq!(root.label, label, "a trust file's label read as another");
            assert!(
                !root.local && !root.machine_local,
                "a trust file's root marked local"
            );
        }
        (parsed, read) =>
        {
            assert_eq!(
                parsed.as_ref().err(),
                read.err().as_ref(),
                "a trust file judged against its reading"
            );
        }
    }
    parsed.map(|_| ())
}

/// The usage rule of a trust file ([`trust_file_reading`]'s) over a usage word
/// alone: the roles of `Usage::from_bits` hold app and no role but it, as the
/// reading's bits say. [`parse_trust_file`] applies this rule to the word at
/// its place, which a proof over the whole 2,024 bytes cannot reach (`trust.rs`
/// § proofs).
pub(crate) fn trust_usage_holds(usage: u32)
{
    let read =
        !usage_is_foreign(usage) && usage & ROLE_BITS & !APP_BIT == 0 && usage & APP_BIT != 0;
    let parsed = Usage::from_bits(usage).is_some_and(|checked| {
        checked.roles.contains(Role::App) && checked.roles.is_subset(TRUST_ROLES)
    });
    assert_eq!(
        parsed, read,
        "a trust file's usage judged against its reading"
    );
}

// ── Anchor sets ─────────────────────────────────────────────────────────────

/// The anchor a crafted store answers `id` with: that of the first entry of
/// that key id whose anchor decodes as the store decodes one. An entry whose
/// anchor does not decode answers nothing.
fn answer<'s>(entries: &[(KeyId, &'s [u8; ANCHOR_LEN])], id: &KeyId) -> Option<Anchor<'s>>
{
    entries.iter().find_map(|(entry, raw)| {
        if entry == id
        {
            decoded(core::slice::from_ref(*raw)).next()
        }
        else
        {
            None
        }
    })
}

/// A store of crafted entries, each a key id and the anchor it is answered
/// with, which need not hold the key of that id.
pub(crate) struct Crafted<'a, 's>
{
    /// The entries, in the order they answer.
    pub(crate) entries: &'a [(KeyId, &'s [u8; ANCHOR_LEN])],
}

impl<'s> Anchors<'s> for Crafted<'_, 's>
{
    fn anchor(&self, id: &KeyId) -> Option<Anchor<'s>>
    {
        answer(self.entries, id)
    }

    fn is_revoked(&self, _id: &KeyId) -> bool
    {
        false
    }

    fn security_floor(&self) -> u32
    {
        0
    }
}

/// The refusal of `roots` as a set of at most `count` roots beside `entries`:
/// `Count` when they hold more than `count` or [`SET_MAX`]; then, root by
/// root, the trust file's refusal, `Order` when its key id is not strictly
/// above the one before's, and `SystemKeyId` when `entries` answer its key id
/// with an anchor of another key.
fn anchor_set_reading(
    roots: &[[u8; ANCHOR_LEN]],
    entries: &[(KeyId, &[u8; ANCHOR_LEN])],
    count: usize,
) -> Result<(), TrustError>
{
    if roots.len() > count.min(SET_MAX)
    {
        return Err(TrustError::Count);
    }
    let mut previous: Option<KeyId> = None;
    for raw in roots
    {
        trust_file_reading(raw)?;
        let id = anchor_key_id(raw);
        if previous.is_some_and(|before| before >= id)
        {
            return Err(TrustError::Order);
        }
        previous = Some(id);
        if answer(entries, &id)
            .is_some_and(|system| system.key.as_slice() != range(raw, 0, KEY_LEN))
        {
            return Err(TrustError::SystemKeyId);
        }
    }
    Ok(())
}

/// [`AnchorSet::parse`] on the layout `input` holds: byte 0 the count, byte 1
/// modulo 3 the number of crafted-store entries, then those entries, each a
/// key id and an anchor, then the roots, as many whole anchors as the rest
/// holds. It takes exactly the sets [`anchor_set_reading`] takes and refuses
/// the others with its refusal; a set it takes holds each root, found by its
/// key id, at its place. Returns the number of roots it takes.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the verdict it hands the caller"
)]
pub(crate) fn anchor_set_holds(input: &[u8]) -> Result<usize, TrustError>
{
    let count = usize::from(input.first().copied().unwrap_or(0));
    let crafted = usize::from(input.get(1).copied().unwrap_or(0) % 3);
    let mut entries = [([0u8; KEY_ID_LEN], &ABSENT); 2];
    let mut at = 2usize;
    for entry in entries.iter_mut().take(crafted)
    {
        let anchor = input
            .get(at.saturating_add(KEY_ID_LEN)..)
            .and_then(<[u8]>::first_chunk::<ANCHOR_LEN>)
            .unwrap_or(&ABSENT);
        *entry = (bytes_at(input, at), anchor);
        at = at.saturating_add(ENTRY_LEN);
    }
    let entries = entries.get(..crafted).unwrap_or_default();
    let (roots, _) = input
        .get(at..)
        .unwrap_or_default()
        .as_chunks::<ANCHOR_LEN>();
    let store = Crafted { entries };
    let parsed = AnchorSet::parse(roots, &store, count);
    let read = anchor_set_reading(roots, entries, count);
    assert_eq!(
        parsed.as_ref().err(),
        read.as_ref().err(),
        "an anchor set judged against its reading"
    );
    let Ok(set) = parsed
    else
    {
        return parsed.map(|_| 0);
    };
    assert_eq!(set.len(), roots.len(), "an anchor set counted otherwise");
    assert_eq!(
        set.is_empty(),
        roots.is_empty(),
        "an anchor set judged empty otherwise"
    );
    assert_eq!(
        set.anchors().count(),
        roots.len(),
        "an anchor set yielded another number of roots"
    );
    for raw in roots
    {
        let found = set.anchor(&anchor_key_id(raw));
        assert!(
            found.is_some_and(|root| ptr::eq(root.key.as_slice(), range(raw, 0, KEY_LEN))),
            "an anchor set's root not found by its key id"
        );
    }
    Ok(roots.len())
}

// ── Statement indexes ───────────────────────────────────────────────────────

/// A statement index read as its first line, `sequence ` and a `u64` in
/// decimal with no leading zero, then the index after it: the sequence and
/// the lines after the first, or `Sequence`.
fn statement_reading(input: &[u8]) -> Result<(u64, &[u8]), IndexError>
{
    let at = input
        .iter()
        .position(|&byte| byte == b'\n')
        .ok_or(IndexError::Sequence)?;
    let (first, rest) = input.split_at(at);
    let digits = first
        .strip_prefix(b"sequence ")
        .ok_or(IndexError::Sequence)?;
    let leading_zero = digits.len() > 1 && digits.first() == Some(&b'0');
    if digits.is_empty() || leading_zero || !digits.iter().all(u8::is_ascii_digit)
    {
        return Err(IndexError::Sequence);
    }
    let sequence = core::str::from_utf8(digits)
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or(IndexError::Sequence)?;
    Ok((sequence, rest.get(1..).unwrap_or_default()))
}

/// [`Statement::parse`] takes exactly the inputs [`statement_reading`] reads
/// whose index [`Index::parse_as`] takes under [`Names::Statement`], and
/// gives the sequence and that index; the index after the first line holds
/// the index contract. Returns the sequence it takes.
#[expect(
    clippy::panic_in_result_fn,
    reason = "a check panics on a defect of the parser by design; its Result is the verdict it hands the caller"
)]
pub(crate) fn statement_holds(input: &[u8]) -> Result<u64, IndexError>
{
    let parsed = Statement::parse(input);
    let expected = statement_reading(input).and_then(|(sequence, rest)| {
        index_holds(rest, Names::Statement);
        Index::parse_as(rest, Names::Statement).map(|index| Statement { sequence, index })
    });
    assert_eq!(
        parsed, expected,
        "a statement index judged against its reading"
    );
    parsed.map(|statement| statement.sequence)
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::path::PathBuf;
    use std::vec::Vec;

    use super::*;
    use crate::index::{Entry, body_digest, encode_statement};
    use crate::testutil::keys;
    use crate::trust::{encode_trust_file, sort_roots};
    use crate::{Role, RoleSet, Usage};

    const APP_ROOT: Usage = Usage {
        roles: crate::trust::TRUST_ROLES,
        certify: true,
    };

    fn file_of(key: &crate::PublicKey, label: &str) -> [u8; ANCHOR_LEN]
    {
        let mut out = [0u8; ANCHOR_LEN];
        encode_trust_file(key, APP_ROOT, label, &mut out).unwrap();
        out
    }

    /// The checked-in seeds of the trust formats, by file name, as the
    /// fixtures build them: running `cargo xtask test` with
    /// `SERAPH_WRITE_SEEDS` set writes them under `fuzz/objsig/seeds/`.
    fn trust_seeds() -> Vec<(&'static str, Vec<u8>)>
    {
        let keys = keys();
        let stranger = file_of(&keys.stranger.public, "Example machine");
        let mut bad_usage = stranger;
        let both = Usage {
            roles: RoleSet::of(&[Role::App, Role::Data]),
            certify: false,
        };
        bad_usage[USAGE_AT..USAGE_AT + 4].copy_from_slice(&both.to_bits().to_le_bytes());
        let mut sorted = [
            stranger,
            file_of(&keys.second_root.public, "Second machine"),
        ];
        sort_roots(&mut sorted);
        let mut two = std::vec![2u8, 0];
        two.extend(sorted.iter().flatten());
        let mut system = std::vec![1u8, 1];
        system.extend(keys.stranger.id());
        system.extend(file_of(&keys.second_root.public, "Other key"));
        system.extend(stranger);
        let entries = [
            Entry {
                name: b"apps.set",
                digest: body_digest(b"apps.set"),
            },
            Entry {
                name: b"trust/machine-test",
                digest: body_digest(b"trust/machine-test"),
            },
        ];
        let mut statement = std::vec![0u8; 512];
        let len = encode_statement(1, &entries, &mut statement).unwrap();
        statement.truncate(len);
        std::vec![
            ("trust-file", stranger.to_vec()),
            ("trust-file-bad-usage", bad_usage.to_vec()),
            ("anchor-set-two-roots", two),
            ("anchor-set-system-key-id", system),
            ("statement-index", statement),
        ]
    }

    fn seeds_dir() -> PathBuf
    {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/objsig/seeds")
    }

    // Defect caught: a checked-in seed of a trust format that no longer is
    // what the fixtures build, so a change of the format leaves the seeds
    // reaching nothing.
    #[test]
    fn the_trust_seeds_are_what_the_fixtures_build()
    {
        for (name, bytes) in trust_seeds()
        {
            let path = seeds_dir().join(name);
            if std::env::var_os("SERAPH_WRITE_SEEDS").is_some()
            {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
        }
    }

    // Defect caught: seeds of the trust formats that no longer reach a
    // parser's acceptance or the refusal the property is hardest to reach,
    // so the fuzz target starts from refusals alone for that format.
    #[test]
    fn the_trust_seeds_reach_acceptance_and_their_refusals()
    {
        let seed = |name: &str| std::fs::read(seeds_dir().join(name)).unwrap();
        assert_eq!(trust_file_holds(&seed("trust-file")), Ok(()));
        assert_eq!(
            trust_file_holds(&seed("trust-file-bad-usage")),
            Err(TrustError::Usage)
        );
        assert_eq!(anchor_set_holds(&seed("anchor-set-two-roots")), Ok(2));
        assert_eq!(
            anchor_set_holds(&seed("anchor-set-system-key-id")),
            Err(TrustError::SystemKeyId)
        );
        assert_eq!(statement_holds(&seed("statement-index")), Ok(1));
        assert_eq!(
            Statement::parse(&seed("statement-index"))
                .unwrap()
                .index
                .len(),
            2
        );
    }

    // Defect caught: the property's reading of a trust file or a sequence
    // line accepting what the format refuses, which no seed shows.
    #[test]
    fn the_property_refuses_what_the_formats_refuse()
    {
        assert_eq!(trust_file_holds(&[0; 5]), Err(TrustError::Length));
        for line in [
            "sequence 01\n",
            "sequence \n",
            "sequence 1",
            "sequence 18446744073709551616\n",
        ]
        {
            assert_eq!(statement_holds(line.as_bytes()), Err(IndexError::Sequence));
        }
        assert_eq!(
            statement_holds(b"sequence 18446744073709551615\n"),
            Ok(u64::MAX)
        );
        assert_eq!(anchor_set_holds(&[]), Ok(0));
        assert_eq!(anchor_set_holds(&[0, 0, 0]), Ok(0));
    }
}
