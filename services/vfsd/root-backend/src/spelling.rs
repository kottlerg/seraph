// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/root-backend/src/spelling.rs

//! Which names a FAT driver may resolve to one directory entry.
//!
//! The tree compares names byte for byte; the root filesystem under it is FAT
//! and does not. [`may_name_same`] is the one rule by which the tree tells
//! that two names may be spellings of one entry there, for an install, a seal,
//! a keep, a lookup, a listing, a relay and a session's root alike.

/// Whether a FAT driver may resolve the names `a` and `b` to one directory
/// entry, read conservatively and the same way round for both. They may when,
/// without their trailing dots and spaces,
///
/// - they are equal ignoring ASCII case, as a long name matches
///   (`services/fs/fat/fat-parse`, `LfnAccum::matches`);
/// - they spell one 8.3 short name (`name_matches` there); or
/// - one has the form of a short alias a FAT writer may have given an entry of
///   the other name ([`is_alias`]).
///
/// Two names that are different entries may pass too: a name of the form
/// `data~1` may be an entry of its own beside `data`.
#[must_use]
pub fn may_name_same(a: &[u8], b: &[u8]) -> bool
{
    let (a, b) = (trimmed(a), trimmed(b));
    if a.eq_ignore_ascii_case(b)
    {
        return true;
    }
    // Names that differ past their case spell one short name only through a
    // space, a base's padding, and an alias has a `~`. Every lookup compares
    // its name with each visible child, so the pair with neither, the usual
    // one, is told apart before a short form is built.
    if !a.iter().chain(b).any(|b| matches!(b, b' ' | b'~'))
    {
        return false;
    }
    short_form(a).is_some_and(|short| short_form(b) == Some(short))
        || is_alias(a, b)
        || is_alias(b, a)
}

/// `name` without its trailing dots and spaces.
fn trimmed(name: &[u8]) -> &[u8]
{
    name.iter()
        .rposition(|&b| b != b'.' && b != b' ')
        .and_then(|last| name.get(..=last))
        .unwrap_or_default()
}

/// The upper-case, space-padded 8.3 name `name` spells: its base the bytes
/// before the first dot, at most eight, its extension those after it, at most
/// three. `None` for a name with a longer part, which spells none.
fn short_form(name: &[u8]) -> Option<[u8; 11]>
{
    let mut parts = name.splitn(2, |&b| b == b'.');
    let base = parts.next().unwrap_or_default();
    let ext = parts.next().unwrap_or_default();
    let mut short = [b' '; 11];
    let (short_base, short_ext) = short.split_at_mut(8);
    for (part, out) in [(base, short_base), (ext, short_ext)]
    {
        if part.len() > out.len()
        {
            return None;
        }
        for (dst, b) in out.iter_mut().zip(part)
        {
            *dst = b.to_ascii_uppercase();
        }
    }
    Some(short)
}

/// Whether `alias` has the form of a short alias of an entry named `name`: an
/// 8.3 name whose base is `<stem>~<digit>...`, where `<stem>` begins
/// `name`, or is the first bytes of `name` and four hexadecimal digits, the
/// hash form writers turn to when the numbers near 1 are taken.
///
/// Writers differ in what they do with a byte a short name cannot hold (one
/// drops it, another writes `_` or a code-page byte), so stem and name are
/// compared by the bytes every writer keeps ([`kept`]). A stem with none of
/// those is an alias only of a name holding a byte that is not one, or of
/// nothing but dots and spaces.
fn is_alias(alias: &[u8], name: &[u8]) -> bool
{
    if short_form(alias).is_none()
    {
        return false;
    }
    let base = alias.split(|&b| b == b'.').next().unwrap_or_default();
    let Some(tilde) = base.iter().rposition(|&b| b == b'~')
    else
    {
        return false;
    };
    let (stem, tail) = base.split_at(tilde);
    if stem.is_empty() || !tail.get(1).is_some_and(u8::is_ascii_digit)
    {
        return false;
    }
    let begins = |stem: &[u8]| {
        if kept(stem).next().is_none()
        {
            return name.is_empty() || kept(name).count() != name.len();
        }
        let mut of_name = kept(name);
        kept(stem).all(|b| of_name.next() == Some(b))
    };
    begins(stem)
        || stem
            .split_last_chunk::<4>()
            .is_some_and(|(start, hash)| hash.iter().all(u8::is_ascii_hexdigit) && begins(start))
}

/// The bytes of `name` every FAT writer keeps in a short alias, in upper
/// case: those an 8.3 name may hold, without `_`, which a writer may have put
/// in place of another byte.
fn kept(name: &[u8]) -> impl Iterator<Item = u8> + '_
{
    name.iter()
        .filter(|&&b| b.is_ascii_alphanumeric() || b"!#$%&'()-@^`{}~".contains(&b))
        .map(u8::to_ascii_uppercase)
}

#[cfg(test)]
mod tests
{
    use alloc::vec::Vec;

    use fatfs_parse::{
        LfnAccum, compose_tailed_name, is_strict_83_char, lfn_checksum, name_matches,
        pack_lfn_slot, strict_83,
    };

    use super::*;

    #[test]
    fn a_name_is_read_with_its_case_trailing_dots_and_short_aliases()
    {
        for spelling in [
            &b"owners"[..],
            b"OwNeRs",
            b"owners.. .",
            b"OWNERS~1",
            b"own~12",
            b"OWNERS~1.",
            b"OW3F9A~1",
        ]
        {
            assert!(may_name_same(spelling, b"owners"), "{spelling:?}");
            assert!(may_name_same(b"owners", spelling), "{spelling:?}");
        }
        for other in [
            &b"owner"[..],
            b" owners",
            b"...",
            b"",
            b"~1",
            b"own~",
            b"ox~1",
            b"_~1",
            b"owners~1x.data",
            b"OW3F9G~1",
        ]
        {
            assert!(!may_name_same(other, b"owners"), "{other:?}");
            assert!(!may_name_same(b"owners", other), "{other:?}");
        }
    }

    #[test]
    fn a_short_alias_is_read_past_the_bytes_a_writer_drops_or_replaces()
    {
        for (alias, name) in [
            (&b"MYDATA~1"[..], &b"my data"[..]),
            (b"AB~1.C", b"a.b.c"),
            (b"MY_DAT~1", b"my+data"),
            (b"_~1.CON", b".config"),
            (b"_~1", b"..."),
        ]
        {
            assert!(may_name_same(alias, name), "{alias:?} {name:?}");
        }
        // The base's padding before the dot is no part of a short name.
        assert!(may_name_same(b"abc .def", b"abc.def"));
        assert!(!may_name_same(b"MYDATA~1", b"other"));
    }

    /// The long-name run of an entry of long name `name` and short name
    /// `short`, as fatfs reads it off the disk.
    fn long_name(name: &[u8], short: &[u8; 11]) -> LfnAccum
    {
        let units: Vec<u16> = core::str::from_utf8(name).unwrap().encode_utf16().collect();
        let slots = u8::try_from(units.len().div_ceil(13)).unwrap();
        let mut run = LfnAccum::new();
        for seq in (1..=slots).rev()
        {
            let slot = pack_lfn_slot(seq, seq == slots, lfn_checksum(short), &units).unwrap();
            run.add_lfn_entry(&slot);
        }
        run
    }

    /// The short names FAT writers give an entry named `name`: its own when it
    /// is strict 8.3, else numbered ones over a basis that drops the bytes a
    /// short name cannot hold, or writes `_` for them, and a hashed one.
    fn short_names(name: &[u8]) -> Vec<[u8; 11]>
    {
        if let Some(own) = strict_83(name)
        {
            return vec![own];
        }
        let dot = name.iter().rposition(|&b| b == b'.');
        let (base, ext) = dot.map_or((name, &[][..]), |at| (&name[..at], &name[at + 1..]));
        let valid = |b: &u8| is_strict_83_char(*b);
        let mut bases = vec![[b' '; 11]; 2];
        for (replaces, basis) in [false, true].into_iter().zip(&mut bases)
        {
            for (from, out) in [(base, 0..8), (ext, 8..11)]
            {
                let bytes = from
                    .iter()
                    .filter(|b| valid(b) || (replaces && **b != b' ' && **b != b'.'))
                    .map(|b| {
                        if valid(b)
                        {
                            b.to_ascii_uppercase()
                        }
                        else
                        {
                            b'_'
                        }
                    });
                for (dst, b) in basis[out].iter_mut().zip(bytes)
                {
                    *dst = b;
                }
            }
            if basis[0] == b' '
            {
                basis[0] = b'_';
            }
        }
        let mut shorts: Vec<[u8; 11]> = bases
            .iter()
            .flat_map(|basis| [1, 7, 42].map(|tail| compose_tailed_name(basis, tail).unwrap()))
            .collect();
        let mut hashed = bases[0];
        let start = hashed[..2].iter().filter(|&&b| b != b' ').count();
        hashed[start..8].fill(b' ');
        hashed[start..start + 6].copy_from_slice(b"3F9A~1");
        shorts.push(hashed);
        shorts
    }

    // Defect caught: a spelling fatfs resolves to a node's directory that the
    // rule tells apart from the node's name, so a mount, a lookup or a listing
    // reaches the directory beside the node. fatfs's own matching decides
    // which spellings name one entry, over every name of up to four bytes of an
    // alphabet holding each kind of byte the rule tells apart, longer names
    // built from them, and each name's short aliases.
    #[test]
    fn every_two_names_fatfs_resolves_to_one_entry_may_name_the_same()
    {
        const ALPHABET: &[u8] = b"aB1. _~+";
        let mut names: Vec<Vec<u8>> = vec![Vec::new()];
        let mut from = 0;
        for _ in 0..4
        {
            let to = names.len();
            for at in from..to
            {
                for &b in ALPHABET
                {
                    let mut name = names[at].clone();
                    name.push(b);
                    names.push(name);
                }
            }
            from = to;
        }
        names.retain(|name| namespace_protocol::validate_name(name).is_ok());
        let long: Vec<Vec<u8>> = names
            .iter()
            .step_by(7)
            .flat_map(|name| {
                [
                    [name, &b"longer.name"[..]].concat(),
                    [b"longer", &name[..]].concat(),
                ]
            })
            .collect();
        names.extend(long);
        let mut pairs = 0u32;
        for name in &names
        {
            for short in short_names(name)
            {
                let run = long_name(name, &short);
                // What names the entry: its long name in any case, and its
                // short name with and without its padding.
                let end = |part: &[u8]| part.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
                let (base, ext) = short.split_at(8);
                let mut plain = base[..end(base)].to_vec();
                let mut padded = base.to_vec();
                for spelling in [&mut plain, &mut padded]
                {
                    spelling.push(b'.');
                    spelling.extend_from_slice(&ext[..end(ext)]);
                }
                let spellings = [
                    name.clone(),
                    name.to_ascii_uppercase(),
                    name.to_ascii_lowercase(),
                    plain.clone(),
                    plain.to_ascii_lowercase(),
                    plain.strip_suffix(b".").unwrap_or(&plain).to_vec(),
                    padded,
                ];
                let resolved: Vec<&Vec<u8>> = spellings
                    .iter()
                    .filter(|s| run.matches(s) || name_matches(&short, s))
                    .collect();
                assert!(resolved.len() >= 4, "{name:?} {short:?}: {resolved:?}");
                for a in &resolved
                {
                    for b in &resolved
                    {
                        assert!(may_name_same(a, b), "{a:?} {b:?} for {name:?} {short:?}");
                        pairs += 1;
                    }
                }
            }
        }
        assert!(pairs > 100_000, "only {pairs} pairs were compared");
        for a in names.iter().step_by(11)
        {
            for b in names.iter().step_by(13)
            {
                assert_eq!(may_name_same(a, b), may_name_same(b, a), "{a:?} {b:?}");
            }
        }
    }
}
