// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/ident.rs

//! The name forms of an app's formats (docs/signing.md § Seals and Sets):
//! the identifier, which a group shares, the entry name, which a command name
//! shares, the relative path of a file line, and the version. Each is ASCII
//! alone, so no judge decodes UTF-8, and each is judged in one pass over a
//! slice no longer than its bound.
//!
//! [`key_cmp`] is the one order of the keys a listing sorts: bytes with
//! ASCII letters folded to lower case. Identifiers and entry names hold no
//! upper case, so it is their byte order; two paths equal under it would name
//! one file of a store that resolves names without regard to letter case, so
//! a strictly increasing listing holds no such pair.

use core::cmp::Ordering;

/// The longest identifier, and the longest group, in bytes.
pub const IDENTIFIER_MAX: usize = 255;

/// The longest entry name, and the longest command name, in bytes.
pub const ENTRY_NAME_MAX: usize = 64;

/// The longest relative path of a file line, in bytes.
pub const PATH_MAX: usize = 255;

/// The longest version, in bytes.
pub const VERSION_MAX: usize = 64;

/// The byte that separates an identifier's components.
const DOT: u8 = b'.';

/// The byte that separates a path's components.
const SLASH: u8 = b'/';

/// Whether `name` is an identifier: at most [`IDENTIFIER_MAX`] bytes of two
/// or more components separated by single `.`, each component one or more of
/// the bytes `a` to `z`, `0` to `9` and `-`, neither beginning nor ending
/// with `-`. A group takes the same form. A name of one component is no
/// identifier, so no identifier equals a fixed name of one component.
#[must_use]
pub fn is_identifier(name: &[u8]) -> bool
{
    name.len() <= IDENTIFIER_MAX && components(name).is_some_and(|count| count >= 2)
}

/// The number of components of `name` when it is one or more components of
/// the identifier's form separated by single `.`; `None` otherwise (an empty
/// name among them).
fn components(name: &[u8]) -> Option<usize>
{
    let mut count = 1usize;
    // A separator before the first byte: a name may not begin a component
    // with `.` or `-`.
    let mut previous = DOT;
    for &byte in name
    {
        if byte == DOT
        {
            if previous == DOT || previous == b'-'
            {
                return None;
            }
            count = count.saturating_add(1);
        }
        else if byte.is_ascii_lowercase() || byte.is_ascii_digit()
        {
        }
        else if byte == b'-'
        {
            if previous == DOT
            {
                return None;
            }
        }
        else
        {
            return None;
        }
        previous = byte;
    }
    (previous != DOT && previous != b'-').then_some(count)
}

/// Whether `name` is an entry name, which a command name shares: 1 to
/// [`ENTRY_NAME_MAX`] bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and
/// `-`, the first a letter or a digit.
#[must_use]
pub fn is_entry_name(name: &[u8]) -> bool
{
    let Some((&first, rest)) = name.split_first()
    else
    {
        return false;
    };
    name.len() <= ENTRY_NAME_MAX
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest.iter().all(|&byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'+' | b'-')
        })
}

/// Whether `byte` is of the portable set a path component and a version
/// are written in: `A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_`, `-` and
/// `+`.
fn is_portable(byte: u8) -> bool
{
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
}

/// Whether `path` is the relative path of a file line: 1 to [`PATH_MAX`]
/// bytes of components separated by single `/`, so no empty component and
/// no leading or trailing `/`, each component one or more bytes of the
/// portable set (`A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_`, `-`, `+`)
/// not ending in `.`, so neither `.` nor `..`, nor a name a FAT store
/// would strip a trailing dot from.
#[must_use]
pub fn is_path(path: &[u8]) -> bool
{
    if path.len() > PATH_MAX
    {
        return false;
    }
    // A separator before the first byte: no leading `/`, and an empty path
    // ends on it.
    let mut previous = SLASH;
    for &byte in path
    {
        if byte == SLASH
        {
            if previous == SLASH || previous == DOT
            {
                return false;
            }
        }
        else if !is_portable(byte)
        {
            return false;
        }
        previous = byte;
    }
    previous != SLASH && previous != DOT
}

/// Whether `version` is an app's version: 1 to [`VERSION_MAX`] bytes of the
/// portable set (`A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_`, `-`, `+`).
#[must_use]
pub fn is_version(version: &[u8]) -> bool
{
    !version.is_empty()
        && version.len() <= VERSION_MAX
        && version.iter().all(|&byte| is_portable(byte))
}

/// The order of a listing's keys: byte by byte with ASCII letters folded to
/// lower case, a key that ends first before the longer one. Keys equal under
/// it are one key.
#[must_use]
pub fn key_cmp(left: &[u8], right: &[u8]) -> Ordering
{
    let fold = |byte: &u8| byte.to_ascii_lowercase();
    left.iter().map(fold).cmp(right.iter().map(fold))
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::prefix;

    // Defect caught: an identifier of one component taken, so an identifier
    // could equal a fixed name such as `/settings/common`'s, or one of a
    // form the specification refuses taken.
    #[test]
    fn an_identifier_has_two_components_of_its_form()
    {
        let longest = [&[b'a'; 127][..], b".", &[b'b'; 127]].concat();
        for good in [
            &b"org.example"[..],
            b"a.b",
            b"org.example.app-1",
            b"0.9",
            &longest,
        ]
        {
            assert!(is_identifier(good), "{good:?}");
        }
        let long = [&[b'a'; 128][..], b".", &[b'b'; 127]].concat();
        for bad in [
            &b""[..],
            b"org",
            b"common",
            b".org.example",
            b"org.example.",
            b"org..example",
            b"-org.example",
            b"org-.example",
            b"org.-example",
            b"Org.example",
            b"org.ex ample",
            b"org/example",
            b"org.ex_ample",
            &long,
        ]
        {
            assert!(!is_identifier(bad), "{bad:?}");
        }
    }

    // Defect caught: the identifier's form and the certificate prefix's
    // drifting apart, so a prefix could hold no identifier of its own form.
    #[test]
    fn a_prefix_of_two_components_is_an_identifier()
    {
        for name in [&b"org.example"[..], b"a-b.c9.x", b"org", b"0", b"org.ex-"]
        {
            let two = name.contains(&b'.');
            assert_eq!(
                is_identifier(name),
                prefix::is_prefix(name) && two,
                "{name:?}"
            );
        }
    }

    // Defect caught: an entry name a command index could not hold (a slash,
    // a space, upper case) taken, or one beginning with a byte a shell reads
    // as an option or a hidden file.
    #[test]
    fn an_entry_name_is_a_command_name()
    {
        for good in [
            &b"ls"[..],
            b"g++",
            b"python3.12",
            b"x86_64-elf-gcc",
            &[b'a'; ENTRY_NAME_MAX],
        ]
        {
            assert!(is_entry_name(good), "{good:?}");
        }
        for bad in [
            &b""[..],
            b"-l",
            b".x",
            b"_x",
            b"Ls",
            b"a/b",
            b"a b",
            &[b'a'; ENTRY_NAME_MAX + 1],
        ]
        {
            assert!(!is_entry_name(bad), "{bad:?}");
        }
    }

    // Defect caught: a path that leaves the app's directory, names it, has an
    // empty component, a leading or trailing slash, or a name a FAT store
    // strips or refuses, taken as a line's path.
    #[test]
    fn a_path_is_relative_and_portable()
    {
        for good in [
            &b"bin/ls"[..],
            b"a",
            b".config/x",
            b"lib/libstdc++.so.6",
            b"..a",
            b"A_b-c.D",
            &[b'a'; PATH_MAX],
        ]
        {
            assert!(is_path(good), "{good:?}");
        }
        for bad in [
            &b""[..],
            b"/",
            b"/bin/ls",
            b"bin/",
            b"bin//ls",
            b".",
            b"..",
            b"bin/../x",
            b"bin/./x",
            b"x.",
            b"x./y",
            b"a b",
            b"a\\b",
            b"a:b",
            b"a\0",
            "\u{e9}".as_bytes(),
            &[b'a'; PATH_MAX + 1],
        ]
        {
            assert!(!is_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_version_is_portable_text()
    {
        for good in [&b"1"[..], b"1.2.3-rc.1+build.5", &[b'9'; VERSION_MAX]]
        {
            assert!(is_version(good), "{good:?}");
        }
        for bad in [&b""[..], b"1 2", b"v/1", &[b'9'; VERSION_MAX + 1]]
        {
            assert!(!is_version(bad), "{bad:?}");
        }
    }

    // Defect caught: an order under which two spellings of one file name on
    // a case-insensitive store are distinct keys, or one that is not the byte
    // order on lower-case keys.
    #[test]
    fn keys_compare_with_ascii_case_folded()
    {
        assert_eq!(key_cmp(b"Bin/ls", b"bin/LS"), Ordering::Equal);
        assert_eq!(key_cmp(b"a", b"B"), Ordering::Less);
        assert_eq!(key_cmp(b"ab", b"a"), Ordering::Greater);
        assert_eq!(key_cmp(b"org.a", b"org.a-b"), Ordering::Less);
        assert_eq!(key_cmp(b"", b"a"), Ordering::Less);
    }
}

/// The proofs of the name forms and the key order on every input up to their
/// bounds. Each judge walks its input once and judges each byte with the one
/// before it, so a short input reaches every refusal: a component empty, at
/// either end, or begun or ended with `-`; a byte out of the form; a path
/// component ending in `.`. The length bounds are one comparison each, which
/// the unit tests reach.
#[cfg(kani)]
mod proofs
{
    use crate::property::app as property;

    /// Every name of up to 6 bytes is judged an identifier as the reading
    /// does: 6 bytes hold three components. The loops are the judge's walk
    /// and the reading's splits, at most 7 steps.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_identifier_is_judged_as_its_reading()
    {
        let name: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= name.len());
        property::identifier_holds(&name[..len]);
    }

    /// Every name of up to 4 bytes is judged an entry name as the reading
    /// does. The loops are the judge's and the reading's, at most 5 steps.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_entry_name_is_judged_as_its_reading()
    {
        let name: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= name.len());
        property::entry_name_holds(&name[..len]);
    }

    /// Every path of up to 6 bytes is judged as the reading does: 6 bytes
    /// hold three components. The loops are the judge's walk and the
    /// reading's split, at most 7 steps.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_path_is_judged_as_its_reading()
    {
        let path: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= path.len());
        property::path_holds(&path[..len]);
    }

    /// Every version of up to 4 bytes is judged as the reading does. The
    /// loops are the judge's and the reading's, at most 5 steps.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_version_is_judged_as_its_reading()
    {
        let version: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= version.len());
        property::version_holds(&version[..len]);
    }

    /// Every two keys of up to 3 bytes are ordered as the reading orders
    /// them: equal under folding, one a prefix of the other, and a first
    /// difference at each place. The loops are the comparisons', at most 4
    /// steps.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_two_keys_are_ordered_as_their_reading()
    {
        let (left, right): ([u8; 3], [u8; 3]) = (kani::any(), kani::any());
        let (left_len, right_len): (usize, usize) = (kani::any(), kani::any());
        kani::assume(left_len <= 3 && right_len <= 3);
        property::key_cmp_holds(&left[..left_len], &right[..right_len]);
    }
}
