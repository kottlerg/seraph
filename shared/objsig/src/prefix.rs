// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/prefix.rs

//! The identifier prefix a version-3 certificate carries
//! ([docs/signing.md](../../../docs/signing.md) § Certificate Format, Prefix):
//! its form, which the certificate's parse checks, and the rule by which a
//! name lies under a prefix, which the verifier applies to each link of a
//! chain and which an identifier and a group are checked by.

/// The longest prefix, in bytes.
pub const PREFIX_MAX: usize = 64;

/// The byte that separates an identifier's components.
const SEPARATOR: u8 = b'.';

/// Whether `prefix` is in the prefix form: empty, or 1 to [`PREFIX_MAX`]
/// bytes of one or more components separated by single `.`, each component
/// one or more of the bytes `a` to `z`, `0` to `9` and `-`, neither
/// beginning nor ending with `-`.
#[must_use]
pub fn is_prefix(prefix: &[u8]) -> bool
{
    prefix.len() <= PREFIX_MAX
        && (prefix.is_empty() || prefix.split(|&byte| byte == SEPARATOR).all(is_component))
}

/// Whether `component` is one component of an identifier: one or more of
/// the bytes `a` to `z`, `0` to `9` and `-`, neither beginning nor ending
/// with `-`.
fn is_component(component: &[u8]) -> bool
{
    let ends = matches!(
        (component.first(), component.last()),
        (Some(&first), Some(&last)) if first != b'-' && last != b'-'
    );
    ends && component
        .iter()
        .all(|&byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `name` lies under `prefix`: an identifier or a group under a
/// certificate's prefix, or a certificate's prefix under its issuer's.
///
/// An empty prefix places no constraint, so every name lies under it. A name
/// lies under a non-empty prefix when it equals the prefix or begins with the
/// prefix followed by `.`, so a prefix matches only at a component boundary:
/// `org.example` holds `org.example` and `org.example.app`, not
/// `org.examples`, and an empty name lies under no non-empty prefix.
#[must_use]
pub fn lies_under(name: &[u8], prefix: &[u8]) -> bool
{
    if prefix.is_empty()
    {
        return true;
    }
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.first().is_none_or(|&byte| byte == SEPARATOR))
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a prefix of a form the specification refuses taken at
    // parse, so a certificate could carry a limit no identifier can meet, or
    // one that matches across a component.
    #[test]
    fn only_the_prefix_form_is_a_prefix()
    {
        for good in [
            &b""[..],
            b"org",
            b"org.example",
            b"a-b.c9.x",
            b"0",
            &[b'a'; PREFIX_MAX],
        ]
        {
            assert!(is_prefix(good), "{good:?}");
        }
        for bad in [
            &b"."[..],
            b".org",
            b"org.",
            b"org..example",
            b"-org",
            b"org-",
            b"org.-x",
            b"org.x-",
            b"Org",
            b"org/example",
            b"org example",
            b"org\0",
            &[b'a'; PREFIX_MAX + 1],
        ]
        {
            assert!(!is_prefix(bad), "{bad:?}");
        }
    }

    // Defect caught: a prefix matched off a component boundary, so
    // `org.example` would admit `org.examples`, the identifiers of another
    // party.
    #[test]
    fn a_prefix_holds_names_at_a_component_boundary_alone()
    {
        assert!(lies_under(b"org.example", b"org.example"));
        assert!(lies_under(b"org.example.app", b"org.example"));
        assert!(lies_under(b"org.example.app.x", b"org"));
        assert!(!lies_under(b"org.examples", b"org.example"));
        assert!(!lies_under(b"org.exampl", b"org.example"));
        assert!(!lies_under(b"org", b"org.example"));
        assert!(!lies_under(b"com.example", b"org.example"));
    }

    // Defect caught: an empty prefix read as a constraint, refusing the
    // names of a certificate that carries none, or a certificate with no
    // prefix taken as lying under its issuer's non-empty one, which would
    // let a link widen what its issuer allows.
    #[test]
    fn an_empty_prefix_holds_every_name_and_lies_under_no_other()
    {
        for name in [&b""[..], b"org", b"org.example.app"]
        {
            assert!(lies_under(name, b""));
        }
        assert!(!lies_under(b"", b"org"));
    }
}

/// Bounded proofs of the prefix rules (docs/testing.md § Bounded
/// verification): the form the certificate's parse checks, and the rule
/// every link of a chain and every identifier are judged by, each against a
/// reading written apart from the code.
#[cfg(kani)]
mod proofs
{
    use super::{PREFIX_MAX, SEPARATOR, is_prefix, lies_under};

    /// The prefix form read byte by byte: no more than [`PREFIX_MAX`] bytes,
    /// and, when not empty, components of the allowed bytes that neither
    /// begin nor end with `-`, separated by single `.`.
    fn form_reading(prefix: &[u8]) -> bool
    {
        if prefix.len() > PREFIX_MAX
        {
            return false;
        }
        let mut at_start = true;
        let mut last = 0u8;
        for &byte in prefix
        {
            if byte == SEPARATOR
            {
                if at_start || last == b'-'
                {
                    return false;
                }
                at_start = true;
            }
            else if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
            {
                if at_start && byte == b'-'
                {
                    return false;
                }
                at_start = false;
            }
            else
            {
                return false;
            }
            last = byte;
        }
        prefix.is_empty() || (!at_start && last != b'-')
    }

    /// Every input of at most 65 bytes is judged a prefix exactly when its
    /// reading takes it: 65 bytes hold the longest prefix and one byte past
    /// it, and each rule of the form is a rule of one byte and its
    /// neighbours, reached within them. Loops: the split and the scan, one
    /// pass of at most 65 bytes each.
    #[kani::proof]
    #[kani::unwind(67)]
    fn every_prefix_is_judged_by_its_form()
    {
        let bytes: [u8; PREFIX_MAX + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let prefix = &bytes[..len];
        assert_eq!(is_prefix(prefix), form_reading(prefix));
    }

    /// Every name and every prefix of at most 6 bytes each: the empty prefix
    /// holds every name; a non-empty one holds exactly the name equal to it
    /// and the names that continue it with `.`, so a name that continues it
    /// with any other byte (off a component boundary), differs inside it, or
    /// is shorter is refused, and so is a link whose prefix does not lie under
    /// its issuer's, which the verifier judges by this rule. The rule compares
    /// the prefix's bytes at their places and reads one byte past them, so 6
    /// bytes reach each outcome at every length relation of the two. Loops:
    /// the compare of at most 6 bytes.
    #[kani::proof]
    #[kani::unwind(8)]
    fn a_name_lies_under_a_prefix_at_a_component_boundary_alone()
    {
        let name_bytes: [u8; 6] = kani::any();
        let prefix_bytes: [u8; 6] = kani::any();
        let name_len: usize = kani::any();
        let prefix_len: usize = kani::any();
        kani::assume(name_len <= name_bytes.len() && prefix_len <= prefix_bytes.len());
        let name = &name_bytes[..name_len];
        let prefix = &prefix_bytes[..prefix_len];
        let expected = prefix.is_empty()
            || name == prefix
            || (name.len() > prefix.len()
                && name[..prefix.len()] == *prefix
                && name[prefix.len()] == SEPARATOR);
        assert_eq!(lies_under(name, prefix), expected);
    }
}
