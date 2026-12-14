// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/prefix.rs

//! The identifier prefix a version-3 certificate carries
//! ([docs/signing.md](../../../docs/signing.md) § Certificate Format, Prefix):
//! its form, which the certificate's parse checks, the rule by which a
//! name lies under a prefix, which an identifier and a group are checked by,
//! and the rule of a chain's link ([`link_refusal`]), which the verifier
//! applies to each certificate.

use crate::RoleSet;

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
    let mut field = [0u8; PREFIX_MAX];
    let Some(head) = field.get_mut(..prefix.len())
    else
    {
        return false;
    };
    head.copy_from_slice(prefix);
    is_prefix_field(prefix.len(), &field)
}

/// Whether `field` holds a prefix of `len` bytes, as a version-3
/// certificate's prefix field does: `len` at most [`PREFIX_MAX`], the first
/// `len` bytes in the prefix form ([`is_prefix`]) and every byte after them
/// NUL.
///
/// Each byte is judged at its own offset with its neighbours, in one pass of
/// the whole field that judges every byte: a `.` has a byte of a component
/// on each side, so no component is empty, and a `-` has one on each side
/// too, so none begins or ends with it. The pass does not stop at the first
/// byte that breaks the form, so a proof's symbolic execution follows one
/// path through the field rather than one for each byte it could stop at.
#[must_use]
pub fn is_prefix_field(len: usize, field: &[u8; PREFIX_MAX]) -> bool
{
    let in_component = |at: usize| at < len && field.get(at).is_some_and(|&byte| byte != SEPARATOR);
    let mut held = len <= PREFIX_MAX;
    for (at, &byte) in field.iter().enumerate()
    {
        held &= if at < len
        {
            let joined = at.checked_sub(1).is_some_and(in_component)
                && at.checked_add(1).is_some_and(in_component);
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || ((byte == b'-' || byte == SEPARATOR) && joined)
        }
        else
        {
            byte == 0
        };
    }
    held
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

/// Why a certificate's prefix is refused as a link of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkRefusal
{
    /// The prefix does not lie under its issuer's.
    NotUnder,
    /// The prefix is not empty and the certificate's usage holds a role
    /// outside [`RoleSet::PREFIXED`], which the prefix does not constrain.
    Roles,
}

/// The refusal, if any, of a certificate whose prefix is `prefix` and whose
/// usage holds `roles`, issued by a key whose prefix is `issuer` (empty for
/// an anchor, which carries none): its prefix lies under its issuer's
/// ([`lies_under`]), and only a certificate whose roles lie within
/// [`RoleSet::PREFIXED`], app alone, carries a non-empty one, so a prefix is
/// never read as a limit on a role it does not constrain
/// (docs/signing.md § Certificate Format, Prefix).
#[must_use]
pub fn link_refusal(prefix: &[u8], roles: RoleSet, issuer: &[u8]) -> Option<LinkRefusal>
{
    if !lies_under(prefix, issuer)
    {
        Some(LinkRefusal::NotUnder)
    }
    else if !prefix.is_empty() && !roles.is_subset(RoleSet::PREFIXED)
    {
        Some(LinkRefusal::Roles)
    }
    else
    {
        None
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::Role;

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

    // Defect caught: a prefix taken on a certificate of a role it does not
    // constrain, so it would read as a limit on a service or a configuration
    // key, or a prefix refused on an app-only certificate, which no app's
    // chain could then carry.
    #[test]
    fn only_an_app_only_certificate_carries_a_prefix()
    {
        let app = RoleSet::of(&[Role::App]);
        assert_eq!(link_refusal(b"org.example", app, b""), None);
        assert_eq!(link_refusal(b"org.example.app", app, b"org.example"), None);
        assert_eq!(link_refusal(b"org.example", RoleSet::EMPTY, b""), None);
        for roles in [
            RoleSet::of(&[Role::App, Role::Service]),
            RoleSet::of(&[Role::Configuration]),
            RoleSet::of(&[Role::MachineConfiguration]),
            RoleSet::ALL,
        ]
        {
            assert_eq!(
                link_refusal(b"org.example", roles, b""),
                Some(LinkRefusal::Roles),
                "{roles:?}"
            );
            assert_eq!(link_refusal(b"", roles, b""), None, "{roles:?}");
        }
    }

    // Defect caught: a link whose prefix escapes its issuer's taken, so an
    // intermediate could certify identifiers its root did not grant it.
    #[test]
    fn a_link_whose_prefix_escapes_its_issuers_is_refused()
    {
        let app = RoleSet::of(&[Role::App]);
        assert_eq!(
            link_refusal(b"org.other", app, b"org.example"),
            Some(LinkRefusal::NotUnder)
        );
        assert_eq!(
            link_refusal(b"org.examples", app, b"org.example"),
            Some(LinkRefusal::NotUnder)
        );
        // An empty prefix holds every identifier: wider than its issuer's.
        assert_eq!(
            link_refusal(b"", app, b"org.example"),
            Some(LinkRefusal::NotUnder)
        );
    }
}

/// Bounded proofs of the prefix rules (docs/testing.md § Bounded
/// verification): the form the certificate's parse checks, and the rule
/// every link of a chain and every identifier are judged by, each against a
/// reading written apart from the code.
#[cfg(kani)]
mod proofs
{
    use super::{LinkRefusal, PREFIX_MAX, SEPARATOR, is_prefix, lies_under, link_refusal};
    use crate::RoleSet;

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
    /// neighbours, reached within them. Loops: the check and the reading, one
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

    /// Every link of a prefix and an issuer's prefix of at most 6 bytes
    /// each, and every role set: refused `NotUnder` exactly when its prefix
    /// does not lie under its issuer's, else `Roles` exactly when its prefix
    /// is not empty and its roles hold a bit other than app's (bit 10), else
    /// taken. An app-only certificate may so carry a prefix, and any other
    /// role refuses one. The role sets are read as their bits: any 32-bit
    /// value, so every combination of roles is reached. The bounds are those
    /// of [`a_name_lies_under_a_prefix_at_a_component_boundary_alone`], which
    /// reach each outcome of the rule under. Loops: the compare of at most 6
    /// bytes.
    #[kani::proof]
    #[kani::unwind(8)]
    fn an_app_only_link_under_its_issuer_alone_carries_a_prefix()
    {
        let prefix_bytes: [u8; 6] = kani::any();
        let issuer_bytes: [u8; 6] = kani::any();
        let prefix_len: usize = kani::any();
        let issuer_len: usize = kani::any();
        kani::assume(prefix_len <= prefix_bytes.len() && issuer_len <= issuer_bytes.len());
        let prefix = &prefix_bytes[..prefix_len];
        let issuer = &issuer_bytes[..issuer_len];
        let roles = RoleSet(kani::any());
        let expected = if !lies_under(prefix, issuer)
        {
            Some(LinkRefusal::NotUnder)
        }
        else if !prefix.is_empty() && roles.bits() & !(1 << 10) != 0
        {
            Some(LinkRefusal::Roles)
        }
        else
        {
            None
        };
        assert_eq!(link_refusal(prefix, roles, issuer), expected);
    }
}
