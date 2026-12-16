// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/name.rs

//! The canonical form of the name a signed object is signed under and a
//! loader expects (docs/signing.md § Signed Attributes): the one check the
//! signer applies before it signs and a verifier that takes the name from
//! another party applies before it uses the name as an expectation.

/// Longest name, in bytes, in the canonical form.
pub const NAME_MAX: usize = 256;

/// Whether `name` is in the canonical form: 1 to [`NAME_MAX`] bytes of
/// UTF-8, and a slot name (`kernel`, `init`, `trust-request`), an install
/// path, or an app's identifier ([`crate::app::ident::is_identifier`], the
/// name an app's seal is signed under). An install path is `/` followed by
/// one or more components separated by single `/`. A component is
/// nonempty, holds no `/` and no NUL, and is neither `.` nor `..`. So an
/// install path has no empty component, no trailing `/` and nothing to
/// resolve; an identifier holds no `/`, so no name is both. Names compare byte for byte: a spelling in
/// another letter case, which a case-insensitive filesystem resolves to the
/// same file, is another name.
#[must_use]
pub fn name_is_canonical(name: &[u8]) -> bool
{
    if name.is_empty() || name.len() > NAME_MAX || core::str::from_utf8(name).is_err()
    {
        return false;
    }
    name == b"kernel"
        || name == b"init"
        || name == crate::enrol::REQUEST_NAME
        || name_is_install_path(name)
        || crate::app::ident::is_identifier(name)
}

/// Whether `name` is an install path in the canonical form
/// ([`name_is_canonical`] less the slot names): what a loader that names
/// an object by its path, procmgr and the bootloader for a bundle entry
/// other than `init`, accepts.
#[must_use]
pub fn name_is_install_path(name: &[u8]) -> bool
{
    if name.len() > NAME_MAX || core::str::from_utf8(name).is_err()
    {
        return false;
    }
    name.strip_prefix(b"/")
        .is_some_and(|path| path.split(|&b| b == b'/').all(is_component))
}

/// Whether `name` is one component of an install path in the canonical
/// form, as a directory's index names its files (`crate::index`): 1 to
/// [`NAME_MAX`] bytes of UTF-8 holding no `/` and no NUL, and neither `.`
/// nor `..`.
#[must_use]
pub fn name_is_component(name: &[u8]) -> bool
{
    name.len() <= NAME_MAX
        && core::str::from_utf8(name).is_ok()
        && is_component(name)
        && !name.contains(&b'/')
}

/// Whether `name` is a relative path in the canonical form, as a provisioning
/// statement's index names its files (`crate::index::Names::Statement`): 1 to
/// [`NAME_MAX`] bytes of UTF-8, one or more components of
/// [`name_is_install_path`] separated by single `/`, with no leading or
/// trailing `/`. Joined to its statement's directory with one `/`, it is the
/// member's install path, which a signature can name only when the join is at
/// most [`NAME_MAX`] bytes: a longer name is a member no read verifies.
#[must_use]
pub fn name_is_relative_path(name: &[u8]) -> bool
{
    name.len() <= NAME_MAX
        && core::str::from_utf8(name).is_ok()
        && name.split(|&b| b == b'/').all(is_component)
}

/// The component rule of [`name_is_install_path`] for a component split at
/// `/`: nonempty, no NUL, and neither `.` nor `..`.
fn is_component(component: &[u8]) -> bool
{
    !component.is_empty() && component != b"." && component != b".." && !component.contains(&0)
}

/// Proofs of the names rules over every input up to a bound
/// (docs/testing.md § Bounded verification).
#[cfg(kani)]
mod proofs
{
    use super::{name_is_component, name_is_relative_path};

    /// Every name of `N` bytes is a relative path exactly when it is one or
    /// more components, each a component ([`name_is_component`]), cut at the
    /// `/` between them: so no component is empty, and no `/` leads or
    /// trails. The harnesses below prove it for every length up to 4 bytes,
    /// one length each, so that no harness carries the time of the whole
    /// bound: a slice of symbolic length costs about as much as all five
    /// lengths apart, and one harness over several lengths more than its
    /// lengths apart. 4 bytes hold a separator among two components of 1
    /// byte, a `.` and a `..`, and a UTF-8 sequence of up to 4 bytes whole
    /// or cut. The validation of UTF-8 over 6 symbolic bytes is past the
    /// memory limit `cargo xtask kani` sets (`store.rs` § proofs). The loops
    /// are the walk's and UTF-8 validation's, each at most 5 steps.
    fn relative_path_is_slash_separated_components<const N: usize>()
    {
        let bytes: [u8; N] = kani::any();
        let name = &bytes[..];
        let len = name.len();
        let mut expected = len > 0 && name[0] != b'/' && name[len - 1] != b'/';
        let mut start = 0;
        let mut at = 0;
        while at <= len
        {
            if at == len || name[at] == b'/'
            {
                expected = expected && start < at && name_is_component(&name[start..at]);
                start = at + 1;
            }
            at += 1;
        }
        assert_eq!(name_is_relative_path(name), expected);
    }

    /// The rule for every name of 4 bytes; the bounds and the loops are
    /// those [`relative_path_is_slash_separated_components`] states.
    #[kani::proof]
    #[kani::unwind(7)]
    fn a_relative_path_of_4_bytes_is_slash_separated_components()
    {
        relative_path_is_slash_separated_components::<4>();
    }

    /// The rule for every name of 3 bytes; the bounds and the loops are
    /// those [`relative_path_is_slash_separated_components`] states.
    #[kani::proof]
    #[kani::unwind(7)]
    fn a_relative_path_of_3_bytes_is_slash_separated_components()
    {
        relative_path_is_slash_separated_components::<3>();
    }

    /// The rule for every name of 2 bytes; the bounds and the loops are
    /// those [`relative_path_is_slash_separated_components`] states.
    #[kani::proof]
    #[kani::unwind(7)]
    fn a_relative_path_of_2_bytes_is_slash_separated_components()
    {
        relative_path_is_slash_separated_components::<2>();
    }

    /// The rule for every name of 1 byte; the bounds and the loops are
    /// those [`relative_path_is_slash_separated_components`] states.
    #[kani::proof]
    #[kani::unwind(7)]
    fn a_relative_path_of_1_byte_is_slash_separated_components()
    {
        relative_path_is_slash_separated_components::<1>();
    }

    /// The rule for the empty name, which is no relative path; the loops
    /// are those [`relative_path_is_slash_separated_components`] states.
    #[kani::proof]
    #[kani::unwind(7)]
    fn the_empty_name_is_no_relative_path()
    {
        relative_path_is_slash_separated_components::<0>();
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn slot_names_and_install_paths_are_canonical()
    {
        for name in [
            &b"kernel"[..],
            b"init",
            b"trust-request",
            b"/system/services/svcmgr",
            b"/system/services/fs/fatfs",
            b"/programs/a.b",
            b"/system/tests/programs/..x",
            "/programs/\u{e9}t\u{e9}".as_bytes(),
            b"org.example.app",
        ]
        {
            assert!(name_is_canonical(name), "{name:?}");
            let slot = !name.starts_with(b"/");
            assert_eq!(name_is_install_path(name), !slot, "{name:?}");
        }
        let mut longest = [b'x'; NAME_MAX];
        longest[0] = b'/';
        assert!(name_is_canonical(&longest));
        assert!(name_is_install_path(&longest));
    }

    // Defect caught: an index entry that reaches outside its directory, names
    // the directory itself, or is not UTF-8, accepted as a file name.
    #[test]
    fn a_component_is_one_name_within_a_directory()
    {
        for name in [&b"logd.svc"[..], b"..x", b"index", "\u{e9}".as_bytes()]
        {
            assert!(name_is_component(name), "{name:?}");
        }
        for name in [&b""[..], b".", b"..", b"a/b", b"/a", b"a\0", b"\xff"]
        {
            assert!(!name_is_component(name), "{name:?}");
        }
        assert!(name_is_component(&[b'x'; NAME_MAX]));
        assert!(!name_is_component(&[b'x'; NAME_MAX + 1]));
    }

    // Defect caught: a statement's index naming a file outside its statement
    // (a leading `/`, a `..`), an empty component that resolves to another
    // path, or a name whose join to the statement's directory is no install
    // path.
    #[test]
    fn a_relative_path_is_components_joined_by_single_slashes()
    {
        for name in [
            &b"apps.set"[..],
            b"trust/build",
            b"profiles/a/b.profile",
            b"..x/y",
        ]
        {
            assert!(name_is_relative_path(name), "{name:?}");
            let mut joined = b"/data/machine/config/".to_vec();
            joined.extend_from_slice(name);
            assert!(name_is_install_path(&joined), "{name:?}");
        }
        for name in [
            &b""[..],
            b"/a",
            b"a/",
            b"a//b",
            b"a/./b",
            b"a/../b",
            b"..",
            b"a\0/b",
            b"\xff",
        ]
        {
            assert!(!name_is_relative_path(name), "{name:?}");
        }
        assert!(name_is_relative_path(&[b'x'; NAME_MAX]));
        assert!(!name_is_relative_path(&[b'x'; NAME_MAX + 1]));
    }

    /// One component that is not a slot name is no name at all: the
    /// bundle's entry names of the earlier format, the trust store's
    /// reserved module name among them. Nor is a name of dots outside the
    /// identifier form.
    #[test]
    fn a_bare_component_other_than_a_slot_name_is_not_canonical()
    {
        for name in [
            &b"trust-store"[..],
            b"devmgr",
            b"Kernel",
            b"init2",
            b"trust-requests",
            b"org",
            b"Org.example",
            b"org..example",
            b"org.example.",
        ]
        {
            assert!(!name_is_canonical(name), "{name:?}");
            assert!(!name_is_install_path(name), "{name:?}");
        }
    }

    #[test]
    fn a_name_that_names_a_file_another_way_is_not_canonical()
    {
        for name in [
            &b""[..],
            b"/",
            b"//services/svcmgr",
            b"/system/services//svcmgr",
            b"/system/services/svcmgr/",
            b"services/svcmgr",
            b"/system/services/./svcmgr",
            b"/system/services/../services/svcmgr",
            b".",
            b"..",
            b"/system/services/svc\0mgr",
            b"svc\0",
            b"/system/services/\xff",
        ]
        {
            assert!(!name_is_canonical(name), "{name:?}");
            assert!(!name_is_install_path(name), "{name:?}");
        }
        let mut long = [b'x'; NAME_MAX + 1];
        long[0] = b'/';
        assert!(!name_is_canonical(&long));
        assert!(!name_is_install_path(&long));
    }
}
