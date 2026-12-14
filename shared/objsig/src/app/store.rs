// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/store.rs

//! The names of a store (docs/application-model.md § Stores and sets): an
//! app's directory, named by its seal hash, and the files it holds beside the
//! app's own, the signed seal, the seal's sub-listings and the manifest.
//!
//! An app's directory holds the files its seal lists at their paths, the
//! signed seal at [`SEAL`], and the sub-listing a reference of the seal's
//! root names under [`LISTING_PREFIX`] and the reference's 0-based position.
//! No line of a seal a store holds names a path whose first component is one
//! of these ([`is_reserved`]), so an app's file never stands in for its
//! seal; the manifest is the data line at [`MANIFEST`].

use super::Digest;

/// The name of the signed seal in an app's directory.
pub const SEAL: &str = "seal";

/// The path of the manifest, a data line of every seal.
pub const MANIFEST: &str = "manifest";

/// The length of an app's directory name: its seal hash in hex.
pub const DIRECTORY_NAME_LEN: usize = 128;

/// The start of a sub-listing's name: the sub-listing the reference at
/// index `i` of a seal's root names is `seal.` followed by `i` in decimal,
/// with no leading zero (`seal.0`, `seal.12`).
pub const LISTING_PREFIX: &str = "seal.";

/// The name of an app's directory in a store: the SHA-512 of its seal's body,
/// `hash`, in lower-case hex.
#[must_use]
pub fn directory_name(hash: &Digest) -> [u8; DIRECTORY_NAME_LEN]
{
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digit = |nibble: u8| DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0');
    let mut name = [0u8; DIRECTORY_NAME_LEN];
    for (pair, byte) in name.as_chunks_mut::<2>().0.iter_mut().zip(hash)
    {
        let [high, low] = pair;
        *high = digit(byte.checked_shr(4).unwrap_or(0));
        *low = digit(byte & 0x0f);
    }
    name
}

/// Whether the first component of the seal path `path` is a name an app's
/// directory holds beside its files: [`SEAL`], or `seal.` followed by one
/// or more decimal digits, compared with ASCII letters folded to lower case,
/// as a store that resolves names without regard to letter case compares
/// them.
#[must_use]
pub fn is_reserved(path: &[u8]) -> bool
{
    let first = path.split(|&byte| byte == b'/').next().unwrap_or(path);
    let seal = SEAL.as_bytes();
    let Some(rest) = first
        .get(..seal.len())
        .filter(|head| head.eq_ignore_ascii_case(seal))
        .and_then(|_| first.get(seal.len()..))
    else
    {
        return false;
    };
    match rest
    {
        [] => true,
        [b'.', digits @ ..] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a directory name that is not the hash's lower-case hex,
    // so a reader opening the directory a set row names finds none.
    #[test]
    fn a_directory_is_named_by_its_seal_hash_in_lower_case_hex()
    {
        let mut hash = [0u8; 64];
        hash[0] = 0xab;
        hash[63] = 0x0f;
        let name = directory_name(&hash);
        assert_eq!(&name[..4], b"ab00");
        assert_eq!(&name[124..], b"000f");
    }

    // Defect caught: a line that a case-insensitive store would resolve to
    // the seal or a sub-listing, so an app's file stands in for them; or an
    // ordinary name refused.
    #[test]
    fn the_seal_s_names_are_reserved_under_case_folding_and_no_other()
    {
        for reserved in [
            &b"seal"[..],
            b"SEAL",
            b"Seal.0",
            b"seal.12/x",
            b"seal/inner",
        ]
        {
            assert!(is_reserved(reserved), "{reserved:?}");
        }
        for free in [
            &b"seals"[..],
            b"seal.",
            b"seal.x",
            b"seal.1a",
            b"bin/seal",
            b"manifest",
        ]
        {
            assert!(!is_reserved(free), "{free:?}");
        }
    }
}
