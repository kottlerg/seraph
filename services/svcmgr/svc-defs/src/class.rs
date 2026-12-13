// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/class.rs

//! Parser for the device class files of `/system/config/devmgr/classes/`: a
//! class's access policy, which svcmgr turns into one class SEND
//! (`ipc::devmgr_labels::MINT_CLASS_SEND`) and publishes seed-only as
//! `devmgr.class.<stem>` (`services/svcmgr/docs/service-definitions.md`
//! § Device class files).
//!
//! The grammar is a `.svc` file's: line-oriented `key = value`, `#` starts a
//! comment, and an unknown or repeated key is an error. The file's stem, its
//! name without the `.class` suffix, names the publication; the class it
//! configures is its `class` key, the stem by default, so two files can
//! publish differently attenuated SENDs for one class.

use crate::parse::{ParseError, owned};

/// A parsed class file.
#[derive(Debug, PartialEq, Eq)]
pub struct ClassDefinition
{
    /// The file name without `.class`: svcmgr publishes the SEND as
    /// `devmgr.class.<stem>`.
    pub stem: String,
    /// The class the file configures: its `class` key, the stem by default.
    pub name: String,
    /// The verb bits a `QUERY_DEVICE` reply through the class SEND carries,
    /// a non-empty subset of `ipc::VERB_BIT_MASK`.
    pub verbs: u64,
}

/// The directory svcmgr reads the class files from.
pub const CLASSES_DIR: &str = "/system/config/devmgr/classes";

/// Suffix of a class file's name.
pub const CLASS_FILE_SUFFIX: &str = ".class";

/// The discovery-registry name svcmgr publishes a class file's SEND
/// under: `ipc::published_names::DEVMGR_CLASS_PREFIX` then the file's stem
/// (`ClassDefinition::stem`), which names the class only when the file has
/// no `class` key naming another one. `None` when the heap cannot hold it.
#[must_use]
pub fn class_publication(stem: &[u8]) -> Option<Vec<u8>>
{
    let prefix = ipc::published_names::DEVMGR_CLASS_PREFIX;
    let mut name = Vec::new();
    name.try_reserve_exact(prefix.len().saturating_add(stem.len()))
        .ok()?;
    name.extend_from_slice(prefix);
    name.extend_from_slice(stem);
    Some(name)
}

/// The lowest bit position of `ipc::VERB_BIT_MASK`.
const VERB_BIT_FIRST: u32 = ipc::VERB_BIT_MASK.trailing_zeros();

/// Whether `name` is 1 to `ipc::devmgr_labels::MAX_CLASS_NAME_BYTES`
/// lowercase ASCII letters, digits, `-`, and `_`.
pub(crate) fn valid_class_name(name: &str) -> bool
{
    !name.is_empty()
        && name.len() <= ipc::devmgr_labels::MAX_CLASS_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Parse the contents of one class file; `stem` is the file name without
/// its `.class` suffix.
///
/// Keys: `verbs` (required), the bit positions of the verb bits, separated
/// by spaces, each in `ipc::VERB_BIT_MASK` (58 to 63) and none repeated;
/// `class`, the class the file configures (default the stem).
///
/// # Errors
/// A [`ParseError`] naming the offending line: a stem (line 0) or `class`
/// that is not 1 to `ipc::devmgr_labels::MAX_CLASS_NAME_BYTES` lowercase
/// ASCII letters, digits, `-`, and `_`, a missing `=`, an unknown or repeated
/// key, a missing or empty `verbs`, or a bit position outside the mask or
/// repeated.
pub fn parse_class(stem: &str, contents: &str) -> Result<ClassDefinition, ParseError>
{
    if !valid_class_name(stem)
    {
        return Err(ParseError::InvalidValue(
            0,
            "class name is not a valid class name",
        ));
    }
    let mut verbs: Option<u64> = None;
    let mut class: Option<&str> = None;
    for entry in svc_grammar::entries(contents)
    {
        let svc_grammar::Entry {
            line: lineno,
            key,
            value,
        } = entry.map_err(|svc_grammar::MissingEquals(l)| ParseError::MissingEquals(l))?;
        match (key, value)
        {
            ("verbs", value) =>
            {
                if verbs.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "verbs"));
                }
                verbs = Some(parse_verbs(lineno, value)?);
            }
            ("class", value) =>
            {
                if class.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "class"));
                }
                if !valid_class_name(value)
                {
                    return Err(ParseError::InvalidValue(
                        lineno,
                        "class is not a valid class name",
                    ));
                }
                class = Some(value);
            }
            (other, _) => return Err(ParseError::UnknownKey(lineno, owned(other)?)),
        }
    }
    Ok(ClassDefinition {
        stem: owned(stem)?,
        name: owned(class.unwrap_or(stem))?,
        verbs: verbs.ok_or(ParseError::MissingKey("verbs"))?,
    })
}

/// The verb mask `value` names: space-separated bit positions of
/// `ipc::VERB_BIT_MASK`, at least one, none repeated.
pub(crate) fn parse_verbs(lineno: usize, value: &str) -> Result<u64, ParseError>
{
    let mut mask = 0u64;
    for token in value.split_whitespace()
    {
        let bit: u32 = token
            .parse()
            .map_err(|_| ParseError::InvalidValue(lineno, "verbs takes bit positions"))?;
        let one = 1u64
            .checked_shl(bit)
            .filter(|&b| bit >= VERB_BIT_FIRST && b & ipc::VERB_BIT_MASK != 0)
            .ok_or(ParseError::InvalidValue(
                lineno,
                "a verb bit outside VERB_BIT_MASK",
            ))?;
        if mask & one != 0
        {
            return Err(ParseError::InvalidValue(lineno, "a verb bit repeated"));
        }
        mask |= one;
    }
    if mask == 0
    {
        return Err(ParseError::InvalidValue(lineno, "verbs names no bit"));
    }
    Ok(mask)
}

/// Bounded proofs of the class-file parser's contract (`crate::property`,
/// docs/testing.md § Bounded verification, Parser proofs): the `verbs` value,
/// the one value the parser decodes, is read exactly on every value up to the
/// bound below. What lies outside them is the line grammar
/// (`svc_grammar::entries`), the key dispatch and the class name check in
/// [`parse_class`]; the fuzz target `svcmgr-defs`, the replay of the
/// checked-in inputs and the unit tests check them.
#[cfg(kani)]
mod proofs
{
    use crate::property;

    /// Every `verbs` value of at most 8 bytes is read exactly, or refused as
    /// the grammar refuses it: 8 bytes hold three bit positions (`63 62 58`),
    /// a repeat, a position outside the mask, and a token that is no number.
    /// The longest loop is the walk of the value's bytes, so an unwind bound
    /// of the length and two covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_short_verbs_value_is_read_exactly()
    {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        if let Ok(value) = core::str::from_utf8(&bytes[..len])
        {
            property::verbs_holds(value);
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_class_publishes_under_the_prefix_within_the_name_bound()
    {
        assert_eq!(
            class_publication(b"serial").unwrap(),
            b"devmgr.class.serial".to_vec()
        );
        let longest = [b'a'; ipc::devmgr_labels::MAX_CLASS_NAME_BYTES];
        let name = class_publication(&longest).unwrap();
        assert!(name.len() <= ipc::svcmgr_labels::NAME_MAX);
    }

    #[test]
    fn a_class_file_parses_with_its_defaults()
    {
        let def = parse_class("serial", "# the console UART\nverbs = 63 62\n").unwrap();
        assert_eq!(
            def,
            ClassDefinition {
                stem: String::from("serial"),
                name: String::from("serial"),
                verbs: (1 << 63) | (1 << 62),
            }
        );
        assert_eq!(parse_class("block", "verbs=63").unwrap().verbs, 1 << 63);
        assert_eq!(
            parse_class("debug-port", "verbs = 58").unwrap().verbs,
            1 << 58
        );
    }

    #[test]
    fn verbs_are_required_and_bounded()
    {
        assert!(matches!(
            parse_class("rtc", "class = rtc"),
            Err(ParseError::MissingKey("verbs"))
        ));
        for bad in [
            "verbs =",
            "verbs = 57",
            "verbs = 64",
            "verbs = 99999999999",
            "verbs = x",
            "verbs = 63 63",
        ]
        {
            assert!(
                matches!(parse_class("rtc", bad), Err(ParseError::InvalidValue(1, _))),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_malformed_line_or_key_is_refused()
    {
        assert!(matches!(
            parse_class("rtc", "verbs = 63\nverbs = 62"),
            Err(ParseError::DuplicateKey(2, "verbs"))
        ));
        // No class is boot-bundle only: the key is not one.
        assert!(matches!(
            parse_class("block", "verbs = 63\nboot_only = yes"),
            Err(ParseError::UnknownKey(2, _))
        ));
        assert!(matches!(
            parse_class("rtc", "verbs = 63\nmode = fast"),
            Err(ParseError::UnknownKey(2, _))
        ));
        assert!(matches!(
            parse_class("rtc", "verbs 63"),
            Err(ParseError::MissingEquals(1))
        ));
    }

    #[test]
    fn the_class_key_names_another_class_than_the_stem()
    {
        let def = parse_class("serial-deny", "class = serial\nverbs = 58").unwrap();
        assert_eq!(
            def,
            ClassDefinition {
                stem: String::from("serial-deny"),
                name: String::from("serial"),
                verbs: 1 << 58,
            }
        );
        assert!(matches!(
            parse_class("serial-deny", "class = serial\nclass = input\nverbs = 58"),
            Err(ParseError::DuplicateKey(2, "class"))
        ));
        let too_long = "a".repeat(ipc::devmgr_labels::MAX_CLASS_NAME_BYTES + 1);
        for bad in ["", "Serial", "dot.ted", too_long.as_str()]
        {
            assert!(
                matches!(
                    parse_class("serial-deny", &format!("verbs = 58\nclass = {bad}")),
                    Err(ParseError::InvalidValue(2, _))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_class_name_is_bounded_and_checked()
    {
        let longest = "a".repeat(ipc::devmgr_labels::MAX_CLASS_NAME_BYTES);
        parse_class(&longest, "verbs = 63").unwrap();
        let too_long = "a".repeat(ipc::devmgr_labels::MAX_CLASS_NAME_BYTES + 1);
        for name in ["", "Block", "with space", "dot.ted", too_long.as_str()]
        {
            assert!(
                matches!(
                    parse_class(name, "verbs = 63"),
                    Err(ParseError::InvalidValue(0, _))
                ),
                "{name:?}"
            );
        }
    }
}
