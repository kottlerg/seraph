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

use ipc::badge::Rights;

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
    /// The rights of the client kind a `QUERY_DEVICE` reply through the class
    /// SEND carries (`ipc::devmgr_labels::driver_badge`): rights of the
    /// class's row of [`CLASSES`], none for a class with no row.
    pub rights: Rights,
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

/// The name of the one kind a class file grants: the client kind of the
/// class's drivers' service endpoints, on which devmgr mints the
/// `QUERY_DEVICE` reply (`ipc::devmgr_labels::driver_badge`).
pub const GRANTED_KIND: &str = "client";

/// A right of a class's drivers' client kind, by the name a class file gives
/// it.
#[derive(Clone, Copy, Debug)]
pub struct ClassRight
{
    /// The name a class file gives the right.
    pub name: &'static str,
    /// The right.
    pub right: Rights,
}

/// A device class whose class files may name rights, with the rights of its
/// drivers' client kind.
#[derive(Clone, Copy, Debug)]
pub struct ClassRights
{
    /// The class, as a class file's `class` key or stem names it.
    pub class: &'static str,
    /// Every right of the class's drivers' client kind a class file may name,
    /// each a right of its protocol's `CLIENT_RIGHTS`.
    pub rights: &'static [ClassRight],
}

/// The serial protocol's rights, which the `serial` and `debug-port` classes
/// share (`ipc::serial_labels`).
const SERIAL_RIGHTS: &[ClassRight] = &[
    ClassRight {
        name: "write",
        right: ipc::serial_labels::WRITE_AUTHORITY,
    },
    ClassRight {
        name: "read",
        right: ipc::serial_labels::READ_AUTHORITY,
    },
];

/// Every class whose class files may name rights, by its name. A class with
/// no row grants the client kind with no right: its drivers gate no label on
/// a right.
pub const CLASSES: &[ClassRights] = &[
    ClassRights {
        class: "block",
        rights: &[ClassRight {
            name: "mount",
            right: ipc::blk_labels::MOUNT_AUTHORITY,
        }],
    },
    ClassRights {
        class: "debug-port",
        rights: SERIAL_RIGHTS,
    },
    ClassRights {
        class: "framebuffer",
        rights: &[ClassRight {
            name: "write",
            right: ipc::fb_labels::WRITE_AUTHORITY,
        }],
    },
    ClassRights {
        class: "hwrng",
        rights: &[ClassRight {
            name: "read",
            right: hwrng_protocol::READ_AUTHORITY,
        }],
    },
    ClassRights {
        class: "input",
        rights: &[ClassRight {
            name: "read",
            right: ipc::input_labels::READ_AUTHORITY,
        }],
    },
    ClassRights {
        class: "rtc",
        rights: &[ClassRight {
            name: "read",
            right: ipc::rtc_labels::READ_AUTHORITY,
        }],
    },
    ClassRights {
        class: "serial",
        rights: SERIAL_RIGHTS,
    },
];

/// The rights a class file of class `class` may name: its row of [`CLASSES`],
/// none for a class with no row.
#[must_use]
pub fn class_rights(class: &str) -> &'static [ClassRight]
{
    CLASSES
        .iter()
        .find(|c| c.class == class)
        .map_or(&[], |c| c.rights)
}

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
/// Keys: `grants` (required), the kind and rights a `QUERY_DEVICE` reply
/// through the class SEND carries, `client[+<right>]...` ([`parse_grants`]);
/// `class`, the class the file configures (default the stem).
///
/// # Errors
/// A [`ParseError`] naming the offending line: a stem (line 0) or `class`
/// that is not 1 to `ipc::devmgr_labels::MAX_CLASS_NAME_BYTES` lowercase
/// ASCII letters, digits, `-`, and `_`, a missing `=`, an unknown or repeated
/// key, a missing `grants`, or a `grants` value [`parse_grants`] refuses for
/// the class.
pub fn parse_class(stem: &str, contents: &str) -> Result<ClassDefinition, ParseError>
{
    if !valid_class_name(stem)
    {
        return Err(ParseError::InvalidValue(
            0,
            "class name is not a valid class name",
        ));
    }
    let mut grants: Option<(usize, &str)> = None;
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
            ("grants", value) =>
            {
                if grants.is_some()
                {
                    return Err(ParseError::DuplicateKey(lineno, "grants"));
                }
                grants = Some((lineno, value));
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
    let name = class.unwrap_or(stem);
    let (lineno, value) = grants.ok_or(ParseError::MissingKey("grants"))?;
    let rights = parse_grants(class_rights(name), value.as_bytes())
        .map_err(|why| ParseError::InvalidValue(lineno, why.message()))?;
    Ok(ClassDefinition {
        stem: owned(stem)?,
        name: owned(name)?,
        rights,
    })
}

/// Why a `grants` value is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantsRefusal
{
    /// The value is empty, holds whitespace, or a piece of it is empty.
    Form,
    /// A kind or right is a number: a raw bit position.
    RawBit,
    /// The kind is not [`GRANTED_KIND`].
    Kind,
    /// The right is not one the class's drivers define.
    UnknownRight,
    /// A right is named twice.
    RepeatedRight,
}

impl GrantsRefusal
{
    /// The message the parse error carries.
    #[must_use]
    pub const fn message(self) -> &'static str
    {
        match self
        {
            Self::Form => "grants takes one client[+<right>]... value",
            Self::RawBit => "grants names a kind and rights, not a raw bit position",
            Self::Kind => "grants names a kind other than client",
            Self::UnknownRight => "grants names a right the class's drivers do not define",
            Self::RepeatedRight => "grants names a right twice",
        }
    }
}

/// The rights a `grants` value `value` names, of the rights `rights` of its
/// class's drivers' client kind: [`GRANTED_KIND`], then each right by its
/// name after a `+`, none repeated. No right at all is a class whose
/// `QUERY_DEVICE` reply carries the client kind alone, as a class with no
/// row of [`CLASSES`] does.
///
/// # Errors
///
/// The [`GrantsRefusal`] of the first rule the value breaks: a byte
/// [`grants_byte`] refuses, then the first piece's refusal, then each later
/// piece's, in the order the variants list them.
pub fn parse_grants(rights: &[ClassRight], value: &[u8]) -> Result<Rights, GrantsRefusal>
{
    value.iter().copied().try_for_each(grants_byte)?;
    let mut pieces = value.split(|&b| b == b'+');
    grants_kind(pieces.next().unwrap_or_default())?;
    let mut held = Rights::NONE;
    for piece in pieces
    {
        held = grants_step(rights, held, piece)?;
    }
    Ok(held)
}

/// Whether `byte` may stand in a `grants` value: any byte but ASCII
/// whitespace.
///
/// # Errors
///
/// [`GrantsRefusal::Form`] for an ASCII whitespace byte.
pub fn grants_byte(byte: u8) -> Result<(), GrantsRefusal>
{
    if byte.is_ascii_whitespace()
    {
        return Err(GrantsRefusal::Form);
    }
    Ok(())
}

/// Whether `piece`, the first piece of a `grants` value, names
/// [`GRANTED_KIND`].
///
/// # Errors
///
/// [`GrantsRefusal::Form`] for an empty piece, [`GrantsRefusal::RawBit`] for
/// a number, and [`GrantsRefusal::Kind`] for any other name.
pub fn grants_kind(piece: &[u8]) -> Result<(), GrantsRefusal>
{
    if piece.is_empty()
    {
        return Err(GrantsRefusal::Form);
    }
    if is_number(piece)
    {
        return Err(GrantsRefusal::RawBit);
    }
    if piece != GRANTED_KIND.as_bytes()
    {
        return Err(GrantsRefusal::Kind);
    }
    Ok(())
}

/// The rights `held` with the right `piece` names added, `piece` being a
/// piece after the first of a `grants` value of a class whose drivers'
/// client kind has the rights `rights`.
///
/// # Errors
///
/// [`GrantsRefusal::Form`] for an empty piece, [`GrantsRefusal::RawBit`] for
/// a number, [`GrantsRefusal::UnknownRight`] for a name none of `rights`
/// has, and [`GrantsRefusal::RepeatedRight`] for a right `held` already
/// holds.
pub fn grants_step(
    rights: &[ClassRight],
    held: Rights,
    piece: &[u8],
) -> Result<Rights, GrantsRefusal>
{
    if piece.is_empty()
    {
        return Err(GrantsRefusal::Form);
    }
    if is_number(piece)
    {
        return Err(GrantsRefusal::RawBit);
    }
    let right = rights
        .iter()
        .find(|r| r.name.as_bytes() == piece)
        .ok_or(GrantsRefusal::UnknownRight)?
        .right;
    if held.contains(right)
    {
        return Err(GrantsRefusal::RepeatedRight);
    }
    Ok(held.union(right))
}

/// Whether `piece` is a number: one or more ASCII digits.
fn is_number(piece: &[u8]) -> bool
{
    !piece.is_empty() && piece.iter().all(u8::is_ascii_digit)
}

/// Bounded proofs of the class-file parser's contract (`crate::property`,
/// docs/testing.md § Bounded verification, Parser proofs): the `grants`
/// value, the one value the parser decodes, is read by its steps, each of its
/// bytes by [`grants_byte`], then its first piece by [`grants_kind`] and each
/// later piece by [`grants_step`] from no rights, which lie within the class's
/// row and within `ipc::devmgr_labels::CLASS_RIGHTS`. Each step is read
/// exactly, with the result the property's own reading gives: every byte, and
/// every piece up to the bounds below from any rights, the rights it gives
/// within the class's row and within `ipc::devmgr_labels::CLASS_RIGHTS` when
/// those it starts from are. What lies outside them is the loop over the
/// value's bytes, its split at `+` and the loop over the pieces, which drive
/// the steps, in [`parse_grants`], and the line grammar
/// (`svc_grammar::entries`), the key dispatch, the class name check and the
/// pick of the class's row in [`parse_class`], which feed it; the fuzz target
/// `svcmgr-defs`, the replay of the checked-in inputs and the unit tests
/// check them, the whole value against the property's own reading.
#[cfg(kani)]
mod proofs
{
    use ipc::badge::Rights;

    use crate::property;

    /// Every byte is read exactly: ASCII whitespace refused, any other byte
    /// taken. A byte has no loop to unwind.
    #[kani::proof]
    fn every_grants_byte_is_read_exactly()
    {
        property::grants_byte_holds(kani::any());
    }

    /// Every first piece of at most 8 bytes is read exactly: 8 bytes hold the
    /// empty piece, `client` (6 bytes) and every name that differs from it in
    /// a byte or by one or two bytes more, and the numbers a raw bit position
    /// takes. The longest loop is the walk of the piece's bytes, so an unwind
    /// bound of the length and two covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_short_grants_kind_is_read_exactly()
    {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::grants_kind_holds(&bytes[..len]);
    }

    /// Every later piece of at most 7 bytes, added to any rights of a class
    /// whose row names two rights (`serial`, `write` and `read`), is read
    /// exactly: 7 bytes hold the empty piece, each right's name (`write`, 5
    /// bytes) and every name that differs from one in a byte or by a byte or
    /// two more, and the numbers a raw bit position takes; rights that already
    /// hold the piece's right give the repeat. The longest loop is the walk of
    /// the piece's bytes, so an unwind bound of the length and two covers it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_short_grants_right_of_a_class_with_rights_is_read_exactly()
    {
        let held = Rights::from_raw(kani::any());
        kani::assume(held.is_some());
        let bytes: [u8; 7] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        if let Some(held) = held
        {
            property::grants_step_holds("serial", held, &bytes[..len]);
        }
    }

    /// Every later piece of at most 7 bytes of a class with no row is read
    /// exactly: such a class refuses every right, `write` and `read` among
    /// them.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_short_grants_right_of_a_class_with_no_row_is_read_exactly()
    {
        let bytes: [u8; 7] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::grants_step_holds("test-dma", Rights::NONE, &bytes[..len]);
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

    /// A client badge's rights from their raw bits.
    fn rights(raw: u16) -> Rights
    {
        Rights::from_raw(raw).unwrap()
    }

    #[test]
    fn a_class_file_parses_with_its_defaults()
    {
        let def =
            parse_class("serial", "# the console UART\ngrants = client+write+read\n").unwrap();
        assert_eq!(
            def,
            ClassDefinition {
                stem: String::from("serial"),
                name: String::from("serial"),
                rights: ipc::serial_labels::CLIENT_RIGHTS,
            }
        );
        assert_eq!(
            parse_class("block", "grants=client+mount").unwrap().rights,
            ipc::blk_labels::MOUNT_AUTHORITY
        );
        assert_eq!(
            parse_class("debug-port", "grants = client+read")
                .unwrap()
                .rights,
            ipc::serial_labels::READ_AUTHORITY
        );
        assert_eq!(
            parse_class("test-dma", "grants = client").unwrap().rights,
            Rights::NONE
        );
    }

    // Defect caught: a class right minted as another bit than its protocol's
    // constant, or one outside the rights devmgr mints a class with, which
    // devmgr refuses at boot.
    #[test]
    fn each_class_right_is_its_protocols_and_within_the_class_rights()
    {
        for row in CLASSES
        {
            assert!(valid_class_name(row.class), "{}", row.class);
            for r in row.rights
            {
                assert!(
                    ipc::devmgr_labels::CLASS_RIGHTS.contains(r.right),
                    "{}+{}",
                    row.class,
                    r.name
                );
                assert!(!is_number(r.name.as_bytes()));
            }
        }
        for (class, value, want) in [
            (
                "framebuffer",
                "client+write",
                ipc::fb_labels::WRITE_AUTHORITY,
            ),
            ("hwrng", "client+read", hwrng_protocol::READ_AUTHORITY),
            ("input", "client+read", ipc::input_labels::READ_AUTHORITY),
            ("rtc", "client+read", ipc::rtc_labels::READ_AUTHORITY),
            (
                "serial",
                "client+write",
                ipc::serial_labels::WRITE_AUTHORITY,
            ),
        ]
        {
            assert_eq!(
                parse_grants(class_rights(class), value.as_bytes()),
                Ok(want),
                "{class}"
            );
        }
        assert_eq!(rights(0b11), ipc::serial_labels::CLIENT_RIGHTS);
    }

    // Defect caught: a raw bit position, another kind or a right the class's
    // drivers do not define read as a grant.
    #[test]
    fn grants_are_required_and_bounded()
    {
        assert!(matches!(
            parse_class("rtc", "class = rtc"),
            Err(ParseError::MissingKey("grants"))
        ));
        for (bad, why) in [
            ("grants =", GrantsRefusal::Form),
            ("grants = client+", GrantsRefusal::Form),
            ("grants = +read", GrantsRefusal::Form),
            ("grants = client +read", GrantsRefusal::Form),
            ("grants = 63", GrantsRefusal::RawBit),
            ("grants = client+0", GrantsRefusal::RawBit),
            ("grants = stop", GrantsRefusal::Kind),
            ("grants = class+read", GrantsRefusal::Kind),
            ("grants = client+write", GrantsRefusal::UnknownRight),
            ("grants = client+read+read", GrantsRefusal::RepeatedRight),
        ]
        {
            assert!(
                matches!(
                    parse_class("rtc", bad),
                    Err(ParseError::InvalidValue(1, got)) if got == why.message()
                ),
                "{bad}"
            );
        }
        // A class with no row names no right.
        assert!(matches!(
            parse_class("test-dma", "grants = client+read"),
            Err(ParseError::InvalidValue(1, got)) if got == GrantsRefusal::UnknownRight.message()
        ));
        // The old verbs key is no key.
        assert!(matches!(
            parse_class("rtc", "verbs = 63"),
            Err(ParseError::UnknownKey(1, _))
        ));
    }

    #[test]
    fn a_malformed_line_or_key_is_refused()
    {
        assert!(matches!(
            parse_class("rtc", "grants = client+read\ngrants = client"),
            Err(ParseError::DuplicateKey(2, "grants"))
        ));
        // No class is boot-bundle only: the key is not one.
        assert!(matches!(
            parse_class("block", "grants = client+mount\nboot_only = yes"),
            Err(ParseError::UnknownKey(2, _))
        ));
        assert!(matches!(
            parse_class("rtc", "grants = client\nmode = fast"),
            Err(ParseError::UnknownKey(2, _))
        ));
        assert!(matches!(
            parse_class("rtc", "grants client"),
            Err(ParseError::MissingEquals(1))
        ));
    }

    // Defect caught: the rights of a file whose class key names another class
    // read from the stem's row, so a twin grants what its class does not.
    #[test]
    fn the_class_key_names_another_class_than_the_stem()
    {
        let def = parse_class("serial-deny", "class = serial\ngrants = client").unwrap();
        assert_eq!(
            def,
            ClassDefinition {
                stem: String::from("serial-deny"),
                name: String::from("serial"),
                rights: Rights::NONE,
            }
        );
        // The rights are the class's, whichever line comes first.
        assert_eq!(
            parse_class("block-twin", "grants = client+mount\nclass = block")
                .unwrap()
                .rights,
            ipc::blk_labels::MOUNT_AUTHORITY
        );
        assert!(matches!(
            parse_class("block-twin", "grants = client+mount"),
            Err(ParseError::InvalidValue(1, _))
        ));
        assert!(matches!(
            parse_class(
                "serial-deny",
                "class = serial\nclass = input\ngrants = client"
            ),
            Err(ParseError::DuplicateKey(2, "class"))
        ));
        let too_long = "a".repeat(ipc::devmgr_labels::MAX_CLASS_NAME_BYTES + 1);
        for bad in ["", "Serial", "dot.ted", too_long.as_str()]
        {
            assert!(
                matches!(
                    parse_class("serial-deny", &format!("grants = client\nclass = {bad}")),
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
        parse_class(&longest, "grants = client").unwrap();
        let too_long = "a".repeat(ipc::devmgr_labels::MAX_CLASS_NAME_BYTES + 1);
        for name in ["", "Block", "with space", "dot.ted", too_long.as_str()]
        {
            assert!(
                matches!(
                    parse_class(name, "grants = client"),
                    Err(ParseError::InvalidValue(0, _))
                ),
                "{name:?}"
            );
        }
    }
}
