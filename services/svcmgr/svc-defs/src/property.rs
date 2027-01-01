// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/property.rs

//! The contract of svcmgr's parsers of its configuration files, and of its
//! decoders of the words a stop-authority holder sends it, as one property over
//! any input, [`svcmgr_defs_holds`], which the fuzz target
//! `svcmgr-defs` (`xtask/fuzz/targets`) drives, the replay test of the
//! checked-in inputs under `fuzz/svcmgr-defs/` runs on every
//! `cargo xtask test`, and the `proofs` module of this crate checks on every
//! input up to its bounds (docs/testing.md § Fuzzing, § Bounded verification).
//!
//! The parsers read files of the root filesystem's configuration role: a
//! `.svc` recipe ([`parse`]), with each `provides` entry ([`provides::entry`])
//! and its badge, and a device class file ([`parse_class`]), with its `grants`
//! value (`class::parse_grants`). The decoders read a request of a stop-authority
//! holder, which svcmgr trusts less than itself: the key of a `STOP_CANDIDATE`
//! ([`DeathTag::from_correlator`]) and the cursor of a `LIST_CANDIDATES` or a
//! `LIST_STOP_SOURCES` ([`ListCursor`]). Each check states the contract from the
//! module's documentation, `services/svcmgr/docs/service-definitions.md` and
//! `services/svcmgr/docs/ipc-interface.md`, by its own reading of the bytes,
//! never through the code it checks.

use ipc::badge::{IDENTITY_BITS, Rights};
use ipc::svcmgr_labels::NAME_MAX;

use crate::class::{self, GrantsRefusal, parse_class, valid_class_name};
use crate::parse::{ParseError, parse};
use crate::provides::{self, Endpoint, Entry, PROVIDERS, Refusal};
use crate::stop::ListCursor;
use crate::{DeathTag, Definition, NamespaceShape, RestartPolicy};

/// The services an input is read as the recipe of: providers whose recipes
/// may name a kind with no right (stopsrc) and with one (sessiond, and
/// pwrmgr, a shutdown actuator's), and one whose may name none.
const SERVICES: [&str; 4] = ["stopsrc", "sessiond", "x", "pwrmgr"];

/// Check the parsers' and the decoders' contract on `input`: its first byte
/// picks the service whose recipe the rest is read as ([`SERVICES`]), and the
/// rest is read as a recipe, as a class file, each of its whitespace-separated
/// tokens as a `provides` entry, each of its lines as a `grants` value, and
/// each three of its words as the words of stop requests
/// ([`stop_words_hold`]).
///
/// # Panics
///
/// When a parser or a decoder breaks its contract on `input`: a defect of it.
pub fn svcmgr_defs_holds(input: &[u8])
{
    let (selector, rest) = input.split_first().unwrap_or((&0, &[]));
    let service = SERVICES
        .get(
            usize::from(*selector)
                .checked_rem(SERVICES.len())
                .unwrap_or(0),
        )
        .copied()
        .unwrap_or("x");
    for token in rest.split(u8::is_ascii_whitespace)
    {
        entry_holds(service, token);
        canonical_holds(service, token);
    }
    for words in rest.as_chunks::<24>().0
    {
        stop_words_hold(words);
    }
    let Ok(text) = core::str::from_utf8(rest)
    else
    {
        return;
    };
    for line in text.split('\n')
    {
        grants_holds("serial", line.as_bytes());
    }
    recipe_holds(service, text);
    class_file_holds("serial", text);
}

/// The three little-endian words of `bytes` are each a stop key
/// ([`stop_key_holds`]), and together a cursor, a table's length and a slot
/// ([`list_cursor_holds`]), as they are and brought into the range of a table
/// svcmgr could hold, where the three lie close enough to meet.
fn stop_words_hold(bytes: &[u8; 24])
{
    let mut words = [0u64; 3];
    for (word, part) in words.iter_mut().zip(bytes.as_chunks::<8>().0)
    {
        *word = u64::from_le_bytes(*part);
        stop_key_holds(*word);
    }
    let slots = |word| usize::try_from(word).unwrap_or(usize::MAX);
    for [asked, len, slot] in [words, words.map(|word| word & 0x3F)]
    {
        list_cursor_holds(asked, slots(len), slots(slot));
    }
}

/// The key `key` of a `STOP_CANDIDATE` is read as the slot in its low four
/// bytes and the instance in its high four, whatever its value, and as no other
/// key: the tag's own correlator is `key`.
pub(crate) fn stop_key_holds(key: u64)
{
    let tag = DeathTag::from_correlator(key);
    let [s0, s1, s2, s3, i0, i1, i2, i3] = key.to_le_bytes();
    let slot = u32::from_le_bytes([s0, s1, s2, s3]);
    assert_eq!(tag.slot, slot, "a stop key's slot misread");
    assert_eq!(
        tag.instance,
        u32::from_le_bytes([i0, i1, i2, i3]),
        "a stop key's instance misread"
    );
    assert_eq!(tag.index(), slot as usize, "a stop key's index misread");
    assert_eq!(tag.correlator(), key, "a stop key read as another");
}

/// The cursor `asked` of a list over a table of `len` slots examines exactly
/// the slots from `asked` to the table's end, which the slot `slot` stands
/// for; the cursor its reply gives is greater, the largest cursor aside,
/// whether the page reached the table's end, after which no slot is left, or
/// stopped before `slot` having examined one, after which the slots from
/// `slot` on are.
pub(crate) fn list_cursor_holds(asked: u64, len: usize, slot: usize)
{
    let cursor = ListCursor::new(asked);
    let slots = cursor.slots(len);
    let examined = slot < len && slot as u64 >= asked;
    assert_eq!(slots.contains(&slot), examined, "a slot out of its page");
    assert!(
        slots.start <= slots.end && slots.end == len,
        "a page past its table"
    );
    let end = cursor.next(len);
    assert!(end > asked || asked == u64::MAX, "a cursor not advanced");
    assert!(
        ListCursor::new(end).slots(len).is_empty(),
        "a slot left after the table's end"
    );
    if examined && slot as u64 > asked
    {
        let next = cursor.next(slot);
        assert!(next > asked, "a cursor not advanced");
        assert_eq!(
            ListCursor::new(next).slots(len),
            slot..len,
            "a page resumed at another slot"
        );
    }
}

/// Whether `piece` is a number: one or more ASCII digits.
fn number(piece: &[u8]) -> bool
{
    !piece.is_empty() && piece.iter().all(u8::is_ascii_digit)
}

/// The entry `token` of the recipe of `service` reads as, by the grammar of
/// `services/svcmgr/docs/service-definitions.md` § `provides`, read apart from
/// [`provides::entry`].
fn entry_reading(service: &str, token: &[u8]) -> Result<Entry, Refusal>
{
    let mut halves = token.splitn(2, |&b| b == b':');
    let name = halves.next().unwrap_or_default();
    let suffix = halves.next();
    if name.is_empty() || name.len() > NAME_MAX
    {
        return Err(Refusal::Name);
    }
    let name_len = name.len();
    let (badge, grant, endpoint) = match suffix
    {
        None => (0, false, Endpoint::Service),
        Some(suffix) =>
        {
            let mut parts = suffix.splitn(2, |&b| b == b':');
            let spec = parts.next().unwrap_or_default();
            let grant = match parts.next()
            {
                None => false,
                Some(b"grant") => true,
                Some(_) => return Err(Refusal::Suffix),
            };
            let mut pieces = spec.split(|&b| b == b'+');
            let kind_name = pieces.next().unwrap_or_default();
            if kind_name.is_empty()
            {
                return Err(Refusal::Suffix);
            }
            if number(kind_name)
            {
                return Err(Refusal::RawBit);
            }
            if kind_name == b"stop"
            {
                return Err(Refusal::StopKind);
            }
            let Some(row) = PROVIDERS.iter().find(|p| p.service == service)
            else
            {
                return Err(Refusal::NoKinds);
            };
            let Some(kind) = row.kinds.iter().find(|k| k.name.as_bytes() == kind_name)
            else
            {
                return Err(Refusal::UnknownKind);
            };
            let mut rights = 0u16;
            let (mut on_service, mut on_shutdown) = (false, false);
            for piece in pieces
            {
                if piece.is_empty()
                {
                    return Err(Refusal::Suffix);
                }
                if number(piece)
                {
                    return Err(Refusal::RawBit);
                }
                let Some(right) = kind.rights.iter().find(|r| r.name.as_bytes() == piece)
                else
                {
                    return Err(Refusal::UnknownRight);
                };
                if rights & right.right.raw() != 0
                {
                    return Err(Refusal::RepeatedRight);
                }
                rights |= right.right.raw();
                match right.endpoint
                {
                    Endpoint::Service => on_service = true,
                    Endpoint::Shutdown => on_shutdown = true,
                }
            }
            let endpoint = match (on_service, on_shutdown)
            {
                (true, true) => return Err(Refusal::TwoEndpoints),
                (false, true) => Endpoint::Shutdown,
                (_, false) => Endpoint::Service,
            };
            let badge = (u64::from(kind.kind.code()) << 60) | (u64::from(rights) << 48) | 1;
            (badge, grant, endpoint)
        }
    };
    Ok(Entry {
        name_len,
        badge,
        grant,
        endpoint,
    })
}

/// [`provides::entry`] reads `token` as the grammar does: the same name, badge,
/// `GRANT` and endpoint, or the same refusal; an entry naming a kind is never of the
/// stop kind, and its badge has identity 1.
pub(crate) fn entry_holds(service: &str, token: &[u8])
{
    let got = provides::entry(service, token);
    assert_eq!(got, entry_reading(service, token), "an entry misread");
    let Ok(entry) = got
    else
    {
        return;
    };
    assert!(
        entry.badge >> 60 != u64::from(ipc::stop_labels::STOP_AUTHORITY.code()),
        "an entry minted the stop kind"
    );
}

/// The canonical text of a taken kind entry `token` (its name, its kind, its
/// rights in the table's order, then `:grant` when it has it) reads back to
/// the same entry: no two kinds of a provider share a code, and no two rights
/// of a kind a bit or a name. Apart from [`entry_holds`], since it allocates.
fn canonical_holds(service: &str, token: &[u8])
{
    let Ok(entry) = provides::entry(service, token)
    else
    {
        return;
    };
    if entry.badge == 0
    {
        return;
    }
    let kind = PROVIDERS
        .iter()
        .filter(|p| p.service == service)
        .flat_map(|p| p.kinds)
        .find(|k| u64::from(k.kind.code()) == entry.badge >> 60);
    assert!(kind.is_some(), "a badge of a kind the provider lacks");
    let Some(kind) = kind
    else
    {
        return;
    };
    let mut text = token.get(..entry.name_len).unwrap_or_default().to_vec();
    text.push(b':');
    text.extend_from_slice(kind.name.as_bytes());
    let held = ((entry.badge >> IDENTITY_BITS) & 0x0FFF) as u16;
    for right in kind.rights.iter().filter(|r| held & r.right.raw() != 0)
    {
        text.push(b'+');
        text.extend_from_slice(right.name.as_bytes());
    }
    if entry.grant
    {
        text.extend_from_slice(b":grant");
    }
    assert_eq!(
        provides::entry(service, &text),
        Ok(entry),
        "the canonical text of an entry read otherwise"
    );
}

/// The rights of `badge` (bits 48 to 59).
fn rights_of(badge: u64) -> Option<Rights>
{
    Rights::from_raw(((badge >> IDENTITY_BITS) & 0x0FFF) as u16)
}

/// Whether `badge` is a badge a `provides` entry of `service` can mint: none,
/// or one of the provider's kinds with rights of that kind over identity 1.
fn entry_badge(service: &str, badge: u64) -> bool
{
    if badge == 0
    {
        return true;
    }
    let Some(row) = PROVIDERS.iter().find(|p| p.service == service)
    else
    {
        return false;
    };
    badge & ipc::badge::IDENTITY_MASK == 1
        && row.kinds.iter().any(|k| {
            badge >> 60 == u64::from(k.kind.code())
                && rights_of(badge).is_some_and(|held| {
                    k.rights
                        .iter()
                        .fold(Rights::NONE, |all, r| all.union(r.right))
                        .contains(held)
                })
        })
}

/// [`parse`] takes a recipe only as its rules allow: its `provides` names
/// within the name bound and their badges of the forms the grammar mints,
/// `GRANT` only on a badged entry; a stop source's entries all badged and the
/// source restarted; a shutdown actuator's entry one of its own list, of the
/// client kind with the right of pwrmgr's endpoint, which alone serves the
/// shutdown request, and without `GRANT`, and the actuator in the
/// reserve; every `seed` name within the name bound; a `state = yes` recipe's
/// namespace reaching its state directory; and no session creator on the log
/// sink, whose round has no slot for it.
pub(crate) fn recipe_holds(service: &str, text: &str)
{
    let Ok(def) = parse(service, text)
    else
    {
        return;
    };
    definition_holds(service, &def);
}

/// The rules of [`recipe_holds`] on a taken recipe `def` of `service`.
fn definition_holds(service: &str, def: &Definition)
{
    assert_eq!(def.name, service, "a recipe of another name taken");
    for p in &def.provides
    {
        assert!(
            !p.name.is_empty() && p.name.len() <= NAME_MAX && !p.name.contains(':'),
            "a provides name out of its bound"
        );
        assert!(
            entry_badge(service, p.badge),
            "a provides badge no entry mints"
        );
        assert!(!p.grant || p.badge != 0, "GRANT on an unbadged entry");
        let shutdown = service == "sessiond"
            && rights_of(p.badge)
                .is_some_and(|r| r.contains(ipc::sessiond_labels::SHUTDOWN_AUTHORITY));
        assert_eq!(
            p.endpoint == Endpoint::Shutdown,
            shutdown,
            "a name on the wrong endpoint of its provider"
        );
    }
    for name in &def.seed
    {
        assert!(
            !name.is_empty() && name.len() <= NAME_MAX,
            "a seed name out of its bound"
        );
    }
    if def.stop_source.is_some()
    {
        assert!(!def.provides.is_empty(), "a stop source with no name");
        assert!(
            def.provides.iter().all(|p| p.badge != 0),
            "a stop source with an unbadged name"
        );
        assert!(
            !matches!(def.restart, RestartPolicy::Never),
            "a stop source never restarted"
        );
    }
    assert!(
        !def.stop_endpoint || def.stop_source.is_some(),
        "a stop endpoint on a service that is no stop source"
    );
    assert!(
        !(def.log_sink && def.session_creator),
        "a session creator on the log sink"
    );
    if def.state
    {
        assert!(
            state_reached(service, &def.namespace),
            "a state directory its namespace does not reach"
        );
    }
    if let Some(actuator) = &def.shutdown_actuator
    {
        let actuates = |badge: u64, grant: bool| {
            !grant
                && badge >> 60 == u64::from(ipc::badge::Kind::CLIENT.code())
                && service == "pwrmgr"
                && rights_of(badge)
                    .is_some_and(|r| r.contains(ipc::pwrmgr_labels::SHUTDOWN_AUTHORITY))
        };
        assert!(
            actuates(actuator.badge, actuator.grant),
            "a shutdown actuator not named by an entry granting the shutdown right"
        );
        assert!(
            def.provides.iter().any(|p| p.name == actuator.name
                && p.badge == actuator.badge
                && actuates(p.badge, p.grant)),
            "a shutdown actuator outside its provides list"
        );
        assert!(def.reserve, "a shutdown actuator outside the reserve");
    }
}

/// Whether `namespace` reaches the state directory of `service`,
/// `/data/machine/state/<service>` (`services/svcmgr/docs/service-definitions.md`
/// § `state`), read apart from the parser: the universal namespace does; a
/// subtree does when its path, without trailing `/`, is the directory or
/// a whole-component prefix of it; no namespace does not.
fn state_reached(service: &str, namespace: &NamespaceShape) -> bool
{
    let dir = format!("/data/machine/state/{service}");
    match namespace
    {
        NamespaceShape::None => false,
        NamespaceShape::Universal => true,
        NamespaceShape::Subtree { path, .. } =>
        {
            let path = path.trim_end_matches('/');
            dir == path || dir.starts_with(&format!("{path}/"))
        }
    }
}

/// The rights the `grants` value `value` of a class file of class `class`
/// names, by the grammar of `services/svcmgr/docs/service-definitions.md`
/// § Device class files, read apart from `class::parse_grants`: `client`,
/// then rights of the class's row of `class::CLASSES` by name after a `+`,
/// none repeated, with no whitespace.
fn grants_reading(class: &str, value: &[u8]) -> Result<Rights, GrantsRefusal>
{
    for &byte in value
    {
        grants_byte_reading(byte)?;
    }
    let mut pieces = value.split(|&b| b == b'+');
    grants_kind_reading(pieces.next().unwrap_or_default())?;
    let mut held = 0u16;
    for piece in pieces
    {
        held = grants_step_reading(class, held, piece)?;
    }
    Rights::from_raw(held).ok_or(GrantsRefusal::Form)
}

/// What the byte `byte` of a `grants` value reads as, read apart from
/// `class::grants_byte`: the refusal of an ASCII whitespace byte: a space, a
/// tab, a line feed, a form feed or a carriage return.
fn grants_byte_reading(byte: u8) -> Result<(), GrantsRefusal>
{
    match byte
    {
        b' ' | b'\t' | b'\n' | 0x0c | b'\r' => Err(GrantsRefusal::Form),
        _ => Ok(()),
    }
}

/// What the first piece `piece` of a `grants` value reads as, read apart from
/// `class::grants_kind`: `client`, or the refusal of an empty piece, a number
/// or another name, in that order.
fn grants_kind_reading(piece: &[u8]) -> Result<(), GrantsRefusal>
{
    if piece.is_empty()
    {
        return Err(GrantsRefusal::Form);
    }
    if number(piece)
    {
        return Err(GrantsRefusal::RawBit);
    }
    if piece != b"client"
    {
        return Err(GrantsRefusal::Kind);
    }
    Ok(())
}

/// The rights, as bits, that a later piece `piece` of a `grants` value of a
/// class file of class `class` adds to the rights `held` before it, read
/// apart from `class::grants_step`: a right of the class's row of
/// `class::CLASSES` by name, or the refusal of an empty piece, a number, a
/// name the row does not hold or a right already held, in that order.
fn grants_step_reading(class: &str, held: u16, piece: &[u8]) -> Result<u16, GrantsRefusal>
{
    if piece.is_empty()
    {
        return Err(GrantsRefusal::Form);
    }
    if number(piece)
    {
        return Err(GrantsRefusal::RawBit);
    }
    let row = class::CLASSES.iter().find(|c| c.class == class);
    let Some(right) = row.and_then(|c| c.rights.iter().find(|r| r.name.as_bytes() == piece))
    else
    {
        return Err(GrantsRefusal::UnknownRight);
    };
    if held & right.right.raw() != 0
    {
        return Err(GrantsRefusal::RepeatedRight);
    }
    Ok(held | right.right.raw())
}

/// `class::grants_byte` reads the byte `byte` of a `grants` value as
/// [`grants_byte_reading`] does.
pub(crate) fn grants_byte_holds(byte: u8)
{
    assert_eq!(
        class::grants_byte(byte),
        grants_byte_reading(byte),
        "a grants byte misread"
    );
}

/// `class::grants_kind` reads the first piece `piece` of a `grants` value as
/// [`grants_kind_reading`] does.
pub(crate) fn grants_kind_holds(piece: &[u8])
{
    assert_eq!(
        class::grants_kind(piece),
        grants_kind_reading(piece),
        "a grants kind misread"
    );
}

/// `class::grants_step` adds the right a later piece `piece` of a `grants`
/// value of a class file of class `class` names to the rights `held` as
/// [`grants_step_reading`] does: the same rights or the same refusal; and
/// the rights it gives are within those devmgr mints a class with
/// (`ipc::devmgr_labels::CLASS_RIGHTS`) when `held` is.
pub(crate) fn grants_step_holds(class: &str, held: Rights, piece: &[u8])
{
    let got = class::grants_step(class::class_rights(class), held, piece);
    assert_eq!(
        got.map(Rights::raw),
        grants_step_reading(class, held.raw(), piece),
        "a grants right misread"
    );
    if let Ok(rights) = got
        && ipc::devmgr_labels::CLASS_RIGHTS.contains(held)
    {
        assert!(
            ipc::devmgr_labels::CLASS_RIGHTS.contains(rights),
            "a grant outside the class rights"
        );
    }
}

/// `class::parse_grants` reads the `grants` value `value` of a class file
/// of class `class` as [`grants_reading`] does: the same rights or the same
/// refusal; and the rights it takes are within those devmgr mints a class with
/// (`ipc::devmgr_labels::CLASS_RIGHTS`). Each byte of the value is read as
/// [`grants_byte_holds`] states, and each piece it is split into at `+` as
/// [`grants_kind_holds`] and [`grants_step_holds`] state, the checks the Kani
/// proofs make of every byte and every short piece.
pub(crate) fn grants_holds(class: &str, value: &[u8])
{
    let got = class::parse_grants(class::class_rights(class), value);
    assert_eq!(got, grants_reading(class, value), "a grants value misread");
    if let Ok(rights) = got
    {
        assert!(
            ipc::devmgr_labels::CLASS_RIGHTS.contains(rights),
            "a grant outside the class rights"
        );
    }
    for &byte in value
    {
        grants_byte_holds(byte);
    }
    let mut pieces = value.split(|&b| b == b'+');
    let kind = pieces.next().unwrap_or_default();
    grants_kind_holds(kind);
    let mut held = Rights::NONE;
    for piece in pieces
    {
        grants_step_holds(class, held, piece);
        match class::grants_step(class::class_rights(class), held, piece)
        {
            Ok(more) => held = more,
            Err(_) => break,
        }
    }
}

/// [`parse_class`] takes a class file only with a valid class name and a
/// `grants` value its class's rights admit, its stem the one given.
pub(crate) fn class_file_holds(stem: &str, text: &str)
{
    let parsed = parse_class(stem, text);
    assert!(
        !matches!(parsed, Err(ParseError::OutOfMemory)),
        "a class file ran out of memory"
    );
    if let Ok(def) = parsed
    {
        assert_eq!(def.stem, stem, "a class file of another stem");
        assert!(valid_class_name(&def.name), "an invalid class name taken");
        let row = class::CLASSES
            .iter()
            .find(|c| c.class == def.name)
            .map_or(Rights::NONE, |c| {
                c.rights
                    .iter()
                    .fold(Rights::NONE, |all, r| all.union(r.right))
            });
        assert!(
            row.contains(def.rights),
            "a grant outside its class's rights taken"
        );
    }
}

#[cfg(test)]
mod tests
{
    use std::path::{Path, PathBuf};

    use super::*;

    /// The tree's root, from this crate's directory.
    fn tree() -> PathBuf
    {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    /// The checked-in fuzz inputs of the kinds given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/svcmgr-defs");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(dir) = std::fs::read_dir(root.join(kind))
            else
            {
                continue;
            };
            for entry in dir
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    #[test]
    fn every_checked_in_fuzz_input_holds_the_parsers_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for bytes in &inputs
        {
            svcmgr_defs_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a taken recipe naming a kind,
    // sessiond's with its stop endpoint and session creator (a seed that lost
    // its selector byte is another service's), or a taken class file, so the
    // fuzz target starts from refusals alone.
    #[test]
    fn the_seeds_reach_a_kind_entry_and_a_class_file()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let taken = |bytes: &Vec<u8>| -> Option<(Definition, &str)> {
            let (selector, rest) = bytes.split_first()?;
            let service = SERVICES.get(usize::from(*selector) % SERVICES.len())?;
            Some((
                parse(service, core::str::from_utf8(rest).ok()?).ok()?,
                service,
            ))
        };
        assert!(
            seeds.iter().filter_map(taken).any(|(def, service)| {
                def.provides
                    .iter()
                    .any(|p| p.badge != 0 && provides::provider(service).is_some())
            }),
            "no seed is a taken recipe naming a kind"
        );
        assert!(
            seeds.iter().filter_map(taken).any(|(def, service)| {
                *service == *"sessiond"
                    && def.stop_endpoint
                    && def.session_creator
                    && def.reserve
                    && def.shutdown_endpoint()
                    && def.provides.iter().any(|p| p.grant)
            }),
            "no seed is a taken recipe of sessiond"
        );
        assert!(
            seeds.iter().any(|bytes| {
                bytes
                    .split_first()
                    .and_then(|(_, rest)| core::str::from_utf8(rest).ok())
                    .is_some_and(|text| parse_class("serial", text).is_ok())
            }),
            "no seed is a taken class file"
        );
    }

    /// Every shipped recipe: its path from the tree's root and its text.
    fn shipped_recipes() -> Vec<(String, String)>
    {
        let mut recipes = Vec::new();
        for dir in ["services", "tests", "tests/usertest", "debug"]
        {
            let at = tree().join("rootfs/system/config/svcmgr").join(dir);
            for entry in std::fs::read_dir(&at).unwrap()
            {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|e| e == "svc")
                {
                    let stem = path.file_stem().unwrap().to_str().unwrap().to_owned();
                    recipes.push((
                        format!("{dir}/{stem}"),
                        std::fs::read_to_string(&path).unwrap(),
                    ));
                }
            }
        }
        recipes.sort();
        recipes
    }

    // Defect caught: a shipped recipe the parser refuses, or one it takes
    // against its rules (an entry naming a kind its provider does not define
    // fails here).
    #[test]
    fn every_shipped_recipe_is_taken_by_its_rules()
    {
        let recipes = shipped_recipes();
        assert!(recipes.len() > 20, "the shipped recipes were not found");
        for (path, text) in &recipes
        {
            let service = path.rsplit('/').next().unwrap();
            let def = parse(service, text).unwrap_or_else(|e| panic!("{path}: {e:?}"));
            definition_holds(service, &def);
        }
    }

    // Defect caught: a session minter seeded by a recipe other than
    // sessiond's three, so a service that is not the session supervisor
    // holds a minting capability, or one svctest's resets would end
    // sessiond's sessions through; a test minter seeded by any recipe but
    // svctest's, so a default image's service could end or reset sessions
    // beside sessiond's; or one of those recipes missing its minter.
    #[test]
    fn the_session_minters_are_seeded_only_by_sessiond_and_svctest()
    {
        use ipc::published_names::{
            LOGD_SESSIONS, LOGD_SESSIONS_TEST, VFSD_SESSIONS, VFSD_SESSIONS_TEST,
        };
        let recipes: Vec<(String, Vec<String>)> = shipped_recipes()
            .into_iter()
            .map(|(path, text)| {
                let service = path.rsplit('/').next().unwrap().to_owned();
                let def = parse(&service, &text).unwrap();
                (
                    path,
                    def.seed.iter().map(|s| s.as_str().to_owned()).collect(),
                )
            })
            .collect();
        let seeding = |minter: &[u8]| -> Vec<&str> {
            recipes
                .iter()
                .filter(|(_, seeds)| seeds.iter().any(|s| s.as_bytes() == minter))
                .map(|(path, _)| path.as_str())
                .collect()
        };
        assert_eq!(
            seeding(VFSD_SESSIONS),
            [
                "services/sessiond",
                "tests/sessiond",
                "tests/usertest/sessiond"
            ]
        );
        assert_eq!(seeding(VFSD_SESSIONS_TEST), ["tests/svctest"]);
        assert_eq!(
            seeding(LOGD_SESSIONS),
            [
                "services/sessiond",
                "tests/sessiond",
                "tests/usertest/sessiond"
            ]
        );
        assert_eq!(seeding(LOGD_SESSIONS_TEST), ["tests/svctest"]);
    }
}
