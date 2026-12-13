// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/property.rs

//! The contract of svcmgr's parsers of its configuration files as one
//! property over any input, [`svcmgr_defs_holds`], which the fuzz target
//! `svcmgr-defs` (`xtask/fuzz/targets`) drives, the replay test of the
//! checked-in inputs under `fuzz/svcmgr-defs/` runs on every
//! `cargo xtask test`, and the `proofs` module of this crate checks on every
//! input up to its bounds (docs/testing.md § Fuzzing, § Bounded verification).
//!
//! The parsers read files of the root filesystem's configuration role: a
//! `.svc` recipe ([`parse`]), with each `provides` entry ([`provides::entry`])
//! and its badge, and a device class file ([`parse_class`]), with its `verbs`
//! value (`class::parse_verbs`). Each check states the contract from the
//! module's documentation and `services/svcmgr/docs/service-definitions.md`,
//! by its own reading of the bytes, never through the code it checks.

use ipc::badge::{IDENTITY_BITS, Rights};
use ipc::svcmgr_labels::NAME_MAX;

use crate::class::{self, parse_class, valid_class_name};
use crate::parse::{ParseError, parse};
use crate::provides::{self, AUTH_BADGE, DENY_BADGE, Entry, PROVIDERS, Refusal};
use crate::{Definition, NamespaceShape, RestartPolicy};

/// The services an input is read as the recipe of: each provider whose
/// recipe may name kinds, and one whose may not.
const SERVICES: [&str; 3] = ["stopsrc", "sessiond", "x"];

/// Check the parsers' contract on `input`: its first byte picks the service
/// whose recipe the rest is read as ([`SERVICES`]), and the rest is read as a
/// recipe, as a class file, each of its whitespace-separated tokens as a
/// `provides` entry, and each of its lines as a `verbs` value.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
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
    }
    let Ok(text) = core::str::from_utf8(rest)
    else
    {
        return;
    };
    for line in text.split('\n')
    {
        verbs_holds(line);
    }
    recipe_holds(service, text);
    class_file_holds("serial", text);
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
    let (badge, grant) = match suffix
    {
        None => (0, false),
        Some(b"auth") => (AUTH_BADGE, false),
        Some(b"grant") => (AUTH_BADGE, true),
        Some(b"deny") => (DENY_BADGE, false),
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
            }
            let badge = (u64::from(kind.kind.code()) << 60) | (u64::from(rights) << 48) | 1;
            (badge, grant)
        }
    };
    Ok(Entry {
        name_len,
        badge,
        grant,
    })
}

/// [`provides::entry`] reads `token` as the grammar does: the same name, badge
/// and `GRANT`, or the same refusal; an entry naming a kind is never of the
/// stop kind, and its badge has identity 1; and the canonical text of a kind
/// entry (its kind, then its rights in the table's order) reads back to the
/// same badge.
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

/// The rights of `badge` (bits 48 to 59).
fn rights_of(badge: u64) -> Option<Rights>
{
    Rights::from_raw(((badge >> IDENTITY_BITS) & 0x0FFF) as u16)
}

/// Whether `badge` is a badge a `provides` entry of `service` can mint: none,
/// `:auth`'s, `:deny`'s, or one of the provider's kinds with rights of that
/// kind over identity 1.
fn entry_badge(service: &str, badge: u64) -> bool
{
    if badge == 0 || badge == AUTH_BADGE || badge == DENY_BADGE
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
/// source restarted; a shutdown actuator's entry an `:auth` entry of its own
/// list, without `GRANT`; every `seed` name within the name bound; and a
/// `state = yes` recipe's namespace reaching its state directory.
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
    if def.state
    {
        assert!(
            state_reached(service, &def.namespace),
            "a state directory its namespace does not reach"
        );
    }
    if let Some(actuator) = &def.shutdown_actuator
    {
        assert!(
            actuator.badge == AUTH_BADGE && !actuator.grant,
            "a shutdown actuator not named by an :auth entry"
        );
        assert!(
            def.provides
                .iter()
                .any(|p| p.name == actuator.name && p.badge == AUTH_BADGE && !p.grant),
            "a shutdown actuator outside its provides list"
        );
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

/// The verb mask `value` names, read apart from `class::parse_verbs`: bit
/// positions of `ipc::VERB_BIT_MASK` (58 to 63), separated by whitespace, at
/// least one, none repeated.
fn verbs_reading(value: &str) -> Option<u64>
{
    let mut mask = 0u64;
    for token in value.split_whitespace()
    {
        mask = verb_reading(mask, token)?;
    }
    (mask != 0).then_some(mask)
}

/// `mask` with the bit `token` names added, read apart from
/// `class::add_verb`: `None` when `token` is no bit position of
/// `ipc::VERB_BIT_MASK` (58 to 63) or names a bit `mask` already holds.
fn verb_reading(mask: u64, token: &str) -> Option<u64>
{
    let bit: u32 = token.parse().ok()?;
    if !(58..=63).contains(&bit) || mask & (1 << bit) != 0
    {
        return None;
    }
    Some(mask | (1 << bit))
}

/// `class::parse_verbs` takes `value` exactly when [`verbs_reading`] does, as
/// the same mask, a subset of `ipc::VERB_BIT_MASK`; and each of its steps
/// holds as [`verb_step_holds`] and [`verbs_end_holds`] state, the two checks
/// the proofs of `class` make.
pub(crate) fn verbs_holds(value: &str)
{
    let got = class::parse_verbs(1, value).ok();
    assert_eq!(got, verbs_reading(value), "a verbs value misread");
    if let Some(mask) = got
    {
        assert_eq!(mask & !ipc::VERB_BIT_MASK, 0, "a verb outside the mask");
    }
    let mut mask = 0u64;
    for token in value.split_whitespace()
    {
        verb_step_holds(mask, token);
        let Ok(next) = class::add_verb(mask, token)
        else
        {
            return;
        };
        mask = next;
    }
    verbs_end_holds(mask);
}

/// `class::add_verb` takes `mask`, a subset of `ipc::VERB_BIT_MASK`, and
/// `token` to the mask [`verb_reading`] gives, again a subset of the mask,
/// and refuses `token` exactly when the reading does.
pub(crate) fn verb_step_holds(mask: u64, token: &str)
{
    let got = class::add_verb(mask, token).ok();
    assert_eq!(got, verb_reading(mask, token), "a verbs token misread");
    if let Some(next) = got
    {
        assert_eq!(next & !ipc::VERB_BIT_MASK, 0, "a verb outside the mask");
    }
}

/// `class::verbs_mask` takes the mask the steps built exactly when it names
/// a bit, as that mask.
pub(crate) fn verbs_end_holds(mask: u64)
{
    assert_eq!(
        class::verbs_mask(mask).ok(),
        (mask != 0).then_some(mask),
        "a verbs mask misread"
    );
}

/// [`parse_class`] takes a class file only with a valid class name and a
/// `verbs` mask of at least one verb bit, its stem the one given.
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
        assert!(
            def.verbs != 0 && def.verbs & !ipc::VERB_BIT_MASK == 0,
            "a verbs mask out of the mask taken"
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
    // or a taken class file, so the fuzz target starts from refusals alone.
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
        for dir in ["services", "tests", "debug"]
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
    // sessiond's two and svctest's, so a service that is not the session
    // supervisor holds a minting capability; or one of those three missing it.
    #[test]
    fn the_session_minters_are_seeded_only_by_sessiond_and_svctest()
    {
        let minters = [
            ipc::published_names::VFSD_SESSIONS,
            ipc::published_names::LOGD_SESSIONS,
        ];
        let mut seeding = Vec::new();
        for (path, text) in shipped_recipes()
        {
            let service = path.rsplit('/').next().unwrap().to_owned();
            let def = parse(&service, &text).unwrap();
            let held: Vec<bool> = minters
                .iter()
                .map(|m| def.seed.iter().any(|s| s.as_bytes() == *m))
                .collect();
            if held.iter().any(|&h| h)
            {
                assert!(held.iter().all(|&h| h), "{path} seeds one minter alone");
                seeding.push(path);
            }
        }
        assert_eq!(
            seeding,
            ["services/sessiond", "tests/sessiond", "tests/svctest"]
        );
    }
}
