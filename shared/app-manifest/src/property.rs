// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/property.rs

//! The decoder's contract as one property over any input,
//! [`manifest_holds`], which the fuzz target `app-manifest`
//! (`xtask/fuzz/targets`) drives, the replay test of the checked-in inputs
//! under `fuzz/app-manifest/` runs on every `cargo xtask test`, and the
//! `proofs` module checks, piece by piece, on every input up to its bounds
//! (docs/testing.md § Fuzzing, § Bounded verification).
//!
//! Each check states the contract of the crate's README by its own reading:
//! a table of the keys, a list of the forbidden keys, and a token's form read
//! from its text, never through the code it checks. svc-grammar's reading of
//! a line, and objsig's name forms and order, are their crates' contracts,
//! which their own tests and proofs check; the property takes them as given.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use objsig::app::ident::{self, key_cmp};
use objsig::app::{self as sealed, Callers, ContentsSpec, Presents, Seal, SealSpec};

use crate::decode::{Decoder, Open};
use crate::field::{Field, Forbidden};
use crate::forms::{self, Refusal};
use crate::{Disagreement, ENTRIES_MAX, Error, ErrorKind, MANIFEST_MAX, Manifest, agree};

/// A key of the grammar: its text, whether the app states it (before the
/// first entry), whether its value is a list, whether its tokens may hold a
/// `/`.
struct Key
{
    text: &'static str,
    app: bool,
    list: bool,
    slash: bool,
}

/// The grammar's keys, as the README states them.
const KEYS: [Key; 13] = [
    Key {
        text: "entry",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "groups",
        app: true,
        list: true,
        slash: false,
    },
    Key {
        text: "provides-compat",
        app: true,
        list: true,
        slash: true,
    },
    Key {
        text: "exec",
        app: false,
        list: false,
        slash: true,
    },
    Key {
        text: "presents",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "callers",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "hidden",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "interpreter",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "storage",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "settings",
        app: false,
        list: false,
        slash: false,
    },
    Key {
        text: "asks",
        app: false,
        list: true,
        slash: false,
    },
    Key {
        text: "views",
        app: false,
        list: true,
        slash: false,
    },
    Key {
        text: "compat",
        app: false,
        list: true,
        slash: false,
    },
];

/// The keys a manifest never carries, as the README lists them, in lower
/// case with `-` between words.
const NEVER: [(&str, Forbidden); 24] = [
    ("account", Forbidden::Account),
    ("cache", Forbidden::StoragePath),
    ("ceiling", Forbidden::Grant),
    ("class", Forbidden::DeviceClass),
    ("cwd", Forbidden::StoragePath),
    ("device", Forbidden::DeviceClass),
    ("devices", Forbidden::DeviceClass),
    ("grant", Forbidden::Grant),
    ("grants", Forbidden::Grant),
    ("mount", Forbidden::StoragePath),
    ("namespace", Forbidden::StoragePath),
    ("nice", Forbidden::Priority),
    ("oom-rank", Forbidden::OomRank),
    ("oom-stop", Forbidden::OomRank),
    ("owner", Forbidden::Account),
    ("path", Forbidden::StoragePath),
    ("priority", Forbidden::Priority),
    ("rank", Forbidden::OomRank),
    ("sched-max", Forbidden::Priority),
    ("seed", Forbidden::Grant),
    ("state", Forbidden::StoragePath),
    ("stop-source", Forbidden::OomRank),
    ("uid", Forbidden::Account),
    ("user", Forbidden::Account),
];

/// The asks of one word.
const WORDS: [&str; 9] = [
    "commands",
    "designated",
    "files",
    "home",
    "namespace",
    "namespace:read",
    "pty",
    "runtime",
    "temp",
];

/// The index of `asks` in [`KEYS`].
const ASKS_KEY: usize = 10;

/// The index of `views` in [`KEYS`].
#[cfg(any(test, kani))]
const VIEWS_KEY: usize = 11;

/// The index of `groups` in [`KEYS`].
#[cfg(any(test, kani))]
const GROUPS_KEY: usize = 1;

/// The key `key` names, by its index in [`KEYS`].
fn key_of(key: &[u8]) -> Option<usize>
{
    KEYS.iter().position(|known| known.text.as_bytes() == key)
}

/// What `key` would carry, when it is a key a manifest never carries.
fn never(key: &[u8]) -> Option<Forbidden>
{
    let mut lowered = [0u8; 16];
    if key.len() > lowered.len()
    {
        return None;
    }
    for (slot, &byte) in lowered.iter_mut().zip(key)
    {
        *slot = match byte
        {
            b'_' => b'-',
            b'A'..=b'Z' => byte | 0x20,
            other => other,
        };
    }
    let lowered = lowered.get(..key.len()).unwrap_or_default();
    NEVER
        .iter()
        .find(|(text, _)| text.as_bytes() == lowered)
        .map(|&(_, forbidden)| forbidden)
}

/// The field of the key at `index` of [`KEYS`].
fn field_at(index: usize) -> Field
{
    Field::ALL.get(index).copied().unwrap_or(Field::Entry)
}

/// Whether `name` is a named capability's, read from its components.
fn capability(name: &[u8]) -> bool
{
    if name.len() > 64
    {
        return false;
    }
    let mut components = 0usize;
    let mut length = 0usize;
    for &byte in name
    {
        if byte == b'.'
        {
            if length == 0
            {
                return false;
            }
            components = components.saturating_add(1);
            length = 0;
        }
        else if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        {
            length = length.saturating_add(1);
        }
        else
        {
            return false;
        }
    }
    length > 0 && components >= 1
}

/// The refusal of `token` as one token of the key at `index`, if any.
fn token_refusal(index: usize, token: &[u8]) -> Option<Refusal>
{
    let key = KEYS.get(index)?;
    if token.starts_with(b"/") || (!key.slash && token.contains(&b'/'))
    {
        return Some(Refusal::Forbidden(Forbidden::StoragePath));
    }
    let one_of = |words: &[&str]| words.iter().any(|word| word.as_bytes() == token);
    let formed = match key.text
    {
        "entry" => ident::is_entry_name(token),
        "exec" => ident::is_path(token),
        "presents" => one_of(&["terminal", "display", "none"]),
        "callers" => one_of(&["leader", "any"]),
        "groups" | "views" => ident::is_identifier(token),
        "provides-compat" =>
        {
            let name = token
                .strip_prefix(b"share/".as_slice())
                .or_else(|| token.strip_prefix(b"etc/".as_slice()));
            name.is_some_and(|name| !name.contains(&b'/') && ident::is_path(name))
        }
        "compat" => token == b"tmp",
        "asks" =>
        {
            if token.ends_with(b":grant")
            {
                return Some(Refusal::Forbidden(Forbidden::Grant));
            }
            if token.starts_with(b"devmgr.")
            {
                return Some(Refusal::Forbidden(Forbidden::DeviceClass));
            }
            one_of(&WORDS)
                || token
                    .strip_prefix(b"volume:".as_slice())
                    .or_else(|| token.strip_prefix(b"space:".as_slice()))
                    .map_or_else(|| capability(token), ident::is_entry_name)
        }
        _ => one_of(&["yes", "no"]),
    };
    (!formed).then_some(Refusal::Form)
}

/// The tokens of a list: the runs of bytes between spaces and tabs.
fn tokens(value: &[u8]) -> impl Iterator<Item = &[u8]>
{
    value
        .split(|&byte| byte == b' ' || byte == b'\t')
        .filter(|token| !token.is_empty())
}

/// The refusal of `value` as the value of the key at `index`, if any.
fn value_refusal(index: usize, value: &[u8]) -> Option<Refusal>
{
    let key = KEYS.get(index)?;
    if !key.list
    {
        return token_refusal(index, value);
    }
    let mut count = 0usize;
    let mut previous: Option<&[u8]> = None;
    for token in tokens(value)
    {
        if let Some(refusal) = walk_refusal(index, previous, count, token)
        {
            return Some(refusal);
        }
        count = count.saturating_add(1);
        previous = Some(token);
    }
    (count == 0).then_some(Refusal::Form)
}

/// The refusal of `token` as a token of the list of the key at `index`,
/// after `previous` and `count` tokens in all, if any.
fn walk_refusal(
    index: usize,
    previous: Option<&[u8]>,
    count: usize,
    token: &[u8],
) -> Option<Refusal>
{
    if let Some(refusal) = token_refusal(index, token)
    {
        return Some(refusal);
    }
    if previous.is_some_and(|before| key_cmp(before, token) != Ordering::Less)
    {
        return Some(Refusal::Order);
    }
    let groups = KEYS.get(index).is_some_and(|key| key.text == "groups");
    (groups && count.saturating_add(1) > 255).then_some(Refusal::TooMany)
}

/// The error kind of a refusal of a value of the key at `index`.
fn kind_of(index: usize, refusal: Refusal) -> ErrorKind
{
    let field = field_at(index);
    match refusal
    {
        Refusal::Forbidden(forbidden) => ErrorKind::Forbidden(forbidden),
        Refusal::Form => ErrorKind::Value(field),
        Refusal::Order => ErrorKind::Order(field),
        Refusal::TooMany => ErrorKind::TooMany(field),
    }
}

/// An entry as the property reads it: its line, its name, and its lines
/// (the index of the key in [`KEYS`], the value).
struct Read<'a>
{
    line: usize,
    name: &'a [u8],
    lines: Vec<(usize, &'a [u8])>,
}

impl<'a> Read<'a>
{
    /// The value the entry states for the key `text`.
    fn value(&self, text: &str) -> Option<&'a [u8]>
    {
        let index = KEYS.iter().position(|key| key.text == text)?;
        self.lines
            .iter()
            .find(|(at, _)| *at == index)
            .map(|&(_, value)| value)
    }

    /// The `Missing` of the entry, at its line.
    fn missing(&self) -> Result<(), Error>
    {
        for text in ["exec", "presents"]
        {
            if self.value(text).is_none()
            {
                let index = KEYS.iter().position(|key| key.text == text).unwrap_or(0);
                return Err(Error {
                    line: self.line,
                    kind: ErrorKind::Missing(field_at(index)),
                });
            }
        }
        Ok(())
    }
}

/// A manifest as the property reads it: the app's lines and the entries.
struct Reading<'a>
{
    app: Vec<(usize, &'a [u8])>,
    entries: Vec<Read<'a>>,
}

/// The property's reading of `input`: what it states, or the error of the
/// first rule it breaks.
fn read(input: &[u8]) -> Result<Reading<'_>, Error>
{
    if input.len() > MANIFEST_MAX
    {
        return Err(Error {
            line: 0,
            kind: ErrorKind::TooLong,
        });
    }
    if let Some(at) = input.iter().position(|&byte| {
        !(byte == b'\t' || byte == b'\n' || byte == b'\r' || (b' '..=b'~').contains(&byte))
    })
    {
        // The lines before the byte, its own among them, are the pieces of
        // what precedes it between line feeds.
        let line = input
            .get(..at)
            .unwrap_or_default()
            .split(|&byte| byte == b'\n')
            .count();
        return Err(Error {
            line,
            kind: ErrorKind::NotAscii,
        });
    }
    let text = core::str::from_utf8(input).unwrap_or_default();
    let mut reading = Reading {
        app: Vec::new(),
        entries: Vec::new(),
    };
    for pair in svc_grammar::entries(text)
    {
        let pair = pair.map_err(|svc_grammar::MissingEquals(line)| Error {
            line,
            kind: ErrorKind::MissingEquals,
        })?;
        reading.line(pair.line, pair.key.as_bytes(), pair.value.as_bytes())?;
    }
    if let Some(last) = reading.entries.last()
    {
        last.missing()?;
    }
    Ok(reading)
}

impl<'a> Reading<'a>
{
    /// Read the line `line`, `key = value`.
    fn line(&mut self, line: usize, key: &'a [u8], value: &'a [u8]) -> Result<(), Error>
    {
        let at = |kind| Error { line, kind };
        let Some(index) = key_of(key)
        else
        {
            return Err(at(
                never(key).map_or(ErrorKind::UnknownKey, ErrorKind::Forbidden)
            ));
        };
        let refused = |refusal| at(kind_of(index, refusal));
        let field = field_at(index);
        let Some(known) = KEYS.get(index)
        else
        {
            return Err(at(ErrorKind::UnknownKey));
        };
        if known.text == "entry"
        {
            if let Some(open) = self.entries.last()
            {
                open.missing()?;
            }
            if let Some(refusal) = value_refusal(index, value)
            {
                return Err(refused(refusal));
            }
            if self
                .entries
                .last()
                .is_some_and(|last| key_cmp(last.name, value) != Ordering::Less)
            {
                return Err(at(ErrorKind::Order(field)));
            }
            if self.entries.len() == 255
            {
                return Err(at(ErrorKind::TooMany(field)));
            }
            self.entries.push(Read {
                line,
                name: value,
                lines: Vec::new(),
            });
            return Ok(());
        }
        let lines = if known.app
        {
            if !self.entries.is_empty()
            {
                return Err(at(ErrorKind::Placement(field)));
            }
            &mut self.app
        }
        else
        {
            let Some(open) = self.entries.last_mut()
            else
            {
                return Err(at(ErrorKind::Placement(field)));
            };
            &mut open.lines
        };
        if lines.iter().any(|&(seen, _)| seen == index)
        {
            return Err(at(ErrorKind::DuplicateKey(field)));
        }
        if let Some(refusal) = value_refusal(index, value)
        {
            return Err(refused(refusal));
        }
        lines.push((index, value));
        Ok(())
    }
}

/// Check the decoder's contract on `input`: it takes `input` exactly when
/// the property's reading does, refusing with the same line and kind
/// otherwise; each of its steps, and each line's value read as each field's,
/// is read as [`step_holds`] and [`value_holds`] state; a taken manifest's
/// accessors give what it states, with each field's default; none of its
/// lines carries a key or a token a manifest never carries; and it agrees
/// with a seal encoded from it and with no seal that differs from it in the
/// groups, in an entry more or less, or in one compared field.
///
/// # Panics
///
/// When the decoder or the agreement check breaks its contract on `input`:
/// a defect of the crate.
pub fn manifest_holds(input: &[u8])
{
    let decoded = Manifest::decode(input);
    let reading = read(input);
    assert_eq!(
        decoded.as_ref().err(),
        reading.as_ref().err(),
        "a manifest read otherwise than its rules say"
    );
    if let (Ok(manifest), Ok(reading)) = (decoded, reading)
    {
        taken_holds(input, &manifest, &reading);
        agreement_holds(&manifest);
    }
    steps_hold(input);
}

/// Run [`step_holds`] on each step of a decoder over the lines of `input`,
/// up to the first it refuses, and [`value_holds`] on each line's value
/// read as each field's.
fn steps_hold(input: &[u8])
{
    let Ok(text) = core::str::from_utf8(input)
    else
    {
        return;
    };
    let mut decoder = Decoder::new();
    for pair in svc_grammar::entries(text)
    {
        let Ok(pair) = pair
        else
        {
            return;
        };
        let (key, value) = (pair.key.as_bytes(), pair.value.as_bytes());
        for field in Field::ALL
        {
            value_holds(field, value);
            for token in tokens(value)
            {
                token_holds(field, token);
            }
        }
        for token in tokens(value)
        {
            ask_holds(token);
        }
        step_holds(decoder, pair.line, key, value);
        if decoder.step(pair.line, key, value).is_err()
        {
            return;
        }
    }
}

/// The tokens of `value` equal `got`.
fn same_tokens(got: crate::Tokens<'_>, value: Option<&[u8]>) -> bool
{
    got.iter().eq(tokens(value.unwrap_or_default()))
}

/// Check a taken manifest's accessors against the property's reading.
fn taken_holds(input: &[u8], manifest: &Manifest<'_>, reading: &Reading<'_>)
{
    let app = |text: &str| {
        let index = KEYS.iter().position(|key| key.text == text)?;
        reading
            .app
            .iter()
            .find(|(at, _)| *at == index)
            .map(|&(_, value)| value)
    };
    assert!(
        same_tokens(manifest.groups(), app("groups")),
        "groups read wrong"
    );
    assert!(
        same_tokens(manifest.provides_compat(), app("provides-compat")),
        "provides-compat read wrong"
    );
    assert_eq!(
        manifest.entry_count(),
        reading.entries.len(),
        "entries counted wrong"
    );
    assert_eq!(
        manifest.entries().count(),
        reading.entries.len(),
        "the walk of the entries counted wrong"
    );
    for (got, want) in manifest.entries().zip(&reading.entries)
    {
        assert_eq!(
            manifest.entry(want.name),
            Some(got),
            "an entry not found by name"
        );
        entry_holds(&got, want);
    }
    assert!(
        manifest.entry(b"").is_none(),
        "an entry found by an empty name"
    );
    for line in core::str::from_utf8(input).unwrap_or_default().lines()
    {
        let Some(Ok(pair)) = svc_grammar::entries(line).next()
        else
        {
            continue;
        };
        assert!(
            never(pair.key.as_bytes()).is_none(),
            "a forbidden key taken"
        );
        for token in tokens(pair.value.as_bytes())
        {
            assert!(!token.starts_with(b"/"), "an absolute path taken");
            assert!(!token.ends_with(b":grant"), "a grant taken");
        }
    }
}

/// Check one decoded entry against the property's reading of it.
fn entry_holds(got: &crate::Entry<'_>, want: &Read<'_>)
{
    let flag = |text: &str| want.value(text) == Some(b"yes".as_slice());
    assert_eq!(got.name, want.name, "an entry's name read wrong");
    assert_eq!(Some(got.exec), want.value("exec"), "exec read wrong");
    let presents = match want.value("presents")
    {
        Some(b"terminal") => Presents::Terminal,
        Some(b"display") => Presents::Display,
        _ => Presents::None,
    };
    assert_eq!(got.presents, presents, "presents read wrong");
    let callers = if want.value("callers") == Some(b"any".as_slice())
    {
        Callers::Any
    }
    else
    {
        Callers::Leader
    };
    assert_eq!(got.callers, callers, "callers read wrong");
    assert_eq!(got.hidden, flag("hidden"), "hidden read wrong");
    assert_eq!(
        got.interpreter,
        flag("interpreter"),
        "interpreter read wrong"
    );
    assert_eq!(got.declares.storage, flag("storage"), "storage read wrong");
    assert_eq!(
        got.declares.settings,
        flag("settings"),
        "settings read wrong"
    );
    assert!(
        same_tokens(got.ask_tokens(), want.value("asks")),
        "asks read wrong"
    );
    assert_eq!(
        got.asks().count(),
        tokens(want.value("asks").unwrap_or_default()).count(),
        "an ask lost"
    );
    assert!(
        same_tokens(got.views(), want.value("views")),
        "views read wrong"
    );
    assert_eq!(
        got.compat().count(),
        tokens(want.value("compat").unwrap_or_default()).count(),
        "a compat name lost"
    );
}

/// The seal entry of a decoded entry.
fn sealed_entry<'a>(entry: &crate::Entry<'a>) -> sealed::Entry<'a>
{
    sealed::Entry {
        name: entry.name,
        exec: entry.exec,
        presents: entry.presents,
        callers: entry.callers,
        hidden: entry.hidden,
        runs_unsealed: false,
        interpreter: entry.interpreter,
        interpreted: None,
    }
}

/// The disagreement of `manifest` with the seal of `groups` and `entries`;
/// `None` when no seal of them fits a seal root.
fn compared(
    manifest: &Manifest<'_>,
    groups: &[&[u8]],
    entries: &[sealed::Entry<'_>],
) -> Option<Result<(), Disagreement<'static>>>
{
    let spec = SealSpec {
        library: false,
        identifier: b"org.example.app",
        version: b"1",
        groups,
        entries,
        contents: ContentsSpec::Inline(&[]),
    };
    let mut out = vec![0u8; objsig::app::listing::ROOT_MAX];
    let encoded = sealed::seal::encode_root(&spec, &mut out);
    assert!(
        matches!(encoded, Ok(_) | Err(objsig::EncodeError::BufferTooSmall)),
        "a manifest's seal not encoded"
    );
    let len = encoded.ok()?;
    let parsed = Seal::parse(out.get(..len).unwrap_or_default());
    assert_eq!(parsed.err(), None, "an encoded seal not parsed");
    let seal = parsed.ok()?;
    // The disagreement names an entry of one side; only its kind and whether
    // it names the first entry are compared, so it is kept without the name.
    Some(agree(manifest, &seal).map_err(|disagreement| strip(disagreement)))
}

/// `disagreement` with an empty name, comparable after its seal is gone.
const fn strip(disagreement: Disagreement<'_>) -> Disagreement<'static>
{
    match disagreement
    {
        Disagreement::Groups => Disagreement::Groups,
        Disagreement::MissingEntry(_) => Disagreement::MissingEntry(b""),
        Disagreement::ExtraEntry(_) => Disagreement::ExtraEntry(b""),
        Disagreement::Exec(_) => Disagreement::Exec(b""),
        Disagreement::Presents(_) => Disagreement::Presents(b""),
        Disagreement::Hidden(_) => Disagreement::Hidden(b""),
        Disagreement::Callers(_) => Disagreement::Callers(b""),
        Disagreement::Interpreter(_) => Disagreement::Interpreter(b""),
    }
}

/// Check that a taken manifest agrees with the seal of what it states, and
/// with no seal that differs from it in the groups, in one entry more or
/// less, or in one compared field of its first entry.
fn agreement_holds(manifest: &Manifest<'_>)
{
    let groups: Vec<&[u8]> = manifest.groups().iter().collect();
    let entries: Vec<sealed::Entry<'_>> = manifest
        .entries()
        .map(|entry| sealed_entry(&entry))
        .collect();
    let Some(agreed) = compared(manifest, &groups, &entries)
    else
    {
        return;
    };
    assert_eq!(agreed, Ok(()), "a manifest disagrees with its own seal");
    let other_groups: Vec<&[u8]> = if groups.is_empty()
    {
        vec![b"org.example.other".as_slice()]
    }
    else
    {
        groups.get(1..).unwrap_or_default().to_vec()
    };
    disagrees(manifest, &other_groups, &entries, Disagreement::Groups);
    let Some(first) = entries.first().copied()
    else
    {
        return;
    };
    let mut fewer = entries.clone();
    fewer.remove(0);
    disagrees(manifest, &groups, &fewer, Disagreement::ExtraEntry(b""));
    let last = entries.last().map_or(first.name, |entry| entry.name);
    let mut name = last.to_vec();
    name.push(b'z');
    if ident::is_entry_name(&name)
    {
        let mut more = entries.clone();
        more.push(sealed::Entry {
            name: &name,
            ..first
        });
        disagrees(manifest, &groups, &more, Disagreement::MissingEntry(b""));
    }
    first_entry_changes_hold(manifest, &groups, &entries, first);
}

/// Check that `manifest` disagrees as `want` says with the seal of `groups`
/// and `entries`, when one fits a seal root.
#[inline(never)]
fn disagrees(
    manifest: &Manifest<'_>,
    groups: &[&[u8]],
    entries: &[sealed::Entry<'_>],
    want: Disagreement<'static>,
)
{
    if let Some(got) = compared(manifest, groups, entries)
    {
        assert_eq!(got, Err(want), "a disagreement missed");
    }
}

/// Check that a taken manifest disagrees with each seal whose first entry,
/// `first`, differs from it in one compared field.
fn first_entry_changes_hold(
    manifest: &Manifest<'_>,
    groups: &[&[u8]],
    entries: &[sealed::Entry<'_>],
    first: sealed::Entry<'_>,
)
{
    let mut exec = first.exec.to_vec();
    exec.push(b'x');
    let presents = if first.presents == Presents::None
    {
        Presents::Terminal
    }
    else
    {
        Presents::None
    };
    let callers = if first.callers == Callers::Any
    {
        Callers::Leader
    }
    else
    {
        Callers::Any
    };
    for which in 0..5u8
    {
        let (changed, want) = match which
        {
            0 => (
                sealed::Entry { presents, ..first },
                Disagreement::Presents(b""),
            ),
            1 => (
                sealed::Entry {
                    hidden: !first.hidden,
                    ..first
                },
                Disagreement::Hidden(b""),
            ),
            2 => (
                sealed::Entry { callers, ..first },
                Disagreement::Callers(b""),
            ),
            3 => (
                sealed::Entry {
                    interpreter: !first.interpreter,
                    ..first
                },
                Disagreement::Interpreter(b""),
            ),
            _ if ident::is_path(&exec) => (
                sealed::Entry {
                    exec: &exec,
                    ..first
                },
                Disagreement::Exec(b""),
            ),
            _ => continue,
        };
        let mut one = entries.to_vec();
        one.splice(..1, [changed]);
        disagrees(manifest, groups, &one, want);
    }
}

/// Check one value of `field` against the property's reading of its form:
/// [`forms::check`] refuses it exactly as the reading does.
///
/// # Panics
///
/// When the check breaks its contract on `value`.
pub(crate) fn value_holds(field: Field, value: &[u8])
{
    let Some(index) = key_of(field.key().as_bytes())
    else
    {
        return;
    };
    assert_eq!(
        forms::check(field, value).err(),
        value_refusal(index, value),
        "a value read wrong"
    );
}

/// Check one token of `field` against the property's reading of its form:
/// the decoder's reading of one token refuses it exactly as the reading
/// does.
///
/// # Panics
///
/// When the reading breaks its contract on `token`.
pub(crate) fn token_holds(field: Field, token: &[u8])
{
    let Some(index) = key_of(field.key().as_bytes())
    else
    {
        return;
    };
    assert_eq!(
        forms::in_form(field, token).err(),
        token_refusal(index, token),
        "a token read wrong"
    );
}

/// Check the ask reader on `token`: it refuses it exactly as the
/// property's reading of an ask does, and otherwise names the ask the token
/// spells.
///
/// # Panics
///
/// When the reader breaks its contract on `token`.
pub(crate) fn ask_holds(token: &[u8])
{
    // `asks` by its place among the keys, which the property's unit test
    // checks, so a proof walks no search of the keys.
    let index = ASKS_KEY;
    let read = forms::ask(token);
    assert_eq!(read.err(), token_refusal(index, token), "an ask read wrong");
    let spelled = match read
    {
        Err(_) => true,
        Ok(crate::Ask::Volume(name)) => token.strip_prefix(b"volume:".as_slice()) == Some(name),
        Ok(crate::Ask::Space(name)) => token.strip_prefix(b"space:".as_slice()) == Some(name),
        Ok(crate::Ask::Capability(name)) => name == token,
        Ok(crate::Ask::Designated) => token == b"designated",
        Ok(crate::Ask::Files) => token == b"files",
        Ok(crate::Ask::Namespace) => token == b"namespace",
        Ok(crate::Ask::NamespaceRead) => token == b"namespace:read",
        Ok(crate::Ask::Home) => token == b"home",
        Ok(crate::Ask::Commands) => token == b"commands",
        Ok(crate::Ask::Temp) => token == b"temp",
        Ok(crate::Ask::Runtime) => token == b"runtime",
        Ok(crate::Ask::Pty) => token == b"pty",
    };
    assert!(spelled, "an ask named otherwise than its token spells");
}

/// Check one step of the decoder from `before`, a state any lines can
/// reach, on the line `line` of `key` and `value`: it refuses exactly as
/// the property's reading of one line does, and otherwise moves to the
/// state that reading states.
///
/// # Panics
///
/// When the step breaks its contract.
pub(crate) fn step_holds(before: Decoder<'_>, line: usize, key: &[u8], value: &[u8])
{
    let mut after = before;
    let got = after.step(line, key, value);
    let want = match key_of(key)
    {
        None => Err(Error {
            line,
            kind: never(key).map_or(ErrorKind::UnknownKey, ErrorKind::Forbidden),
        }),
        Some(0) => entry_step(before, line, value),
        Some(index) => field_step(before, line, index, value),
    };
    match want
    {
        Ok(state) => assert_eq!((got, after), (Ok(()), state), "a line taken wrong"),
        Err(error) => assert_eq!(got, Err(error), "a line refused wrong"),
    }
}

/// The state after an `entry` line of `value` from `before`, or its
/// refusal.
fn entry_step<'a>(before: Decoder<'a>, line: usize, value: &'a [u8]) -> Result<Decoder<'a>, Error>
{
    let at = |kind| Err(Error { line, kind });
    if let Some(required) = before.open.and_then(|open| {
        [Field::Exec, Field::Presents]
            .into_iter()
            .find(|required| open.seen & required.bit() == 0)
            .map(|required| (open.line, required))
    })
    {
        return Err(Error {
            line: required.0,
            kind: ErrorKind::Missing(required.1),
        });
    }
    if let Some(refusal) = value_refusal(0, value)
    {
        return at(kind_of(0, refusal));
    }
    if before
        .last
        .is_some_and(|last| key_cmp(last, value) != Ordering::Less)
    {
        return at(ErrorKind::Order(Field::Entry));
    }
    if before.entries >= ENTRIES_MAX
    {
        return at(ErrorKind::TooMany(Field::Entry));
    }
    Ok(Decoder {
        open: Some(Open { line, seen: 0 }),
        last: Some(value),
        entries: before.entries.saturating_add(1),
        ..before
    })
}

/// The state after a line of the key at `index` of [`KEYS`], not
/// `entry`, and `value` from `before`, or its refusal.
fn field_step<'a>(
    before: Decoder<'a>,
    line: usize,
    index: usize,
    value: &'a [u8],
) -> Result<Decoder<'a>, Error>
{
    let at = |kind| Err(Error { line, kind });
    let field = field_at(index);
    let app = KEYS.get(index).is_some_and(|known| known.app);
    let seen = if app
    {
        before.last.is_none().then_some(before.app_seen)
    }
    else
    {
        before.open.map(|open| open.seen)
    };
    let Some(seen) = seen
    else
    {
        return at(ErrorKind::Placement(field));
    };
    if seen & field.bit() != 0
    {
        return at(ErrorKind::DuplicateKey(field));
    }
    if let Some(refusal) = value_refusal(index, value)
    {
        return at(kind_of(index, refusal));
    }
    let mut want = before;
    match (app, want.open.as_mut())
    {
        (true, _) => want.app_seen |= field.bit(),
        (false, Some(open)) => open.seen |= field.bit(),
        (false, None) =>
        {}
    }
    match field
    {
        Field::Groups => want.groups = Some(value),
        Field::ProvidesCompat => want.provides_compat = Some(value),
        Field::Entry
        | Field::Exec
        | Field::Presents
        | Field::Callers
        | Field::Hidden
        | Field::Interpreter
        | Field::Storage
        | Field::Settings
        | Field::Asks
        | Field::Views
        | Field::Compat =>
        {}
    }
    Ok(want)
}

#[cfg(test)]
mod tests
{
    use std::path::Path;

    use super::*;

    /// The checked-in fuzz inputs of the kinds given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/app-manifest");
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
    fn every_checked_in_fuzz_input_holds_the_decoders_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for bytes in &inputs
        {
            manifest_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a taken manifest with
    // entries, asks of each kind and the app's fields, or that no longer
    // reach each refusal kind, so the fuzz target starts far from them.
    #[test]
    fn the_seeds_reach_a_full_manifest_and_each_refusal()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let taken: Vec<Manifest<'_>> = seeds
            .iter()
            .filter_map(|bytes| Manifest::decode(bytes).ok())
            .collect();
        assert!(
            taken
                .iter()
                .any(|manifest| manifest.groups().iter().next().is_some()
                    && manifest.provides_compat().iter().next().is_some()
                    && manifest.entry_count() >= 2),
            "no seed is a taken manifest with the app's fields and two entries"
        );
        let asks: Vec<crate::Ask<'_>> = taken
            .iter()
            .flat_map(Manifest::entries)
            .flat_map(|entry| entry.asks().collect::<Vec<_>>())
            .collect();
        assert!(
            asks.iter()
                .any(|ask| matches!(ask, crate::Ask::Capability(_))),
            "no seed asks for a capability"
        );
        assert!(
            asks.iter().any(|ask| matches!(ask, crate::Ask::Volume(_))),
            "no seed asks for a volume"
        );
        let refusals: Vec<ErrorKind> = seeds
            .iter()
            .filter_map(|bytes| Manifest::decode(bytes).err())
            .map(|error| error.kind)
            .collect();
        for forbidden in [
            Forbidden::StoragePath,
            Forbidden::Grant,
            Forbidden::DeviceClass,
            Forbidden::Account,
        ]
        {
            assert!(
                refusals.contains(&ErrorKind::Forbidden(forbidden)),
                "no seed is refused as {forbidden:?}"
            );
        }
    }

    // Defect caught: the property's table of keys out of step with the
    // decoder's, so the property reads every line of a field as unknown.
    #[test]
    fn the_property_names_every_field_and_forbidden_key()
    {
        for field in Field::ALL
        {
            assert_eq!(key_of(field.key().as_bytes()).map(field_at), Some(field));
        }
        assert_eq!(key_of(b"asks"), Some(ASKS_KEY));
        assert_eq!(key_of(b"views"), Some(VIEWS_KEY));
        assert_eq!(key_of(b"groups"), Some(GROUPS_KEY));
        for (key, forbidden) in crate::FORBIDDEN_KEYS
        {
            assert_eq!(never(key.as_bytes()), Some(forbidden), "{key}");
        }
    }
}

/// Bounded proofs of the decoder's contract (docs/testing.md § Bounded
/// verification, Parser proofs), in the induction form. The decoder is a
/// step over a small state ([`Decoder`]): the proofs take the state before
/// the first line (the base), the reading of any short key, and one step
/// from any state the invariant below admits under each key. A step reads
/// its value only through its field's check ([`forms::check`]), one token
/// of the field's form or a list walked a token at a time, so the proofs
/// take each token form on any short token, the ask reader ([`forms::ask`])
/// among them, one step of the walk ([`forms::walk_step`]) from any point
/// of a list, and the first token the walk reads. They compose into
/// [`manifest_holds`]'s refusals and the state a taken manifest ends in.
/// What lies outside them is the loops that drive the steps, over
/// svc-grammar's lines in [`Manifest::decode`] and over a list's tokens in
/// [`forms::check`], the scan of the bytes before the first line, and the
/// accessors that read a taken manifest again; the fuzz target
/// `app-manifest`, the replay of the checked-in inputs and the unit tests
/// check them.
#[cfg(kani)]
mod proofs
{
    use super::*;

    /// A state the invariant admits: at most [`ENTRIES_MAX`] entries, an
    /// open entry only after a name, a name only after an entry, and the
    /// sets of fields seen holding only the fields of their kind; the last
    /// name and the app's lists any short bytes.
    fn any_state<'a>(name: &'a [u8], groups: &'a [u8]) -> Decoder<'a>
    {
        let entries: usize = kani::any();
        kani::assume(entries <= ENTRIES_MAX);
        let named: bool = kani::any();
        kani::assume(named == (entries > 0));
        let open: bool = kani::any();
        kani::assume(!open || named);
        let app_bits = Field::Groups.bit() | Field::ProvidesCompat.bit();
        let entry_bits = Field::ALL
            .iter()
            .filter(|field| !field.is_app() && **field != Field::Entry)
            .fold(0, |bits, field| bits | field.bit());
        let app_seen: u32 = kani::any();
        kani::assume(app_seen & !app_bits == 0);
        let seen: u32 = kani::any();
        kani::assume(seen & !entry_bits == 0);
        let line: usize = kani::any();
        Decoder {
            app_seen,
            open: open.then_some(Open { line, seen }),
            last: named.then_some(name),
            entries,
            groups: (app_seen & Field::Groups.bit() != 0).then_some(groups),
            provides_compat: None,
        }
    }

    /// Any bytes of at most `N`.
    fn short<const N: usize>(bytes: &[u8; N]) -> &[u8]
    {
        let len: usize = kani::any();
        kani::assume(len <= N);
        &bytes[..len]
    }

    /// The state before the first line admits every line: the base.
    #[kani::proof]
    fn the_first_state_is_empty()
    {
        let first = Decoder::new();
        assert!(first.open.is_none() && first.last.is_none() && first.entries == 0);
        assert!(first.app_seen == 0 && first.groups.is_none() && first.provides_compat.is_none());
    }

    /// Any key of at most 15 bytes is read exactly: 15 bytes hold the
    /// longest key, `provides-compat`, and the longest forbidden key,
    /// `stop-source`, in any case and with `_` or `-`. The step reads a key
    /// only through [`Field::from_key`] and, for a key that names no field,
    /// [`crate::forbidden_key`], whose answer it returns as the error; so
    /// the proof takes both lookups against the property's (`key_of`,
    /// `never`), and the step proofs below take each field's key whole. The
    /// longest loop is the search of the forbidden keys, 24 of them, so an
    /// unwind bound of 26 covers it.
    #[kani::proof]
    #[kani::unwind(26)]
    fn any_key_is_read_exactly()
    {
        match kani::any::<u8>() % 16
        {
            0 => key_holds::<0>(),
            1 => key_holds::<1>(),
            2 => key_holds::<2>(),
            3 => key_holds::<3>(),
            4 => key_holds::<4>(),
            5 => key_holds::<5>(),
            6 => key_holds::<6>(),
            7 => key_holds::<7>(),
            8 => key_holds::<8>(),
            9 => key_holds::<9>(),
            10 => key_holds::<10>(),
            11 => key_holds::<11>(),
            12 => key_holds::<12>(),
            13 => key_holds::<13>(),
            14 => key_holds::<14>(),
            _ => key_holds::<15>(),
        }
    }

    /// Any key of `N` bytes is looked up exactly; each length is its own
    /// branch, so the comparisons with the grammar's keys are of known
    /// lengths.
    fn key_holds<const N: usize>()
    {
        let key: [u8; N] = kani::any();
        assert_eq!(Field::from_key(&key), key_of(&key).map(field_at));
        assert_eq!(crate::forbidden_key(&key), never(&key));
    }

    /// One `entry` line from any state on a value of at most 3 bytes is
    /// read exactly: 3 bytes hold a name ordered either way against the
    /// last one, an equal one, and a refused one. The longest loop is the
    /// search of the keys, 13 of them, or the comparison of a key of up to 15
    /// bytes, so an unwind bound of 17 covers it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn an_entry_step_on_any_value_is_read_exactly()
    {
        let name: [u8; 2] = kani::any();
        let groups: [u8; 2] = kani::any();
        let before = any_state(&name, &groups);
        let value: [u8; 3] = kani::any();
        step_holds(before, kani::any(), b"entry", short(&value));
    }

    /// One line of a list field from any state is read exactly, on a value
    /// of each kind a step tells apart under each key: taken (`yes`, `tmp`,
    /// `none`, `any`, `files`, `a/b`, `share/x`, each taken by some
    /// field) or refused (the same values under the other fields, and an
    /// empty one). A step reads its value only through its field's check,
    /// which the token and list proofs below take on any short value, so
    /// these values cover what the step does with it: refuse it, or record
    /// the field and keep the value. The longest loop is the search of the
    /// keys, 13 of them, or the comparison of a key of up to 15 bytes, so an
    /// unwind bound of 17 covers it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn a_list_field_step_is_read_exactly()
    {
        match kani::any::<u8>() % 5
        {
            0 => field_step_holds(Field::Groups),
            1 => field_step_holds(Field::ProvidesCompat),
            2 => field_step_holds(Field::Asks),
            3 => field_step_holds(Field::Views),
            _ => field_step_holds(Field::Compat),
        }
    }

    /// One line of a field of one token, `entry` aside, from any state is
    /// read exactly, on the values the proof above names. The longest loop
    /// is the search of the keys, 13 of them, so an unwind bound of 15 covers
    /// it.
    #[kani::proof]
    #[kani::unwind(15)]
    fn a_single_field_step_is_read_exactly()
    {
        match kani::any::<u8>() % 7
        {
            0 => field_step_holds(Field::Exec),
            1 => field_step_holds(Field::Presents),
            2 => field_step_holds(Field::Callers),
            3 => field_step_holds(Field::Hidden),
            4 => field_step_holds(Field::Interpreter),
            5 => field_step_holds(Field::Storage),
            _ => field_step_holds(Field::Settings),
        }
    }

    /// One line of `field` from any state, on each value the list field
    /// proof names, is read exactly; each value is passed whole, so the step
    /// reads it as the bytes it is.
    fn field_step_holds(field: Field)
    {
        let name: [u8; 2] = kani::any();
        let groups: [u8; 2] = kani::any();
        let before = any_state(&name, &groups);
        let key = field.key().as_bytes();
        let line = kani::any();
        match kani::any::<u8>() % 8
        {
            0 => step_holds(before, line, key, b"yes"),
            1 => step_holds(before, line, key, b"tmp"),
            2 => step_holds(before, line, key, b"none"),
            3 => step_holds(before, line, key, b"any"),
            4 => step_holds(before, line, key, b"files"),
            5 => step_holds(before, line, key, b"a/b"),
            6 => step_holds(before, line, key, b"share/x"),
            _ => step_holds(before, line, key, b""),
        }
    }

    /// Every ask of at most 6 bytes is read exactly by the ask reader,
    /// which reads each token of `asks`: 6 bytes hold a capability of two
    /// and three components, a `/` anywhere, and each of the shorter words.
    /// The proofs after it take the longer prefixes, suffix and words. The
    /// longest loop is the search of the nine words, so an unwind bound of 11
    /// covers it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_short_ask_is_read_exactly()
    {
        let bytes: [u8; 6] = kani::any();
        ask_holds(short(&bytes));
    }

    /// Every ask of the first `at` bytes of `token` and up to the rest of it
    /// in bytes of any kind is read exactly by the ask reader. The head is
    /// given as array bytes, not copied in, so the proof reads it as known.
    fn headed_holds<const N: usize>(mut token: [u8; N], at: usize)
    {
        for byte in token.iter_mut().skip(at)
        {
            *byte = kani::any();
        }
        if kani::any()
        {
            ask_holds(&token[..at]);
        }
        else if at + 1 < N && kani::any()
        {
            ask_holds(&token[..=at]);
        }
        else if at + 2 < N && kani::any()
        {
            ask_holds(&token[..at + 2]);
        }
        else
        {
            ask_holds(&token);
        }
    }

    /// Every ask under a prefix the ask reader tests, `volume:`, `space:`
    /// and `devmgr.`, with up to 3 bytes of any kind after it, is read
    /// exactly: 3 bytes hold a name, an empty one, one with a byte out of its
    /// set, and a `/`. A token shorter than its prefix is the 6-byte proof's.
    /// The longest loop is the walk of a token of up to 10 bytes, so an
    /// unwind bound of 12 covers it.
    #[kani::proof]
    #[kani::unwind(12)]
    fn every_prefixed_ask_is_read_exactly()
    {
        match kani::any::<u8>() % 3
        {
            0 => headed_holds(*b"volume:___", 7),
            1 => headed_holds(*b"space:___", 6),
            _ => headed_holds(*b"devmgr.___", 7),
        }
    }

    /// `commands` and `runtime`, each whole and with one byte of any kind
    /// after it, are read exactly by the ask reader. A word is compared
    /// whole, so a longer extension is refused or read as the one-byte one
    /// is, by its length and its form. The longest loop is the walk of a
    /// token of up to 9 bytes, so an unwind bound of 11 covers it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn the_command_and_runtime_asks_are_read_exactly()
    {
        if kani::any()
        {
            headed_holds(*b"commands_", 8);
        }
        else
        {
            headed_holds(*b"runtime_", 7);
        }
    }

    /// `designated` and `namespace`, each whole and with one byte of any
    /// kind after it, are read exactly by the ask reader, as the proof above
    /// reads its words. The longest loop is the walk of a token of up to 11
    /// bytes, so an unwind bound of 13 covers it.
    #[kani::proof]
    #[kani::unwind(13)]
    fn the_designated_and_namespace_asks_are_read_exactly()
    {
        if kani::any()
        {
            headed_holds(*b"designated_", 10);
        }
        else
        {
            headed_holds(*b"namespace_", 9);
        }
    }

    /// `namespace:read`, whole and with one byte of any kind after it, is
    /// read exactly by the ask reader, as the proof above reads the shorter
    /// words. The longest loop is the walk of a token of up to 15 bytes, so
    /// an unwind bound of 17 covers it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn the_read_only_namespace_ask_is_read_exactly()
    {
        headed_holds(*b"namespace:read_", 14);
    }

    /// Every ask of up to 3 bytes of any kind followed by `:grant` is read
    /// exactly by the ask reader: refused as a grant whatever precedes the
    /// suffix, a `/` before it aside. The longest loop is the walk of a
    /// token of up to 9 bytes, so an unwind bound of 11 covers it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_grant_ask_is_read_exactly()
    {
        let mut token: [u8; 9] = kani::any();
        token[3..].copy_from_slice(b":grant");
        let start: usize = kani::any();
        kani::assume(start <= 3);
        ask_holds(&token[start..]);
    }

    /// Every token of at most 10 bytes is read exactly as an entry's name
    /// and as `exec`: 10 bytes hold a name of each byte class, a path of
    /// three components, and each refusal of a path (an empty component,
    /// one ending in `.`, a leading or trailing `/`). The longest loop is
    /// the walk of the token's bytes, so an unwind bound of 12 covers it.
    #[kani::proof]
    #[kani::unwind(12)]
    fn every_short_name_or_path_is_read_exactly()
    {
        let bytes: [u8; 10] = kani::any();
        let field = if kani::any()
        {
            Field::Entry
        }
        else
        {
            Field::Exec
        };
        token_holds(field, short(&bytes));
    }

    /// Every token of at most 9 bytes is read exactly as `presents`,
    /// `callers` and a flag: 9 bytes hold each word, the longest
    /// `terminal`, and a byte past it. The words are compared whole, so an
    /// unwind bound of 11 covers the walk of the token's bytes.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_short_word_is_read_exactly()
    {
        let bytes: [u8; 9] = kani::any();
        let token = short(&bytes);
        let field = match kani::any::<u8>() % 3
        {
            0 => Field::Presents,
            1 => Field::Callers,
            _ => Field::Hidden,
        };
        token_holds(field, token);
    }

    /// Every token of at most 10 bytes is read exactly as an identifier
    /// (`groups`, `views`) and as a compatibility path
    /// (`provides-compat`): 10 bytes hold an identifier of three
    /// components, each refusal of a component (empty, a leading or trailing
    /// `-`, a byte out of the set), and `share/<c>` and `etc/<c>` with a
    /// component of up to 4 and 5 bytes or a second `/`. The longest loop is
    /// the comparison of a key of up to 15 bytes, so an unwind bound of 17
    /// covers it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_short_identifier_or_compat_path_is_read_exactly()
    {
        let bytes: [u8; 10] = kani::any();
        if kani::any()
        {
            token_holds(Field::Groups, short(&bytes));
        }
        else
        {
            token_holds(Field::ProvidesCompat, short(&bytes));
        }
    }

    /// One step of the walk of a list from any point of it is read exactly:
    /// any token of up to 3 bytes after any previous token of up to 2 bytes,
    /// or none, and any count, as a token of `views` (identifiers, in order)
    /// and of `groups` (the same, and at most [`crate::GROUPS_MAX`]). 3 bytes
    /// hold an identifier of two components, and 2 and 3 bytes tokens ordered
    /// either way and equal. The proof names each key by its place among the
    /// keys, so the longest loop is the comparison of a key's name of up to 6
    /// bytes, and an unwind bound of 8 covers it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn a_walk_step_is_read_exactly()
    {
        if kani::any()
        {
            walk_step_holds(Field::Views, VIEWS_KEY);
        }
        else
        {
            walk_step_holds(Field::Groups, GROUPS_KEY);
        }
    }

    /// One step of the walk of a list of `field`, the key at `index`, is
    /// read exactly on any token after any previous one and count.
    fn walk_step_holds(field: Field, index: usize)
    {
        let before: [u8; 2] = kani::any();
        let previous = if kani::any()
        {
            Some(short(&before))
        }
        else
        {
            None
        };
        let count: usize = kani::any();
        let token: [u8; 3] = kani::any();
        let token = short(&token);
        let got = forms::walk_step(field, previous, count, token);
        assert_eq!(got.err(), walk_refusal(index, previous, count, token));
        if let Ok(after) = got
        {
            assert_eq!(after, count.saturating_add(1));
        }
    }

    /// The first token of any list of up to 5 bytes is read exactly: the
    /// walk's first token is the property's, and the walk goes on from the
    /// byte after it, so the walk of the rest reads the property's later
    /// tokens. 5 bytes hold tokens with each separator before, between and
    /// after them. Each length is its own branch; the longest loop is the
    /// walk of the list's bytes, so an unwind bound of 7 covers it.
    #[kani::proof]
    #[kani::unwind(7)]
    fn the_first_token_is_read_exactly()
    {
        match kani::any::<u8>() % 6
        {
            0 => first_token_holds::<0>(),
            1 => first_token_holds::<1>(),
            2 => first_token_holds::<2>(),
            3 => first_token_holds::<3>(),
            4 => first_token_holds::<4>(),
            _ => first_token_holds::<5>(),
        }
    }

    /// The first token of any list of `N` bytes is read exactly.
    fn first_token_holds<const N: usize>()
    {
        let value: [u8; N] = kani::any();
        let mut walk = forms::Tokens::new(&value).iter();
        let got = walk.next();
        let want = tokens(&value).next();
        let at = |token: &[u8]| token.as_ptr() as usize - value.as_ptr() as usize;
        assert_eq!(
            got.map(|token| (at(token), token.len())),
            want.map(|token| (at(token), token.len()))
        );
        if let Some(token) = got
        {
            let end = at(token) + token.len();
            let rest = walk.rest();
            assert_eq!(rest.len(), N - end);
            assert!(rest.is_empty() || at(rest) == end);
        }
    }
}
