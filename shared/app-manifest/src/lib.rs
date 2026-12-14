// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/lib.rs

//! The decoder of an app's manifest (docs/application-model.md § The
//! manifest), and its agreement check with the app's seal.
//!
//! A manifest is signer-chosen text, read only from a body procmgr returns
//! under the seal it verified. It requests and never grants: its grammar has
//! no field that carries a grant, a path in anyone's storage, a device
//! class, an oom rank or priority, or an account, and refuses each by name
//! ([`Forbidden`]). The grammar is stated in this crate's README.
//!
//! The text is ASCII and at most [`MANIFEST_MAX`] bytes, read as svc-grammar's
//! `key = value` lines: the app's fields first, then each entry, opened by
//! an `entry = <name>` line, with its fields. [`Manifest::decode`] checks
//! every line in one pass with a state of a few words, refusing at the first
//! broken rule with its line; the decoded values borrow the text, and their
//! accessors read it again, so no input makes the decoder allocate, panic or
//! work longer than its bound allows.
//!
//! [`agree`] compares a decoded manifest with a parsed seal root
//! (`objsig::app::Seal`): this crate depends on objsig, never the reverse.

#![cfg_attr(not(test), no_std)]

mod agree;
mod decode;
pub mod field;
pub mod forms;
#[cfg(any(test, kani, fuzzing))]
pub mod property;

pub use agree::{Disagreement, agree};
pub use field::{FORBIDDEN_KEYS, Field, Forbidden, forbidden_key};
pub use forms::{Ask, CAPABILITY_MAX, Compat, GROUPS_MAX, TokenIter, Tokens};
use objsig::app::{Callers, Presents};

use crate::decode::Decoder;

/// The longest manifest, in bytes: one verified read
/// (`ipc::procmgr_labels::READ_VERIFIED_MAX`), through which procmgr
/// returns a file its seal names.
pub const MANIFEST_MAX: usize = 65_536;

/// The most entries a manifest states: the seal's entry count is one byte.
pub const ENTRIES_MAX: usize = 255;

/// Why a manifest is refused, and the line, 1-based, of the rule it breaks
/// (0 for [`ErrorKind::TooLong`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error
{
    /// The line.
    pub line: usize,
    /// The rule broken.
    pub kind: ErrorKind,
}

/// The rule a manifest breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind
{
    /// The manifest is longer than [`MANIFEST_MAX`].
    TooLong,
    /// A byte is not a tab, a line feed, a carriage return or printable
    /// ASCII.
    NotAscii,
    /// A line that is neither blank, a comment, nor `key = value`.
    MissingEquals,
    /// A key that is no field's and no forbidden key's.
    UnknownKey,
    /// A key or a token would carry what a manifest never carries.
    Forbidden(Forbidden),
    /// An app's field after the first entry, or an entry's before it.
    Placement(Field),
    /// A field stated twice for the app or for one entry.
    DuplicateKey(Field),
    /// An entry, at its `entry` line, states no value of a field every
    /// entry states (`exec`, `presents`).
    Missing(Field),
    /// A value out of its field's form, an empty list among them.
    Value(Field),
    /// A list's token, or an entry's name, does not follow the one before
    /// it.
    Order(Field),
    /// More entries than [`ENTRIES_MAX`], or groups than [`GROUPS_MAX`].
    TooMany(Field),
}

/// Whether `byte` may stand in a manifest: a tab, a line feed, a carriage
/// return or printable ASCII.
const fn is_text(byte: u8) -> bool
{
    matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
}

/// A decoded manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest<'a>
{
    text: &'a str,
    groups: Tokens<'a>,
    provides_compat: Tokens<'a>,
    entry_count: usize,
}

impl<'a> Manifest<'a>
{
    /// Decode `bytes` as a manifest.
    ///
    /// # Errors
    ///
    /// The [`Error`] of the first rule `bytes` breaks: `TooLong`, then
    /// `NotAscii` at the first byte out of the set, then each line's, in
    /// order, as svc-grammar walks them (`MissingEquals`, then the step's
    /// order, [`ErrorKind`]), then the last entry's `Missing`.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error>
    {
        if bytes.len() > MANIFEST_MAX
        {
            return Err(Error {
                line: 0,
                kind: ErrorKind::TooLong,
            });
        }
        let mut line = 1usize;
        for &byte in bytes
        {
            if !is_text(byte)
            {
                return Err(Error {
                    line,
                    kind: ErrorKind::NotAscii,
                });
            }
            if byte == b'\n'
            {
                line = line.saturating_add(1);
            }
        }
        let text = core::str::from_utf8(bytes).map_err(|_| Error {
            line: 0,
            kind: ErrorKind::NotAscii,
        })?;
        let mut decoder = Decoder::new();
        for entry in svc_grammar::entries(text)
        {
            let entry = entry.map_err(|svc_grammar::MissingEquals(line)| Error {
                line,
                kind: ErrorKind::MissingEquals,
            })?;
            decoder.step(entry.line, entry.key.as_bytes(), entry.value.as_bytes())?;
        }
        decoder.close()?;
        Ok(Self {
            text,
            groups: Tokens::new(decoder.groups.unwrap_or_default()),
            provides_compat: Tokens::new(decoder.provides_compat.unwrap_or_default()),
            entry_count: decoder.entries,
        })
    }

    /// The app's groups, ascending.
    #[must_use]
    pub const fn groups(&self) -> Tokens<'a>
    {
        self.groups
    }

    /// The compatibility paths the app provides, ascending.
    #[must_use]
    pub const fn provides_compat(&self) -> Tokens<'a>
    {
        self.provides_compat
    }

    /// The number of entries.
    #[must_use]
    pub const fn entry_count(&self) -> usize
    {
        self.entry_count
    }

    /// The entries, ascending by name.
    #[must_use]
    pub fn entries(&self) -> Entries<'a>
    {
        let mut entries = Entries {
            lines: self.text.lines(),
            next: None,
        };
        entries.next = entries.read_to_entry(None);
        entries
    }

    /// The entry named `name`.
    #[must_use]
    pub fn entry(&self, name: &[u8]) -> Option<Entry<'a>>
    {
        let mut entries = self.entries();
        while let Some(next) = entries.next.take()
        {
            if next == name
            {
                entries.next = Some(next);
                return entries.next();
            }
            entries.next = entries.read_to_entry(None);
        }
        None
    }
}

/// An entry of a decoded manifest: what it states, each field with its
/// default when it states none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a>
{
    /// The entry's name.
    pub name: &'a [u8],
    /// The path of its executable, relative to the app's directory.
    pub exec: &'a [u8],
    /// How it meets a person.
    pub presents: Presents,
    /// Who may launch it; `leader` by default.
    pub callers: Callers,
    /// `hidden`; `no` by default.
    pub hidden: bool,
    /// `interpreter`; `no` by default.
    pub interpreter: bool,
    /// What it declares of the app's own storage.
    pub declares: Declarations,
    asks: Tokens<'a>,
    views: Tokens<'a>,
    compat: Tokens<'a>,
}

impl<'a> Entry<'a>
{
    /// An entry named `name` stating nothing.
    const fn named(name: &'a [u8]) -> Self
    {
        Self {
            name,
            exec: &[],
            presents: Presents::None,
            callers: Callers::Leader,
            hidden: false,
            interpreter: false,
            declares: Declarations {
                storage: false,
                settings: false,
            },
            asks: Tokens::new(&[]),
            views: Tokens::new(&[]),
            compat: Tokens::new(&[]),
        }
    }

    /// Take `value`, decoded, as the value of `field`.
    fn set(&mut self, field: Field, value: &'a [u8])
    {
        let flag = || forms::flag(value).unwrap_or(false);
        match field
        {
            Field::Exec => self.exec = value,
            Field::Presents => self.presents = forms::presents(value).unwrap_or(Presents::None),
            Field::Callers => self.callers = forms::callers(value).unwrap_or(Callers::Leader),
            Field::Hidden => self.hidden = flag(),
            Field::Interpreter => self.interpreter = flag(),
            Field::Storage => self.declares.storage = flag(),
            Field::Settings => self.declares.settings = flag(),
            Field::Asks => self.asks = Tokens::new(value),
            Field::Views => self.views = Tokens::new(value),
            Field::Compat => self.compat = Tokens::new(value),
            Field::Entry | Field::Groups | Field::ProvidesCompat =>
            {}
        }
    }

    /// The asks, ascending by their text.
    pub fn asks(&self) -> impl Iterator<Item = Ask<'a>> + use<'a>
    {
        self.asks.iter().filter_map(|token| forms::ask(token).ok())
    }

    /// The tokens of `asks`, ascending.
    #[must_use]
    pub const fn ask_tokens(&self) -> Tokens<'a>
    {
        self.asks
    }

    /// The identifiers of the other apps whose trees the entry holds,
    /// ascending.
    #[must_use]
    pub const fn views(&self) -> Tokens<'a>
    {
        self.views
    }

    /// The compatibility names the entry expects.
    pub fn compat(&self) -> impl Iterator<Item = Compat> + use<'a>
    {
        self.compat.iter().filter_map(forms::compat)
    }
}

/// What an entry declares of its app's own storage
/// (docs/application-model.md § Asks and declarations): each is `no` by
/// default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declarations
{
    /// `storage`: the app's container, `/self/state` and `/self/cache`.
    pub storage: bool,
    /// `settings`: the app's own settings, `/self/settings`.
    pub settings: bool,
}

/// The entries of a decoded manifest, ascending by name.
#[derive(Clone, Debug)]
pub struct Entries<'a>
{
    lines: core::str::Lines<'a>,
    /// The name of the next entry, read from its `entry` line.
    next: Option<&'a [u8]>,
}

impl<'a> Entries<'a>
{
    /// Read lines up to the next `entry` line, setting each field on
    /// `entry` when one is given; the next entry's name.
    fn read_to_entry(&mut self, mut entry: Option<&mut Entry<'a>>) -> Option<&'a [u8]>
    {
        for line in self.lines.by_ref()
        {
            let Some(Ok(pair)) = svc_grammar::entries(line).next()
            else
            {
                continue;
            };
            let value = pair.value.as_bytes();
            match Field::from_key(pair.key.as_bytes())
            {
                Some(Field::Entry) => return Some(value),
                Some(field) =>
                {
                    if let Some(entry) = entry.as_deref_mut()
                    {
                        entry.set(field, value);
                    }
                }
                None =>
                {}
            }
        }
        None
    }
}

impl<'a> Iterator for Entries<'a>
{
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>>
    {
        let mut entry = Entry::named(self.next.take()?);
        self.next = self.read_to_entry(Some(&mut entry));
        Some(entry)
    }
}
