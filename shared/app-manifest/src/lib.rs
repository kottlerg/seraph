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
pub use forms::{Ask, CAPABILITY_MAX, Compat, GROUPS_MAX, Refusal, TokenIter, Tokens, ask};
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

#[cfg(test)]
mod tests
{
    use objsig::app::{ContentsSpec, Seal, SealSpec, listing::ROOT_MAX, seal::encode_root};

    use super::*;

    /// A manifest of the app's fields and two entries, every field stated.
    const FULL: &str = "\
# An app's manifest.
groups = org.example.shared org.example.tools
provides-compat = etc/tool share/tool

entry = tool
exec = bin/tool
presents = terminal
callers = any
hidden = yes
interpreter = yes
storage = yes
settings = yes
asks = commands designated files home logd.query namespace:read pty runtime space:work temp volume:media
views = org.example.other
compat = tmp

entry = viewer
exec = bin/viewer
presents = display
";

    fn decode(text: &str) -> Result<Manifest<'_>, Error>
    {
        Manifest::decode(text.as_bytes())
    }

    /// The error of `text`, an entry `a` stating `line` after its required
    /// fields, at line 4.
    fn in_entry(line: &str) -> Result<Manifest<'static>, Error>
    {
        let text = std::format!("entry = a\nexec = a\npresents = none\n{line}\n");
        Manifest::decode(std::boxed::Box::leak(text.into_boxed_str()).as_bytes())
    }

    fn refused(line: usize, kind: ErrorKind) -> Result<Manifest<'static>, Error>
    {
        Err(Error { line, kind })
    }

    // Defect caught: a field read at the wrong place, a default not applied,
    // or an ask of a kind not read.
    #[test]
    fn a_full_manifest_reads_back_as_stated()
    {
        let manifest = decode(FULL).unwrap();
        assert!(
            manifest
                .groups()
                .iter()
                .eq([b"org.example.shared".as_slice(), b"org.example.tools"])
        );
        assert!(
            manifest
                .provides_compat()
                .iter()
                .eq([b"etc/tool".as_slice(), b"share/tool"])
        );
        assert_eq!(manifest.entry_count(), 2);
        let tool = manifest.entry(b"tool").unwrap();
        assert_eq!(tool.exec, b"bin/tool");
        assert_eq!(tool.presents, Presents::Terminal);
        assert_eq!(tool.callers, Callers::Any);
        assert!(tool.hidden && tool.interpreter && tool.declares.storage && tool.declares.settings);
        let asks: std::vec::Vec<Ask<'_>> = tool.asks().collect();
        assert_eq!(
            asks,
            [
                Ask::Commands,
                Ask::Designated,
                Ask::Files,
                Ask::Home,
                Ask::Capability(b"logd.query"),
                Ask::NamespaceRead,
                Ask::Pty,
                Ask::Runtime,
                Ask::Space(b"work"),
                Ask::Temp,
                Ask::Volume(b"media"),
            ]
        );
        assert!(tool.views().iter().eq([b"org.example.other".as_slice()]));
        assert_eq!(tool.compat().collect::<std::vec::Vec<_>>(), [Compat::Tmp]);
        let viewer = manifest.entry(b"viewer").unwrap();
        assert_eq!(
            (
                viewer.presents,
                viewer.callers,
                viewer.hidden,
                viewer.interpreter
            ),
            (Presents::Display, Callers::Leader, false, false)
        );
        assert_eq!(
            viewer.declares,
            Declarations {
                storage: false,
                settings: false
            }
        );
        assert_eq!(viewer.asks().count(), 0);
        assert!(manifest.entry(b"none").is_none());
        let names: std::vec::Vec<&[u8]> = manifest.entries().map(|entry| entry.name).collect();
        assert_eq!(names, [b"tool".as_slice(), b"viewer"]);
    }

    // Defect caught: a key that would carry a path in someone's storage, a
    // device class, an oom rank, a priority, an account or a grant read as
    // unknown, or taken, rather than refused by name.
    #[test]
    fn each_forbidden_key_is_refused_by_name()
    {
        for (key, forbidden) in FORBIDDEN_KEYS
        {
            assert_eq!(
                in_entry(&std::format!("{key} = x")),
                refused(4, ErrorKind::Forbidden(forbidden)),
                "{key}"
            );
        }
        assert_eq!(
            decode("Oom_Rank = 1"),
            refused(1, ErrorKind::Forbidden(Forbidden::OomRank))
        );
        assert_eq!(
            decode("SCHED_MAX = 1"),
            refused(1, ErrorKind::Forbidden(Forbidden::Priority))
        );
    }

    // Defect caught: a forbidden key matched by a prefix or a substring, so
    // a key near one is refused as what it is not.
    #[test]
    fn a_key_near_a_forbidden_one_is_unknown()
    {
        for key in [
            "prio",
            "users",
            "grant-x",
            "paths",
            "accounts",
            "oom",
            "device-class",
            "uids",
            "defaults",
            "serves",
            "requires",
            "handles",
            "Exec",
        ]
        {
            assert_eq!(
                in_entry(&std::format!("{key} = x")),
                refused(4, ErrorKind::UnknownKey),
                "{key}"
            );
        }
    }

    // Defect caught: a path in someone's storage, a grant or a device's
    // capability taken in a field's value.
    #[test]
    fn each_forbidden_token_is_refused_by_name()
    {
        let storage = ErrorKind::Forbidden(Forbidden::StoragePath);
        for line in [
            "hidden = /yes",
            "asks = /files",
            "asks = files/x",
            "views = org.a/b",
            "compat = /tmp",
            "provides-compat = /etc/x",
        ]
        {
            let got = if line.starts_with("provides")
            {
                decode(line)
            }
            else
            {
                in_entry(line)
            };
            assert_eq!(got.map_err(|error| error.kind), Err(storage));
        }
        assert_eq!(
            in_entry("asks = files namespace:grant"),
            refused(4, ErrorKind::Forbidden(Forbidden::Grant))
        );
        assert_eq!(
            in_entry("asks = logd.query:grant"),
            refused(4, ErrorKind::Forbidden(Forbidden::Grant))
        );
        assert_eq!(
            in_entry("asks = devmgr.block"),
            refused(4, ErrorKind::Forbidden(Forbidden::DeviceClass))
        );
        assert_eq!(decode("entry = /a"), refused(1, storage));
        assert_eq!(decode("entry = a\nexec = /bin/tool"), refused(2, storage));
    }

    // Defect caught: the shared reader of one ask taking what the decoder
    // refuses in `asks`, so a reader of asks outside a manifest could take
    // a path, a grant or a device's capability.
    #[test]
    fn the_ask_reader_refuses_what_asks_refuses()
    {
        assert_eq!(ask(b"files"), Ok(Ask::Files));
        assert_eq!(ask(b"volume:media"), Ok(Ask::Volume(b"media")));
        assert_eq!(ask(b"logd.query"), Ok(Ask::Capability(b"logd.query")));
        assert_eq!(
            ask(b"/files"),
            Err(Refusal::Forbidden(Forbidden::StoragePath))
        );
        assert_eq!(
            ask(b"files/x"),
            Err(Refusal::Forbidden(Forbidden::StoragePath))
        );
        assert_eq!(
            ask(b"files:grant"),
            Err(Refusal::Forbidden(Forbidden::Grant))
        );
        assert_eq!(
            ask(b"devmgr.block"),
            Err(Refusal::Forbidden(Forbidden::DeviceClass))
        );
        assert_eq!(ask(b"files home"), Err(Refusal::Form));
    }

    // Defect caught: a value out of its field's form, a repeated or
    // unordered token, or an empty list taken.
    #[test]
    fn a_value_out_of_form_or_order_is_refused()
    {
        let value = |field| ErrorKind::Value(field);
        assert_eq!(in_entry("asks ="), refused(4, value(Field::Asks)));
        assert_eq!(
            in_entry("asks = files files"),
            refused(4, ErrorKind::Order(Field::Asks))
        );
        assert_eq!(
            in_entry("asks = temp files"),
            refused(4, ErrorKind::Order(Field::Asks))
        );
        assert_eq!(in_entry("asks = logd"), refused(4, value(Field::Asks)));
        assert_eq!(
            in_entry("asks = logd..query"),
            refused(4, value(Field::Asks))
        );
        assert_eq!(
            in_entry("asks = Logd.query"),
            refused(4, value(Field::Asks))
        );
        assert_eq!(in_entry("asks = volume:"), refused(4, value(Field::Asks)));
        assert_eq!(in_entry("asks = space:A"), refused(4, value(Field::Asks)));
        let long = std::format!("asks = a.{}", "b".repeat(CAPABILITY_MAX - 1));
        assert_eq!(in_entry(&long), refused(4, value(Field::Asks)));
        let longest = std::format!("asks = a.{}", "b".repeat(CAPABILITY_MAX - 2));
        in_entry(&longest).unwrap();
        assert_eq!(in_entry("hidden = true"), refused(4, value(Field::Hidden)));
        assert_eq!(in_entry("callers = all"), refused(4, value(Field::Callers)));
        assert_eq!(in_entry("compat = usr"), refused(4, value(Field::Compat)));
        assert_eq!(in_entry("views = example"), refused(4, value(Field::Views)));
        assert_eq!(
            decode("provides-compat = lib/x"),
            refused(1, value(Field::ProvidesCompat))
        );
        assert_eq!(
            decode("provides-compat = share/x/y"),
            refused(1, value(Field::ProvidesCompat))
        );
        assert_eq!(
            decode("entry = A\nexec = a\npresents = none"),
            refused(1, value(Field::Entry))
        );
        assert_eq!(
            decode("entry = a\nexec = a b\npresents = none"),
            refused(2, value(Field::Exec))
        );
    }

    // Defect caught: an app's field taken among the entries, an entry's
    // before the first, a field stated twice, an entry with no executable,
    // or entries out of order, so two readers could take different entries.
    #[test]
    fn the_structure_is_refused_where_it_breaks()
    {
        assert_eq!(
            decode("exec = a"),
            refused(1, ErrorKind::Placement(Field::Exec))
        );
        assert_eq!(
            decode("entry = a\nexec = a\npresents = none\ngroups = a.b"),
            refused(4, ErrorKind::Placement(Field::Groups))
        );
        assert_eq!(
            decode("groups = a.b\ngroups = a.c"),
            refused(2, ErrorKind::DuplicateKey(Field::Groups))
        );
        assert_eq!(
            in_entry("exec = b"),
            refused(4, ErrorKind::DuplicateKey(Field::Exec))
        );
        assert_eq!(
            decode("entry = a\npresents = none\nentry = b"),
            refused(1, ErrorKind::Missing(Field::Exec))
        );
        assert_eq!(
            decode("\nentry = a\nexec = a"),
            refused(2, ErrorKind::Missing(Field::Presents))
        );
        assert_eq!(
            decode("entry = b\nexec = a\npresents = none\nentry = a\nexec = a\npresents = none"),
            refused(4, ErrorKind::Order(Field::Entry))
        );
        assert_eq!(
            decode("entry = a\nexec = a\npresents = none\nentry = a\nexec = a\npresents = none"),
            refused(4, ErrorKind::Order(Field::Entry))
        );
        assert_eq!(decode("entry a"), refused(1, ErrorKind::MissingEquals));
        assert_eq!(
            decode("# only\n\n"),
            Ok(Manifest {
                text: "# only\n\n",
                groups: Tokens::new(&[]),
                provides_compat: Tokens::new(&[]),
                entry_count: 0
            })
        );
    }

    // Defect caught: a byte outside the text set, or a manifest past the
    // bound, taken; or the line of a refused byte miscounted.
    #[test]
    fn the_text_is_refused_outside_its_set_and_bound()
    {
        assert_eq!(
            Manifest::decode(b"entry = a\n\xc3\xa9"),
            refused(2, ErrorKind::NotAscii)
        );
        assert_eq!(Manifest::decode(b"# \0"), refused(1, ErrorKind::NotAscii));
        assert_eq!(Manifest::decode(b"\x7f"), refused(1, ErrorKind::NotAscii));
        let mut long = std::vec![b'#'; MANIFEST_MAX];
        Manifest::decode(&long).unwrap();
        long.push(b'#');
        assert_eq!(Manifest::decode(&long), refused(0, ErrorKind::TooLong));
    }

    // Defect caught: more entries or groups taken than the seal's one-byte
    // count holds, so a count the decoder took would not fit a seal.
    #[test]
    fn the_entries_and_groups_are_bounded_by_the_seals_counts()
    {
        let entries = |count: usize| {
            let mut text = std::string::String::new();
            for at in 0..count
            {
                text.push_str("entry = e");
                std::fmt::Write::write_fmt(&mut text, format_args!("{at:03}")).unwrap();
                text.push_str("\nexec = a\npresents = none\n");
            }
            text
        };
        let most = entries(ENTRIES_MAX);
        assert_eq!(
            Manifest::decode(most.as_bytes()).unwrap().entry_count(),
            ENTRIES_MAX
        );
        let over = entries(ENTRIES_MAX + 1);
        assert_eq!(
            Manifest::decode(over.as_bytes()),
            refused(3 * ENTRIES_MAX + 1, ErrorKind::TooMany(Field::Entry))
        );
        let groups = |count: usize| {
            let names: std::vec::Vec<std::string::String> =
                (0..count).map(|at| std::format!("a.g{at:03}")).collect();
            std::format!("groups = {}", names.join(" "))
        };
        Manifest::decode(groups(GROUPS_MAX).as_bytes()).unwrap();
        assert_eq!(
            Manifest::decode(groups(GROUPS_MAX + 1).as_bytes()),
            refused(1, ErrorKind::TooMany(Field::Groups))
        );
    }

    // Defect caught: a bound out of step with the one it is taken from: a
    // manifest procmgr can return refused, or a capability svcmgr can name.
    #[test]
    fn the_bounds_are_those_they_are_taken_from()
    {
        assert_eq!(MANIFEST_MAX as u64, ipc::procmgr_labels::READ_VERIFIED_MAX);
        assert_eq!(CAPABILITY_MAX, ipc::svcmgr_labels::NAME_MAX);
    }

    /// The seal of `FULL`'s app with `change` applied to its entries and
    /// groups.
    fn agreement(
        change: impl FnOnce(
            &mut std::vec::Vec<objsig::app::Entry<'static>>,
            &mut std::vec::Vec<&'static [u8]>,
        ),
    ) -> Result<(), Disagreement<'static>>
    {
        let entry = |name: &'static [u8], exec: &'static [u8], presents| objsig::app::Entry {
            name,
            exec,
            presents,
            callers: Callers::Leader,
            hidden: false,
            runs_unsealed: true,
            interpreter: false,
            interpreted: None,
        };
        let mut entries = std::vec![
            objsig::app::Entry {
                callers: Callers::Any,
                hidden: true,
                interpreter: true,
                ..entry(b"tool", b"bin/tool", Presents::Terminal)
            },
            entry(b"viewer", b"bin/viewer", Presents::Display),
        ];
        let mut groups: std::vec::Vec<&'static [u8]> =
            std::vec![b"org.example.shared", b"org.example.tools"];
        change(&mut entries, &mut groups);
        let spec = SealSpec {
            library: false,
            identifier: b"org.example.app",
            version: b"1.0",
            groups: &groups,
            entries: &entries,
            contents: ContentsSpec::Inline(&[]),
        };
        let out = std::boxed::Box::leak(std::vec![0u8; ROOT_MAX].into_boxed_slice());
        let len = encode_root(&spec, out).unwrap();
        let seal = Seal::parse(&out[..len]).unwrap();
        agree(&decode(FULL).unwrap(), &seal)
    }

    // Defect caught: a manifest that disagrees with its seal on a compared
    // field taken, or one that agrees refused over a field the seal alone
    // states (`runs-unsealed`).
    #[test]
    fn a_manifest_that_disagrees_with_its_seal_is_refused()
    {
        assert_eq!(agreement(|_, _| {}), Ok(()));
        assert_eq!(
            agreement(|_, groups| {
                groups.pop();
            }),
            Err(Disagreement::Groups)
        );
        assert_eq!(
            agreement(|entries, _| {
                entries.pop();
            }),
            Err(Disagreement::ExtraEntry(b"viewer"))
        );
        assert_eq!(
            agreement(|entries, _| {
                entries.remove(0);
            }),
            Err(Disagreement::ExtraEntry(b"tool"))
        );
        assert_eq!(
            agreement(|entries, _| entries.push(objsig::app::Entry {
                name: b"zz",
                ..entries[1]
            })),
            Err(Disagreement::MissingEntry(b"zz"))
        );
        assert_eq!(
            agreement(|entries, _| entries.insert(
                0,
                objsig::app::Entry {
                    name: b"a",
                    ..entries[1]
                }
            )),
            Err(Disagreement::MissingEntry(b"a"))
        );
        assert_eq!(
            agreement(|entries, _| entries[1].exec = b"bin/other"),
            Err(Disagreement::Exec(b"viewer"))
        );
        assert_eq!(
            agreement(|entries, _| entries[1].presents = Presents::None),
            Err(Disagreement::Presents(b"viewer"))
        );
        assert_eq!(
            agreement(|entries, _| entries[0].hidden = false),
            Err(Disagreement::Hidden(b"tool"))
        );
        assert_eq!(
            agreement(|entries, _| entries[0].callers = Callers::Leader),
            Err(Disagreement::Callers(b"tool"))
        );
        assert_eq!(
            agreement(|entries, _| entries[0].interpreter = false),
            Err(Disagreement::Interpreter(b"tool"))
        );
    }
}
