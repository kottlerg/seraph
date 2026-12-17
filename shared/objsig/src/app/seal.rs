// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/seal.rs

//! The seal: an app's signed listing (docs/signing.md § Seals and Sets), the
//! body of a signed object whose record holds the app role alone under the
//! app's identifier.
//!
//! Seal root, at most [`ROOT_MAX`] bytes: the tag `seraph/seal/v2` (16
//! bytes, NUL-padded), `flags` (u8: bit 0 `library`), the identifier, the
//! version, `group_count` (u8) and the groups, strictly ascending,
//! `entry_count` (u8) and the entries, strictly ascending by name, then the
//! contents ([`super::listing`]) of file lines, and nothing after.
//!
//! Entry: the name, the executable's relative path, `presents` (u8:
//! 1 `terminal`, 2 `display`, 3 `none`), `callers` (u8: 1 `leader`, 2
//! `any`), `flags` (u8: bit 0 `hidden`, 1 `runs-unsealed`, 2
//! `interpreter`, 3 interpreted), and for an interpreted entry its
//! interpreter: the root pin (64 bytes), the identifier, the entry name.
//!
//! Line: the relative path, the role (u8: the number of [`Role::Program`]
//! or [`Role::Data`]), the length (u64), the file's SHA-512 (64 bytes), and
//! for a file over one block ([`tree::BLOCK_LEN`]), whatever its role, the
//! root of its hash tree ([`tree`], 64 bytes). Lines are keyed by path.
//!
//! A sub-listing of lines begins with the tag `seraph/seal/lst`.

use super::listing::{self, Contents, ContentsSpec, Item, Location, Put, ROOT_MAX, Reference};
use super::{
    AppError, Digest, Element, List, StringRules, Strings, TAG_LEN, expect_tag, ident, put_string,
    put_strings, read_strings, sealed, string, string_len, tree,
};
use crate::enrol::Pin;
use crate::trailer;
use crate::wire::{Reader, Writer};
use crate::{EncodeError, Role};

/// The domain tag of a seal root.
pub const SEAL_TAG: [u8; TAG_LEN] = *b"seraph/seal/v2\0\0";

/// The domain tag of a sub-listing of a seal's lines.
pub const SEAL_LISTING_TAG: [u8; TAG_LEN] = *b"seraph/seal/lst\0";

/// The longest record a seal's trailer holds: its header, signed attributes
/// naming a name of at most [`crate::NAME_MAX`] bytes (an identifier is at
/// most [`ident::IDENTIFIER_MAX`]), the longest chain of certificates, and
/// the signature.
const SEAL_RECORD_MAX: usize = trailer::RECORD_HEADER_LEN
    + crate::attrs::FIXED_LEN
    + crate::NAME_MAX
    + trailer::MAX_CERTIFICATES * crate::cert::MAX_LEN
    + trailer::SIGNATURE_LEN;

/// The longest seal object, root and trailer: a root of [`ROOT_MAX`] bytes
/// and a trailer of [`trailer::MAX_RECORDS`] records of at most
/// [`SEAL_RECORD_MAX`] bytes each, about 160 KiB. A longer object is no seal
/// a verifier admits, so a reader reads no more of one.
pub const SEAL_OBJECT_MAX: usize =
    ROOT_MAX + trailer::FOOTER_LEN + trailer::MAX_RECORDS as usize * SEAL_RECORD_MAX;

/// The seal root's flag of a library.
const LIBRARY: u8 = 1;

/// An entry's flag `hidden`.
const HIDDEN: u8 = 1;
/// An entry's flag `runs-unsealed`.
const RUNS_UNSEALED: u8 = 1 << 1;
/// An entry's flag `interpreter`.
const INTERPRETER: u8 = 1 << 2;
/// An entry's flag of an interpreted entry, which names its interpreter.
const INTERPRETED: u8 = 1 << 3;
/// Every flag an entry defines.
const ENTRY_FLAGS: u8 = HIDDEN | RUNS_UNSEALED | INTERPRETER | INTERPRETED;

/// The role of a file a line names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineRole
{
    /// A program: an entry's executable is one.
    Program,
    /// Data.
    Data,
}

impl LineRole
{
    /// The role of the line's role byte: the number of [`Role::Program`] or
    /// [`Role::Data`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self>
    {
        if value == Role::Program as u8
        {
            Some(Self::Program)
        }
        else if value == Role::Data as u8
        {
            Some(Self::Data)
        }
        else
        {
            None
        }
    }

    /// The line's role byte.
    #[must_use]
    pub const fn to_u8(self) -> u8
    {
        match self
        {
            Self::Program => Role::Program as u8,
            Self::Data => Role::Data as u8,
        }
    }
}

/// A file line: one file of the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line<'a>
{
    /// The file's path, relative to the app's directory ([`ident::is_path`]).
    pub path: &'a [u8],
    /// The file's role.
    pub role: LineRole,
    /// The file's length in bytes.
    pub length: u64,
    /// The SHA-512 of the file.
    pub digest: &'a Digest,
    /// The root of the file's hash tree ([`tree`]): present exactly when
    /// [`Line::has_tree`] holds.
    pub tree: Option<&'a Digest>,
}

impl<'a> Line<'a>
{
    /// Whether a line of a file of `length` bytes carries a hash tree: a
    /// file over one block, whatever its role, so every reader of a longer
    /// file checks each block alone.
    #[must_use]
    pub const fn has_tree(length: u64) -> bool
    {
        length > tree::BLOCK_LEN as u64
    }

    /// The line, when it may be an entry's executable: a program.
    ///
    /// # Errors
    ///
    /// [`AppError::ExecRole`] for a line of another role.
    pub const fn executable(self) -> Result<Self, AppError>
    {
        match self.role
        {
            LineRole::Program => Ok(self),
            LineRole::Data => Err(AppError::ExecRole),
        }
    }

    /// Read a line at `reader`.
    ///
    /// The refusals, in order: `Truncated` or `Path` for the path,
    /// `Truncated` or `LineRole` for the role, `Truncated` for the length,
    /// the digest and the tree root.
    pub(crate) fn read_at(reader: &mut Reader<'a>) -> Result<Self, AppError>
    {
        let path = string(reader).ok_or(AppError::Truncated)?;
        if !ident::is_path(path)
        {
            return Err(AppError::Path);
        }
        let role = reader.u8().ok_or(AppError::Truncated)?;
        let role = LineRole::from_u8(role).ok_or(AppError::LineRole)?;
        let length = reader.u64().ok_or(AppError::Truncated)?;
        let digest = reader.array_ref().ok_or(AppError::Truncated)?;
        let tree = if Self::has_tree(length)
        {
            Some(reader.array_ref().ok_or(AppError::Truncated)?)
        }
        else
        {
            None
        };
        Ok(Self {
            path,
            role,
            length,
            digest,
            tree,
        })
    }
}

impl<'a> Item<'a> for Line<'a>
{
    const LISTING_TAG: [u8; TAG_LEN] = SEAL_LISTING_TAG;

    fn read(bytes: &mut &'a [u8]) -> Result<Self, AppError>
    {
        let mut reader = Reader::new(bytes);
        let line = Self::read_at(&mut reader)?;
        *bytes = reader.rest();
        Ok(line)
    }

    fn key(&self) -> &'a [u8]
    {
        self.path
    }

    fn is_key(key: &[u8]) -> bool
    {
        ident::is_path(key)
    }
}

impl Put for Line<'_>
{
    fn put(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>
    {
        if self.tree.is_some() != Self::has_tree(self.length)
        {
            return Err(EncodeError::App);
        }
        put_string(writer, self.path)?;
        writer.put(&[self.role.to_u8()])?;
        writer.put(&self.length.to_le_bytes())?;
        writer.put(self.digest)?;
        self.tree.map_or(Ok(()), |root| writer.put(root))
    }

    fn encoded_len(&self) -> usize
    {
        // The role, the length and the digest.
        let fixed = 1usize.saturating_add(8).saturating_add(64);
        let tree = if self.tree.is_some() { 64 } else { 0 };
        string_len(self.path)
            .saturating_add(fixed)
            .saturating_add(tree)
    }
}

/// How an entry meets a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presents
{
    /// `terminal`.
    Terminal = 1,
    /// `display`.
    Display = 2,
    /// `none`.
    None = 3,
}

impl Presents
{
    /// The value of `presents`'s byte.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self>
    {
        match value
        {
            1 => Some(Self::Terminal),
            2 => Some(Self::Display),
            3 => Some(Self::None),
            _ => None,
        }
    }
}

/// Who may launch an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callers
{
    /// `leader`, the default: the session's leader alone.
    Leader = 1,
    /// `any`: the session's leader or a process of one of its jobs.
    Any = 2,
}

impl Callers
{
    /// The value of `callers`'s byte.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self>
    {
        match value
        {
            1 => Some(Self::Leader),
            2 => Some(Self::Any),
            _ => None,
        }
    }
}

/// The interpreter an interpreted entry names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interpreter<'a>
{
    /// The pin of the root the interpreter's app chains to.
    pub pin: &'a Pin,
    /// The interpreter's app's identifier.
    pub identifier: &'a [u8],
    /// The interpreter's entry name in its app.
    pub entry: &'a [u8],
}

/// An entry: a named way to run the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a>
{
    /// The entry's name ([`ident::is_entry_name`]).
    pub name: &'a [u8],
    /// The path of the entry's executable, a program line of the seal.
    pub exec: &'a [u8],
    /// How the entry meets a person.
    pub presents: Presents,
    /// Who may launch the entry.
    pub callers: Callers,
    /// `hidden`: the entry is in no listing.
    pub hidden: bool,
    /// `runs-unsealed`: the entry may create unsealed agents.
    pub runs_unsealed: bool,
    /// `interpreter`: other apps' scripts may name the entry as their
    /// interpreter.
    pub interpreter: bool,
    /// The interpreter of an interpreted entry.
    pub interpreted: Option<Interpreter<'a>>,
}

impl<'a> Entry<'a>
{
    /// Read an entry at `reader`.
    ///
    /// The refusals, in order: `Truncated` or `EntryName` for the name,
    /// `Truncated` or `Exec` for the executable, `Truncated` or
    /// `Presents`, `Truncated` or `Callers`, `Truncated` or `Flags`, then
    /// for an interpreted entry `Truncated` for the pin and `Truncated` or
    /// `Interpreter` for the identifier and the entry name.
    pub(crate) fn read_at(reader: &mut Reader<'a>) -> Result<Self, AppError>
    {
        let name = string(reader).ok_or(AppError::Truncated)?;
        if !ident::is_entry_name(name)
        {
            return Err(AppError::EntryName);
        }
        let exec = string(reader).ok_or(AppError::Truncated)?;
        if !ident::is_path(exec)
        {
            return Err(AppError::Exec);
        }
        let presents = reader.u8().ok_or(AppError::Truncated)?;
        let presents = Presents::from_u8(presents).ok_or(AppError::Presents)?;
        let callers = reader.u8().ok_or(AppError::Truncated)?;
        let callers = Callers::from_u8(callers).ok_or(AppError::Callers)?;
        let flags = reader.u8().ok_or(AppError::Truncated)?;
        if flags & !ENTRY_FLAGS != 0
        {
            return Err(AppError::Flags);
        }
        let interpreted = if flags & INTERPRETED == 0
        {
            None
        }
        else
        {
            Some(read_interpreter(reader)?)
        };
        Ok(Self {
            name,
            exec,
            presents,
            callers,
            hidden: flags & HIDDEN != 0,
            runs_unsealed: flags & RUNS_UNSEALED != 0,
            interpreter: flags & INTERPRETER != 0,
            interpreted,
        })
    }

    /// The entry's flags byte.
    const fn flags(&self) -> u8
    {
        let mut flags = 0;
        if self.hidden
        {
            flags |= HIDDEN;
        }
        if self.runs_unsealed
        {
            flags |= RUNS_UNSEALED;
        }
        if self.interpreter
        {
            flags |= INTERPRETER;
        }
        if self.interpreted.is_some()
        {
            flags |= INTERPRETED;
        }
        flags
    }

    /// Write the entry.
    fn put(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>
    {
        put_string(writer, self.name)?;
        put_string(writer, self.exec)?;
        writer.put(&[self.presents as u8, self.callers as u8, self.flags()])?;
        let Some(interpreter) = self.interpreted
        else
        {
            return Ok(());
        };
        writer.put(interpreter.pin)?;
        put_string(writer, interpreter.identifier)?;
        put_string(writer, interpreter.entry)
    }

    /// Whether the entry is in the app's listing of command names: an
    /// unhidden `terminal` or `none` entry.
    #[must_use]
    pub const fn is_command(&self) -> bool
    {
        !self.hidden && matches!(self.presents, Presents::Terminal | Presents::None)
    }
}

/// Read an interpreter triple at `reader`.
fn read_interpreter<'a>(reader: &mut Reader<'a>) -> Result<Interpreter<'a>, AppError>
{
    let pin = reader.array_ref().ok_or(AppError::Truncated)?;
    let identifier = string(reader).ok_or(AppError::Truncated)?;
    if !ident::is_identifier(identifier)
    {
        return Err(AppError::Interpreter);
    }
    let entry = string(reader).ok_or(AppError::Truncated)?;
    if !ident::is_entry_name(entry)
    {
        return Err(AppError::Interpreter);
    }
    Ok(Interpreter {
        pin,
        identifier,
        entry,
    })
}

/// A seal's entries, in name order.
pub type Entries<'a> = List<'a, Entry<'a>>;

impl sealed::Sealed for Entry<'_> {}

impl<'a> Element<'a> for Entry<'a>
{
    fn read_element(bytes: &mut &'a [u8]) -> Option<Self>
    {
        let mut reader = Reader::new(bytes);
        let entry = Entry::read_at(&mut reader).ok()?;
        *bytes = reader.rest();
        Some(entry)
    }
}

/// Read `count` entries at `reader`, strictly ascending by name.
fn read_entries<'a>(reader: &mut Reader<'a>, count: usize) -> Result<Entries<'a>, AppError>
{
    let start = reader.rest();
    let mut last = None;
    for _ in 0..count
    {
        let entry = Entry::read_at(reader)?;
        last = Some(listing::follows(last, entry.name, AppError::EntryOrder)?);
    }
    let used = start.len().saturating_sub(reader.rest().len());
    Ok(List::new(start.get(..used).unwrap_or_default(), count))
}

/// The rules of a seal's groups.
const GROUPS: StringRules = StringRules {
    form: ident::is_identifier,
    malformed: AppError::Group,
    disordered: AppError::GroupOrder,
};

/// A parsed seal root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seal<'a>
{
    /// `library`: the app is marked a library, for presentation only.
    pub library: bool,
    /// The app's identifier ([`ident::is_identifier`]).
    pub identifier: &'a [u8],
    /// The app's version ([`ident::is_version`]).
    pub version: &'a [u8],
    groups: Strings<'a>,
    entries: Entries<'a>,
    /// The file lines, inline or by sub-listing.
    pub contents: Contents<'a, Line<'a>>,
}

impl<'a> Seal<'a>
{
    /// Parse `body`, the body of a verified seal, as a seal root.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of the first rule `body` breaks, in this order:
    /// `RootLength` (past [`ROOT_MAX`]); `Truncated` or `Tag`; `Truncated`
    /// or `Flags`; `Truncated` or `Identifier`; `Truncated` or `Version`;
    /// the group count, then each group's `Truncated`, `Group` or
    /// `GroupOrder`; the entry count, then each entry's error
    /// ([`Entry`]'s order) or `EntryOrder`; the contents' error
    /// ([`Contents`]); then `Trailing`.
    pub fn parse(body: &'a [u8]) -> Result<Self, AppError>
    {
        if body.len() > ROOT_MAX
        {
            return Err(AppError::RootLength);
        }
        let mut reader = Reader::new(body);
        expect_tag(&mut reader, &SEAL_TAG)?;
        let flags = reader.u8().ok_or(AppError::Truncated)?;
        if flags & !LIBRARY != 0
        {
            return Err(AppError::Flags);
        }
        let identifier = string(&mut reader).ok_or(AppError::Truncated)?;
        if !ident::is_identifier(identifier)
        {
            return Err(AppError::Identifier);
        }
        let version = string(&mut reader).ok_or(AppError::Truncated)?;
        if !ident::is_version(version)
        {
            return Err(AppError::Version);
        }
        let group_count = reader.u8().ok_or(AppError::Truncated)?;
        let groups = read_strings(&mut reader, usize::from(group_count), &GROUPS)?;
        let entry_count = reader.u8().ok_or(AppError::Truncated)?;
        let entries = read_entries(&mut reader, usize::from(entry_count))?;
        let contents = Contents::read(&mut reader)?;
        if !reader.rest().is_empty()
        {
            return Err(AppError::Trailing);
        }
        Ok(Self {
            library: flags & LIBRARY != 0,
            identifier,
            version,
            groups,
            entries,
            contents,
        })
    }

    /// The groups, ascending.
    #[must_use]
    pub const fn groups(&self) -> Strings<'a>
    {
        self.groups
    }

    /// The entries, ascending by name.
    #[must_use]
    pub const fn entries(&self) -> Entries<'a>
    {
        self.entries
    }

    /// The entry named `name`.
    #[must_use]
    pub fn entry(&self, name: &[u8]) -> Option<Entry<'a>>
    {
        self.entries().iter().find(|entry| entry.name == name)
    }

    /// Where the line of `path` is ([`Contents::locate`]). The line of an
    /// entry's executable is a program line: [`Line::executable`].
    #[must_use]
    pub fn locate(&self, path: &[u8]) -> Location<'a, Line<'a>>
    {
        self.contents.locate(path)
    }

    /// The app's command names, the set row's listing: the names of its
    /// unhidden `terminal` and `none` entries, ascending.
    pub fn commands(&self) -> impl Iterator<Item = &'a [u8]> + use<'a>
    {
        self.entries()
            .iter()
            .filter(Entry::is_command)
            .map(|entry| entry.name)
    }

    /// Whether the app has an unhidden `display` entry, which the set row
    /// records.
    #[must_use]
    pub fn displays(&self) -> bool
    {
        self.entries()
            .iter()
            .any(|entry| !entry.hidden && entry.presents == Presents::Display)
    }
}

/// A seal root an encoder writes.
#[derive(Clone, Copy, Debug)]
pub struct SealSpec<'s>
{
    /// `library`.
    pub library: bool,
    /// The identifier.
    pub identifier: &'s [u8],
    /// The version.
    pub version: &'s [u8],
    /// The groups, ascending.
    pub groups: &'s [&'s [u8]],
    /// The entries, ascending by name.
    pub entries: &'s [Entry<'s>],
    /// The lines, inline, or the references to their sub-listings.
    pub contents: ContentsSpec<'s, Line<'s>>,
}

/// Encode `spec` as a seal root into `out`; the number of bytes written.
///
/// # Errors
///
/// [`EncodeError::BufferTooSmall`] when `out` is too short,
/// [`EncodeError::TooLong`] when a string or a count does not fit its
/// field, [`EncodeError::App`] when the root would not parse
/// ([`Seal::parse`]) or a line's tree root is present against
/// [`Line::has_tree`].
pub fn encode_root(spec: &SealSpec<'_>, out: &mut [u8]) -> Result<usize, EncodeError>
{
    let mut writer = Writer::new(out);
    writer.put(&SEAL_TAG)?;
    writer.put(&[if spec.library { LIBRARY } else { 0 }])?;
    put_string(&mut writer, spec.identifier)?;
    put_string(&mut writer, spec.version)?;
    put_strings(&mut writer, spec.groups)?;
    let entry_count = u8::try_from(spec.entries.len()).map_err(|_| EncodeError::TooLong)?;
    writer.put(&[entry_count])?;
    spec.entries
        .iter()
        .try_for_each(|entry| entry.put(&mut writer))?;
    listing::put_contents(&mut writer, &spec.contents)?;
    let len = writer.len();
    let written = out.get(..len).ok_or(EncodeError::BufferTooSmall)?;
    Seal::parse(written).map_err(|_| EncodeError::App)?;
    Ok(len)
}

/// Encode `lines` as a sub-listing into `out`; the number of bytes
/// written. Its reference is (the first line's path, the length written,
/// the SHA-512 of the bytes written).
///
/// # Errors
///
/// As [`encode_root`]; [`EncodeError::App`] too when `lines` is empty or
/// the sub-listing would be longer than [`listing::LISTING_MAX`].
pub fn encode_listing(lines: &[Line<'_>], out: &mut [u8]) -> Result<usize, EncodeError>
{
    let len = listing::put_listing(lines, &SEAL_LISTING_TAG, out)?;
    let first = lines.first().ok_or(EncodeError::App)?;
    let written = out.get(..len).ok_or(EncodeError::BufferTooSmall)?;
    let reference = Reference {
        first: first.path,
        len: u32::try_from(len).map_err(|_| EncodeError::App)?,
        digest: &[0; 64],
    };
    listing::Listing::<Line<'_>>::parse(written, &reference, None).map_err(|_| EncodeError::App)?;
    Ok(len)
}

/// The number of lines from the front of `lines` that one sub-listing holds
/// when packed greedily.
#[must_use]
pub fn listing_fit(lines: &[Line<'_>]) -> usize
{
    listing::fit(lines)
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec::Vec;

    use super::*;
    use crate::app::{LISTING_MAX, Listing};

    const DIGEST: Digest = [7; 64];
    const PIN: Pin = [9; 64];

    /// A line of `path`, `role` and `length`, with a tree root when it
    /// carries one.
    fn line(path: &'static [u8], role: LineRole, length: u64) -> Line<'static>
    {
        Line {
            path,
            role,
            length,
            digest: &DIGEST,
            tree: Line::has_tree(length).then_some(&DIGEST),
        }
    }

    /// The lines of the sample app, ascending.
    fn lines() -> [Line<'static>; 3]
    {
        [
            line(b"bin/tool", LineRole::Program, 100),
            line(b"lib/big.dat", LineRole::Data, 5000),
            line(b"share/a.txt", LineRole::Data, 10),
        ]
    }

    /// A `terminal` entry named `name` that runs `exec`.
    fn entry(name: &'static [u8], exec: &'static [u8]) -> Entry<'static>
    {
        Entry {
            name,
            exec,
            presents: Presents::Terminal,
            callers: Callers::Leader,
            hidden: false,
            runs_unsealed: false,
            interpreter: false,
            interpreted: None,
        }
    }

    /// The seal of `org.example.app` in the group `org.example.shared`.
    fn spec<'s>(entries: &'s [Entry<'s>], contents: ContentsSpec<'s, Line<'s>>) -> SealSpec<'s>
    {
        SealSpec {
            library: false,
            identifier: b"org.example.app",
            version: b"1.0",
            groups: &[b"org.example.shared"],
            entries,
            contents,
        }
    }

    fn encoded(spec: &SealSpec<'_>) -> Vec<u8>
    {
        let mut out = [0u8; 4096];
        let len = encode_root(spec, &mut out).unwrap();
        out[..len].to_vec()
    }

    /// `bytes` with its one occurrence of `from` replaced by `to`, of the
    /// same length.
    fn patched(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8>
    {
        let at = bytes
            .windows(from.len())
            .position(|window| window == from)
            .unwrap();
        let mut out = bytes.to_vec();
        out[at..at + to.len()].copy_from_slice(to);
        out
    }

    // Defect caught: a field of a seal read at another place than it was
    // written, or an entry or a line not found where the seal holds it.
    #[test]
    fn a_seal_reads_back_as_written()
    {
        let lines = lines();
        let interpreted = Entry {
            interpreted: Some(Interpreter {
                pin: &PIN,
                identifier: b"org.python.python",
                entry: b"python3",
            }),
            callers: Callers::Any,
            ..entry(b"script", b"bin/tool")
        };
        let entries = [interpreted, entry(b"tool", b"bin/tool")];
        let bytes = encoded(&spec(&entries, ContentsSpec::Inline(&lines)));
        let seal = Seal::parse(&bytes).unwrap();
        assert_eq!(seal.identifier, b"org.example.app");
        assert_eq!(seal.version, b"1.0");
        assert!(!seal.library);
        assert!(seal.groups().iter().eq([&b"org.example.shared"[..]]));
        assert!(seal.entries().iter().eq(entries));
        assert_eq!(seal.entry(b"script"), Some(interpreted));
        assert_eq!(seal.entry(b"other"), None);
        for line in lines
        {
            assert_eq!(seal.locate(line.path), Location::Item(line));
        }
        assert_eq!(seal.locate(b"bin/Tool"), Location::Absent);
    }

    // Defect caught: an entry run from a data file, which no signer signed
    // as code.
    #[test]
    fn an_entrys_executable_is_a_program_line()
    {
        let lines = lines();
        let entries = [entry(b"data", b"share/a.txt"), entry(b"tool", b"bin/tool")];
        let bytes = encoded(&spec(&entries, ContentsSpec::Inline(&lines)));
        let seal = Seal::parse(&bytes).unwrap();
        let exec = |name: &[u8]| match seal.locate(seal.entry(name).unwrap().exec)
        {
            Location::Item(line) => line.executable(),
            Location::Listing { .. } | Location::Absent => panic!("{name:?} has no line"),
        };
        assert_eq!(exec(b"tool"), Ok(lines[0]));
        assert_eq!(exec(b"data"), Err(AppError::ExecRole));
    }

    // Defect caught: a line in a role other than program or data taken, so a
    // seal could list a file a reader would load in a role its signer never
    // granted an app.
    #[test]
    fn a_line_in_another_role_is_refused()
    {
        let lines = [line(b"bin/tool", LineRole::Program, 100)];
        let bytes = encoded(&spec(&[], ContentsSpec::Inline(&lines)));
        let role_at = bytes
            .windows(9)
            .position(|window| window == b"\x08bin/tool")
            .unwrap()
            + 9;
        assert_eq!(bytes[role_at], 6);
        for role in (0..=u8::MAX).filter(|role| !matches!(role, 6 | 7))
        {
            let mut other = bytes.clone();
            other[role_at] = role;
            assert_eq!(Seal::parse(&other), Err(AppError::LineRole), "role {role}");
        }
    }

    // Defect caught: an identifier of one component taken in a place a seal
    // reads one, so an app could take a fixed name of one component.
    #[test]
    fn an_identifier_of_one_component_is_refused_where_a_seal_reads_one()
    {
        let lines = lines();
        let entries = [Entry {
            interpreted: Some(Interpreter {
                pin: &PIN,
                identifier: b"ee.ff",
                entry: b"run",
            }),
            ..entry(b"tool", b"bin/tool")
        }];
        let seal = SealSpec {
            identifier: b"aa.bb",
            groups: &[b"cc.dd"],
            ..spec(&entries, ContentsSpec::Inline(&lines))
        };
        let bytes = encoded(&seal);
        Seal::parse(&bytes).unwrap();
        for (from, to, refusal) in [
            (&b"aa.bb"[..], &b"aa-bb"[..], AppError::Identifier),
            (b"cc.dd", b"cc-dd", AppError::Group),
            (b"ee.ff", b"ee-ff", AppError::Interpreter),
        ]
        {
            assert_eq!(
                Seal::parse(&patched(&bytes, from, to)),
                Err(refusal),
                "{to:?}"
            );
        }
        let mut out = [0u8; 4096];
        let one = SealSpec {
            identifier: b"app",
            ..seal
        };
        assert_eq!(encode_root(&one, &mut out), Err(EncodeError::App));
    }

    // Defect caught: two lines that name one file of a store that resolves
    // names without regard to letter case, so a reader could check a file
    // against either.
    #[test]
    fn paths_equal_under_case_folding_are_refused()
    {
        let lines = [
            line(b"bin/sool", LineRole::Program, 1),
            line(b"bin/tool", LineRole::Program, 1),
        ];
        let bytes = encoded(&spec(&[], ContentsSpec::Inline(&lines)));
        assert_eq!(
            Seal::parse(&patched(&bytes, b"bin/sool", b"bin/TOOL")),
            Err(AppError::Order)
        );
        let folded = [
            line(b"bin/TOOL", LineRole::Program, 1),
            line(b"bin/tool", LineRole::Program, 1),
        ];
        let mut out = [0u8; 4096];
        assert_eq!(
            encode_root(&spec(&[], ContentsSpec::Inline(&folded)), &mut out),
            Err(EncodeError::App)
        );
    }

    // Defect caught: a file over one block, program or data, listed without
    // its tree, so a reader could not check a block alone, or a tree read
    // for a file that carries none, which shifts every field after it.
    #[test]
    fn a_line_over_a_block_carries_its_tree()
    {
        assert!(Line::has_tree(4097));
        assert!(Line::has_tree(1 << 20));
        assert!(!Line::has_tree(4096));
        for role in [LineRole::Data, LineRole::Program]
        {
            let bare = [Line {
                tree: None,
                ..line(b"big.dat", role, 5000)
            }];
            let mut out = [0u8; 4096];
            assert_eq!(
                encode_root(&spec(&[], ContentsSpec::Inline(&bare)), &mut out),
                Err(EncodeError::App)
            );
        }
        let lines = lines();
        let bytes = encoded(&spec(&[], ContentsSpec::Inline(&lines)));
        Seal::parse(&bytes).unwrap();
        // The data line of 5,000 bytes read as one of 10: its tree root is
        // then read as the next line.
        let short = patched(&bytes, &5000u64.to_le_bytes(), &10u64.to_le_bytes());
        Seal::parse(&short).unwrap_err();
    }

    // Defect caught: a seal of the first form, whose program line over one
    // block carries no tree root, read under the current layout, which would
    // take the next line's bytes as the root: it is refused by its tag, and
    // its lines do not read under the current tag either.
    #[test]
    fn a_seal_of_the_first_form_is_refused_by_its_tag()
    {
        let lines = [
            line(b"bin/tool", LineRole::Program, 5000),
            line(b"share/a.txt", LineRole::Data, 10),
        ];
        let bytes = encoded(&spec(&[], ContentsSpec::Inline(&lines)));
        Seal::parse(&bytes).unwrap();
        // The program line's head: its path, its role and its length; the
        // first form wrote its digest and no root after it.
        let head = [&[8u8][..], b"bin/tool", &[6], &5000u64.to_le_bytes()].concat();
        let at = bytes
            .windows(head.len())
            .position(|window| window == head)
            .unwrap();
        let root_at = at + head.len() + 64;
        let first_form = [&bytes[..root_at], &bytes[root_at + 64..]].concat();
        assert_eq!(
            Seal::parse(&patched(&first_form, b"seraph/seal/v2", b"seraph/seal/v1")),
            Err(AppError::Tag)
        );
        Seal::parse(&first_form).unwrap_err();
    }

    // Defect caught: bytes past the root, a root past its bound, another
    // structure's tag, an undefined flag or contents kind, or a root that
    // lists no sub-listing taken.
    #[test]
    fn a_root_out_of_its_layout_is_refused()
    {
        let lines = lines();
        let bytes = encoded(&spec(&[], ContentsSpec::Inline(&lines)));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(Seal::parse(&trailing), Err(AppError::Trailing));
        assert_eq!(
            Seal::parse(&std::vec![0; ROOT_MAX + 1]),
            Err(AppError::RootLength)
        );
        assert_eq!(
            Seal::parse(&patched(&bytes, b"seraph/seal/v2", b"seraph/seal/v3")),
            Err(AppError::Tag)
        );
        let mut flagged = bytes.clone();
        flagged[TAG_LEN] = 2;
        assert_eq!(Seal::parse(&flagged), Err(AppError::Flags));
        assert_eq!(
            Seal::parse(&bytes[..bytes.len() - 1]),
            Err(AppError::Truncated)
        );
        let contents_at = bytes.len() - (lines.iter().map(Put::encoded_len).sum::<usize>() + 3);
        let mut kind = bytes.clone();
        kind[contents_at] = 2;
        assert_eq!(Seal::parse(&kind), Err(AppError::ContentsKind));
        let none = [&bytes[..contents_at], &[1, 0]].concat();
        assert_eq!(Seal::parse(&none), Err(AppError::ListingCount));
    }

    /// `lines` encoded as a sub-listing, and its reference.
    fn sub_listing(lines: &[Line<'static>]) -> (Vec<u8>, Reference<'static>)
    {
        let mut out = [0u8; 4096];
        let len = encode_listing(lines, &mut out).unwrap();
        let bytes = out[..len].to_vec();
        let digest: &'static Digest =
            std::boxed::Box::leak(std::boxed::Box::new(crypto::sha512(&bytes)));
        let reference = Reference {
            first: lines[0].path,
            len: u32::try_from(len).unwrap(),
            digest,
        };
        (bytes, reference)
    }

    // Defect caught: a line looked up in a sub-listing whose range does not
    // hold it, a sub-listing taken under another's reference or with other
    // bytes than its reference's hash, or one whose range overlaps the next
    // one's, so a key could be listed twice.
    #[test]
    fn lines_in_sub_listings_are_found_through_their_references()
    {
        let lines = lines();
        let (first, first_ref) = sub_listing(&lines[..1]);
        let (second, second_ref) = sub_listing(&lines[1..]);
        let references = [first_ref, second_ref];
        let bytes = encoded(&spec(&[], ContentsSpec::Listings(&references)));
        let seal = Seal::parse(&bytes).unwrap();
        assert_eq!(seal.locate(b"a"), Location::Absent);
        assert_eq!(
            seal.locate(b"bin/tool"),
            Location::Listing {
                index: 0,
                reference: first_ref
            }
        );
        assert_eq!(
            seal.locate(b"share/a.txt"),
            Location::Listing {
                index: 1,
                reference: second_ref
            }
        );
        let listing = Listing::<Line<'_>>::open(&second, &seal.contents, 1).unwrap();
        assert_eq!(listing.get(b"share/a.txt"), Some(lines[2]));
        assert_eq!(listing.get(b"bin/tool"), None);
        assert_eq!(
            Listing::<Line<'_>>::open(&first, &seal.contents, 1),
            Err(AppError::ListingLength)
        );
        assert_eq!(
            Listing::<Line<'_>>::open(&second, &seal.contents, 2),
            Err(AppError::ListingIndex)
        );
        let mut altered = second.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(
            Listing::<Line<'_>>::open(&altered, &seal.contents, 1),
            Err(AppError::ListingHash)
        );

        // A first sub-listing that runs into the second's range.
        let (wide, wide_ref) = sub_listing(&lines[..2]);
        let overlapping = [wide_ref, second_ref];
        let bytes = encoded(&spec(&[], ContentsSpec::Listings(&overlapping)));
        let seal = Seal::parse(&bytes).unwrap();
        assert_eq!(
            Listing::<Line<'_>>::open(&wide, &seal.contents, 0),
            Err(AppError::ListingRange)
        );
        // A sub-listing under a reference that names another first key.
        let shifted = Reference {
            first: b"bin/aaa",
            ..first_ref
        };
        assert_eq!(
            Listing::<Line<'_>>::parse(&first, &shifted, None),
            Err(AppError::ListingRange)
        );
    }

    // Defect caught: the writer's packing that puts more lines in a
    // sub-listing than one verified read holds, or fewer than fit.
    #[test]
    fn a_sub_listing_holds_the_lines_its_packing_gives()
    {
        let names: Vec<&'static [u8]> = (0..1000)
            .map(|index| &*std::format!("file{index:04}").into_bytes().leak())
            .collect();
        let many: Vec<Line<'static>> = names
            .iter()
            .map(|name| line(name, LineRole::Data, 1))
            .collect();
        let fit = listing_fit(&many);
        assert!(fit > 0 && fit < many.len());
        let mut out = std::vec![0u8; LISTING_MAX + 1024];
        let len = encode_listing(&many[..fit], &mut out).unwrap();
        assert!(len <= LISTING_MAX);
        assert_eq!(
            encode_listing(&many[..=fit], &mut out),
            Err(EncodeError::App)
        );
    }

    // Defect caught: a set row's listing that shows a hidden entry or a
    // display entry as a command, or misses an unhidden one.
    #[test]
    fn the_commands_are_the_unhidden_terminal_and_none_entries()
    {
        let lines = lines();
        let entries = [
            entry(b"a", b"bin/tool"),
            Entry {
                presents: Presents::Display,
                ..entry(b"b", b"bin/tool")
            },
            Entry {
                presents: Presents::None,
                hidden: true,
                ..entry(b"c", b"bin/tool")
            },
            Entry {
                presents: Presents::None,
                ..entry(b"d", b"bin/tool")
            },
        ];
        let bytes = encoded(&spec(&entries, ContentsSpec::Inline(&lines)));
        let seal = Seal::parse(&bytes).unwrap();
        assert!(seal.commands().eq([&b"a"[..], b"d"]));
        assert!(seal.displays());
        let hidden = [Entry {
            hidden: true,
            ..entries[1]
        }];
        let bytes = encoded(&spec(&hidden, ContentsSpec::Inline(&lines)));
        assert!(!Seal::parse(&bytes).unwrap().displays());
    }
}

/// The proofs of the steps of a seal's walk: an entry and a line, each read
/// at its offsets on every input up to its bound. The walk's loops, the
/// root's and a sub-listing's, are fuzzed (`objsig-app`); the name forms are
/// proven in `ident`, whose judges these steps call.
#[cfg(kani)]
mod proofs
{
    use crate::property::app as property;

    /// Every input of up to 141 bytes whose path is at most 3 bytes long is
    /// read as the line's reading does:
    /// 141 bytes hold a path of 3 bytes, the role, the length, the digest
    /// and a tree root, so each refusal, a line of each role with and
    /// without a tree, and one cut at each field are reached. The loops are
    /// the path's judge and the reading's split, each at most 4 steps, and
    /// the reading's slice compares.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_line_is_read_at_its_offsets()
    {
        let bytes: [u8; 141] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        kani::assume(property::strings_short(&bytes[..len], &[0]));
        property::line_holds(&bytes[..len]);
    }

    /// Every input of up to 80 bytes whose strings are at most 3 bytes long
    /// each is read as the entry's reading does: 80 bytes hold an
    /// entry with an interpreter, so each refusal of each field, and an
    /// entry cut at each, are reached. The loops are the name forms' judges
    /// and the reading's splits, each at most 4 steps.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_entry_is_read_at_its_offsets()
    {
        let bytes: [u8; 80] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        kani::assume(property::strings_short(&bytes[..len], &[0, 67, 0, 0]));
        property::entry_holds(&bytes[..len]);
    }
}
