// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/seal.rs

//! The seal: an app's signed listing (docs/signing.md § Seals and Sets), the
//! body of a signed object whose record holds the app role alone under the
//! app's identifier.
//!
//! Seal root, at most [`ROOT_MAX`] bytes: the tag `seraph/seal/v1` (16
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
//! for a data file over one block ([`tree::BLOCK_LEN`]) the root of its
//! hash tree ([`tree`], 64 bytes). Lines are keyed by path.
//!
//! A sub-listing of lines begins with the tag `seraph/seal/lst`.

use super::listing::{self, Contents, ContentsSpec, Item, Location, Put, ROOT_MAX, Reference};
use super::{
    AppError, Digest, Element, List, StringRules, Strings, TAG_LEN, expect_tag, ident, put_string,
    put_strings, read_strings, sealed, string, string_len, tree,
};
use crate::enrol::Pin;
use crate::wire::{Reader, Writer};
use crate::{EncodeError, Role};

/// The domain tag of a seal root.
pub const SEAL_TAG: [u8; TAG_LEN] = *b"seraph/seal/v1\0\0";

/// The domain tag of a sub-listing of a seal's lines.
pub const SEAL_LISTING_TAG: [u8; TAG_LEN] = *b"seraph/seal/lst\0";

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
    /// Whether a line of `role` and `length` carries a hash tree: a data
    /// file over one block.
    #[must_use]
    pub const fn has_tree(role: LineRole, length: u64) -> bool
    {
        matches!(role, LineRole::Data) && length > tree::BLOCK_LEN as u64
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
        let tree = if Self::has_tree(role, length)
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
        if self.tree.is_some() != Self::has_tree(self.role, self.length)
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
