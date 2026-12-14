// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/set.rs

//! A set: a signed listing of apps by identifier (docs/signing.md § Seals
//! and Sets), in the shape of a seal. Its role and name follow its scope
//! (docs/signing.md § Scopes); its parse is the same in each.
//!
//! Set root, at most [`ROOT_MAX`] bytes: the tag `seraph/set/v1` (16 bytes,
//! NUL-padded), `sequence` (u64), then the contents ([`super::listing`]) of
//! rows, and nothing after.
//!
//! Row: the identifier, the root pin (64 bytes), the seal hash (64 bytes),
//! `flags` (u8: bit 0 `display`, the app has a `display` entry),
//! `command_count` (u8) and the command names, strictly ascending. Rows are
//! keyed by identifier, so no identifier holds two rows.
//!
//! A sub-listing of rows begins with the tag `seraph/set/lst`.

use super::listing::{self, Contents, ContentsSpec, Item, Location, Put, ROOT_MAX, Reference};
use super::{
    AppError, Digest, StringRules, Strings, TAG_LEN, expect_tag, ident, put_string, put_strings,
    read_strings, string, string_len,
};
use crate::EncodeError;
use crate::enrol::Pin;
use crate::wire::{Reader, Writer};

/// The domain tag of a set root.
pub const SET_TAG: [u8; TAG_LEN] = *b"seraph/set/v1\0\0\0";

/// The domain tag of a sub-listing of a set's rows.
pub const SET_LISTING_TAG: [u8; TAG_LEN] = *b"seraph/set/lst\0\0";

/// A row's flag `display`.
const DISPLAY: u8 = 1;

/// The rules of a row's command names.
const COMMANDS: StringRules = StringRules {
    form: ident::is_entry_name,
    malformed: AppError::Command,
    disordered: AppError::CommandOrder,
};

/// A row: one app of the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<'a>
{
    /// The app's identifier ([`ident::is_identifier`]).
    pub identifier: &'a [u8],
    /// The pin of the root the app's seal chains to.
    pub pin: &'a Pin,
    /// The seal hash: the SHA-512 of the seal's body.
    pub seal_hash: &'a Digest,
    /// Whether the app has a `display` entry.
    pub display: bool,
    /// The app's command names, ascending.
    pub commands: Strings<'a>,
}

impl<'a> Row<'a>
{
    /// Read a row at `reader`.
    ///
    /// The refusals, in order: `Truncated` or `Identifier` for the
    /// identifier, `Truncated` for the pin and the seal hash, `Truncated`
    /// or `Flags`, `Truncated` for the count, then each command name's
    /// `Truncated`, `Command` or `CommandOrder`.
    pub(crate) fn read_at(reader: &mut Reader<'a>) -> Result<Self, AppError>
    {
        let identifier = string(reader).ok_or(AppError::Truncated)?;
        if !ident::is_identifier(identifier)
        {
            return Err(AppError::Identifier);
        }
        let pin = reader.array_ref().ok_or(AppError::Truncated)?;
        let seal_hash = reader.array_ref().ok_or(AppError::Truncated)?;
        let flags = reader.u8().ok_or(AppError::Truncated)?;
        if flags & !DISPLAY != 0
        {
            return Err(AppError::Flags);
        }
        let count = reader.u8().ok_or(AppError::Truncated)?;
        let commands = read_strings(reader, usize::from(count), &COMMANDS)?;
        Ok(Self {
            identifier,
            pin,
            seal_hash,
            display: flags & DISPLAY != 0,
            commands,
        })
    }
}

impl<'a> Item<'a> for Row<'a>
{
    const LISTING_TAG: [u8; TAG_LEN] = SET_LISTING_TAG;

    fn read(bytes: &mut &'a [u8]) -> Result<Self, AppError>
    {
        let mut reader = Reader::new(bytes);
        let row = Self::read_at(&mut reader)?;
        *bytes = reader.rest();
        Ok(row)
    }

    fn key(&self) -> &'a [u8]
    {
        self.identifier
    }

    fn is_key(key: &[u8]) -> bool
    {
        ident::is_identifier(key)
    }
}

/// A parsed set root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Set<'a>
{
    /// The set's `sequence`, the rollback floor of its apps within a boot.
    pub sequence: u64,
    /// The rows, inline or by sub-listing.
    pub contents: Contents<'a, Row<'a>>,
}

impl<'a> Set<'a>
{
    /// Parse `body`, the body of a verified set, as a set root.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of the first rule `body` breaks, in this order:
    /// `RootLength` (past [`ROOT_MAX`]); `Truncated` or `Tag`; `Truncated`
    /// for the sequence; the contents' error ([`Contents`]); then
    /// `Trailing`.
    pub fn parse(body: &'a [u8]) -> Result<Self, AppError>
    {
        if body.len() > ROOT_MAX
        {
            return Err(AppError::RootLength);
        }
        let mut reader = Reader::new(body);
        expect_tag(&mut reader, &SET_TAG)?;
        let sequence = reader.u64().ok_or(AppError::Truncated)?;
        let contents = Contents::read(&mut reader)?;
        if !reader.rest().is_empty()
        {
            return Err(AppError::Trailing);
        }
        Ok(Self { sequence, contents })
    }

    /// Where the row of `identifier` is ([`Contents::locate`]).
    #[must_use]
    pub fn locate(&self, identifier: &[u8]) -> Location<'a, Row<'a>>
    {
        self.contents.locate(identifier)
    }
}

/// A row an encoder writes.
#[derive(Clone, Copy, Debug)]
pub struct RowSpec<'s>
{
    /// The identifier.
    pub identifier: &'s [u8],
    /// The root pin.
    pub pin: &'s Pin,
    /// The seal hash.
    pub seal_hash: &'s Digest,
    /// Whether the app has a `display` entry ([`super::Seal::displays`]).
    pub display: bool,
    /// The command names, ascending ([`super::Seal::commands`]).
    pub commands: &'s [&'s [u8]],
}

impl Put for RowSpec<'_>
{
    fn put(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>
    {
        put_string(writer, self.identifier)?;
        writer.put(self.pin)?;
        writer.put(self.seal_hash)?;
        writer.put(&[if self.display { DISPLAY } else { 0 }])?;
        put_strings(writer, self.commands)
    }

    fn encoded_len(&self) -> usize
    {
        // The pin, the seal hash, the flags and the count.
        let fixed = 64usize.saturating_add(64).saturating_add(2);
        self.commands.iter().fold(
            string_len(self.identifier).saturating_add(fixed),
            |len, command| len.saturating_add(string_len(command)),
        )
    }
}

/// A set root an encoder writes.
#[derive(Clone, Copy, Debug)]
pub struct SetSpec<'s>
{
    /// The `sequence`.
    pub sequence: u64,
    /// The rows, inline, or the references to their sub-listings.
    pub contents: ContentsSpec<'s, RowSpec<'s>>,
}

/// Encode `spec` as a set root into `out`; the number of bytes written.
///
/// # Errors
///
/// [`EncodeError::BufferTooSmall`] when `out` is too short,
/// [`EncodeError::TooLong`] when a string or a count does not fit its
/// field, [`EncodeError::App`] when the root would not parse
/// ([`Set::parse`]).
pub fn encode_root(spec: &SetSpec<'_>, out: &mut [u8]) -> Result<usize, EncodeError>
{
    let mut writer = Writer::new(out);
    writer.put(&SET_TAG)?;
    writer.put(&spec.sequence.to_le_bytes())?;
    listing::put_contents(&mut writer, &spec.contents)?;
    let len = writer.len();
    let written = out.get(..len).ok_or(EncodeError::BufferTooSmall)?;
    Set::parse(written).map_err(|_| EncodeError::App)?;
    Ok(len)
}

/// Encode `rows` as a sub-listing into `out`; the number of bytes written.
/// Its reference is (the first row's identifier, the length written, the
/// SHA-512 of the bytes written).
///
/// # Errors
///
/// As [`encode_root`]; [`EncodeError::App`] too when `rows` is empty or
/// the sub-listing would be longer than [`listing::LISTING_MAX`].
pub fn encode_listing(rows: &[RowSpec<'_>], out: &mut [u8]) -> Result<usize, EncodeError>
{
    let len = listing::put_listing(rows, &SET_LISTING_TAG, out)?;
    let first = rows.first().ok_or(EncodeError::App)?;
    let written = out.get(..len).ok_or(EncodeError::BufferTooSmall)?;
    let reference = Reference {
        first: first.identifier,
        len: u32::try_from(len).map_err(|_| EncodeError::App)?,
        digest: &[0; 64],
    };
    listing::Listing::<Row<'_>>::parse(written, &reference, None).map_err(|_| EncodeError::App)?;
    Ok(len)
}

/// The number of rows from the front of `rows` that one sub-listing holds
/// when packed greedily.
#[must_use]
pub fn listing_fit(rows: &[RowSpec<'_>]) -> usize
{
    listing::fit(rows)
}
