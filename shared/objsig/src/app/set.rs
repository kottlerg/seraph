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
    /// The set's `sequence`, which orders the set's releases
    /// (docs/signing.md § Seals and Sets).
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

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec::Vec;

    use super::*;

    const PIN: Pin = [9; 64];
    const HASH: Digest = [5; 64];

    /// A row of `identifier` with `commands`.
    fn row<'s>(identifier: &'s [u8], commands: &'s [&'s [u8]]) -> RowSpec<'s>
    {
        RowSpec {
            identifier,
            pin: &PIN,
            seal_hash: &HASH,
            display: true,
            commands,
        }
    }

    fn encoded(rows: &[RowSpec<'_>]) -> Vec<u8>
    {
        let mut out = [0u8; 4096];
        let spec = SetSpec {
            sequence: 42,
            contents: ContentsSpec::Inline(rows),
        };
        let len = encode_root(&spec, &mut out).unwrap();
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

    // Defect caught: a row's field read at another place than it was
    // written, or a row not found by its identifier.
    #[test]
    fn a_set_reads_back_as_written()
    {
        let rows = [row(b"org.a.x", &[b"ls", b"ps"]), row(b"org.a.y", &[])];
        let bytes = encoded(&rows);
        let set = Set::parse(&bytes).unwrap();
        assert_eq!(set.sequence, 42);
        let Location::Item(found) = set.locate(b"org.a.x")
        else
        {
            panic!("no row of org.a.x");
        };
        assert_eq!(found.identifier, b"org.a.x");
        assert_eq!(found.pin, &PIN);
        assert_eq!(found.seal_hash, &HASH);
        assert!(found.display);
        assert!(found.commands.iter().eq([&b"ls"[..], b"ps"]));
        assert_eq!(set.locate(b"org.a.z"), Location::Absent);
    }

    // Defect caught: two rows of one identifier taken, so a set could map an
    // identifier to two apps.
    #[test]
    fn an_identifier_holds_one_row()
    {
        let bytes = encoded(&[row(b"org.a.x", &[]), row(b"org.a.y", &[])]);
        assert_eq!(
            Set::parse(&patched(&bytes, b"org.a.y", b"org.a.x")),
            Err(AppError::Order)
        );
        let mut out = [0u8; 4096];
        let twice = [row(b"org.a.x", &[]), row(b"org.a.x", &[])];
        let spec = SetSpec {
            sequence: 1,
            contents: ContentsSpec::Inline(&twice),
        };
        assert_eq!(encode_root(&spec, &mut out), Err(EncodeError::App));
    }

    // Defect caught: a row of a one-component identifier taken, or command
    // names out of their form or order, which a command index would hold
    // twice.
    #[test]
    fn a_rows_names_keep_their_forms_and_order()
    {
        let bytes = encoded(&[row(b"org.ab", &[b"aa", b"bb"])]);
        Set::parse(&bytes).unwrap();
        assert_eq!(
            Set::parse(&patched(&bytes, b"org.ab", b"org-ab")),
            Err(AppError::Identifier)
        );
        assert_eq!(
            Set::parse(&patched(&bytes, b"bb", b"aa")),
            Err(AppError::CommandOrder)
        );
        assert_eq!(
            Set::parse(&patched(&bytes, b"bb", b"-b")),
            Err(AppError::Command)
        );
    }

    // Defect caught: a set's sub-listing of rows read under a seal's tag, so
    // a seal's lines could be taken as rows.
    #[test]
    fn a_sub_listing_of_rows_is_its_own_structure()
    {
        let rows = [row(b"org.a.x", &[])];
        let mut out = [0u8; 4096];
        let len = encode_listing(&rows, &mut out).unwrap();
        assert_eq!(&out[..TAG_LEN], &SET_LISTING_TAG);
        let reference = Reference {
            first: b"org.a.x",
            len: u32::try_from(len).unwrap(),
            digest: &HASH,
        };
        listing::Listing::<Row<'_>>::parse(&out[..len], &reference, None).unwrap();
        assert_eq!(
            listing::Listing::<crate::app::Line<'_>>::parse(&out[..len], &reference, None),
            Err(AppError::Tag)
        );
    }
}

/// The proof of the step of a set's walk: a row, read at its offsets on
/// every input up to its bound. The walk's loops are fuzzed (`objsig-app`);
/// the name forms are proven in `ident`.
#[cfg(kani)]
mod proofs
{
    use crate::property::app as property;

    /// Every input of up to 140 bytes whose strings are at most 3 bytes long
    /// each is read as the row's reading does: 140 bytes hold an identifier
    /// of 3 bytes, the pin, the seal hash, the flags, the count and two
    /// command names of 2 bytes, so each refusal, the command order broken
    /// and kept, and a row cut at each field are reached. The loops are the
    /// commands' (at most 3 steps as the input holds them), the name forms'
    /// judges and the reading's splits, each at most 4 steps.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_row_is_read_at_its_offsets()
    {
        let bytes: [u8; 140] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        kani::assume(property::strings_short(&bytes[..len], &[130, 0, 0, 0]));
        property::row_holds(&bytes[..len]);
    }
}
