// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/listing.rs

//! The listing both of an app's formats share (docs/signing.md § Seals and
//! Sets): a root holds its items inline, or references to sub-listings that
//! hold them, each reference naming its sub-listing's first key, length and
//! SHA-512. A seal's items are its file lines, keyed by path; a set's are its
//! rows, keyed by identifier.
//!
//! The items are strictly ascending by key ([`ident::key_cmp`]) across the
//! whole listing: within each sub-listing, and from one to the next, since a
//! sub-listing's first key is its reference's and its last lies before the
//! next reference's. So no key is listed twice, and a reader that wants one
//! key fetches the one sub-listing whose range holds it.
//!
//! Contents: `kind` (u8): 0, inline: `count` (u16), then the items; 1,
//! sub-listings: `count` (u8, 1 to [`MAX_LISTINGS`]), then the references.
//! Reference: `first` (a string in the items' key form), `len` (u32, 1 to
//! [`LISTING_MAX`]), `sha512` (64 bytes). Sub-listing: its domain tag (16
//! bytes), `count` (u16, at least 1), then the items, and nothing after.

use core::cmp::Ordering;

use super::ident::key_cmp;
use super::{AppError, Digest, Element, List, TAG_LEN, expect_tag, put_string, sealed, string};
use crate::EncodeError;
use crate::wire::{Reader, Writer};

/// The longest root, a seal's or a set's body, in bytes: a root and a
/// trailer of two records with chains of three keys fit one verified read
/// (`READ_VERIFIED_MAX`, docs/limits.md).
pub const ROOT_MAX: usize = 32 * 1024;

/// The longest sub-listing, in bytes: one verified read.
pub const LISTING_MAX: usize = 64 * 1024;

/// The most sub-listings a root lists: its `count` is a byte.
pub const MAX_LISTINGS: usize = u8::MAX as usize;

/// The kind of contents that holds the items inline.
const INLINE: u8 = 0;

/// The kind of contents that lists sub-listings.
const LISTINGS: u8 = 1;

/// An item of a listing: a seal's [`super::Line`] or a set's
/// [`super::Row`].
pub trait Item<'a>: Element<'a> + Copy
{
    /// The domain tag of a sub-listing of these items.
    const LISTING_TAG: [u8; TAG_LEN];

    /// Read one item from the front of `bytes` and advance `bytes` past
    /// it; `bytes` is unchanged on an error.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of the first field that breaks its rule.
    fn read(bytes: &mut &'a [u8]) -> Result<Self, AppError>;

    /// The key the items are ordered by.
    fn key(&self) -> &'a [u8];

    /// Whether `key` is in the form of the items' key, which a reference's
    /// first key takes.
    fn is_key(key: &[u8]) -> bool;
}

impl sealed::Sealed for super::Line<'_> {}
impl sealed::Sealed for super::Row<'_> {}
impl sealed::Sealed for Reference<'_> {}

impl<'a> Element<'a> for super::Line<'a>
{
    fn read_element(bytes: &mut &'a [u8]) -> Option<Self>
    {
        <Self as Item<'a>>::read(bytes).ok()
    }
}

impl<'a> Element<'a> for super::Row<'a>
{
    fn read_element(bytes: &mut &'a [u8]) -> Option<Self>
    {
        <Self as Item<'a>>::read(bytes).ok()
    }
}

impl<'a> Element<'a> for Reference<'a>
{
    fn read_element(bytes: &mut &'a [u8]) -> Option<Self>
    {
        let mut reader = Reader::new(bytes);
        // A reference the parse read reads again under any key form.
        let reference = Reference::read(&mut reader, |_| true).ok()?;
        *bytes = reader.rest();
        Some(reference)
    }
}

/// An item an encoder writes.
pub(crate) trait Put
{
    /// Write the item.
    fn put(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>;

    /// The length of the item's encoding.
    fn encoded_len(&self) -> usize;
}

/// Read one item of type `T` at `reader`.
fn read_item<'a, T: Item<'a>>(reader: &mut Reader<'a>) -> Result<T, AppError>
{
    let mut rest = reader.rest();
    let item = T::read(&mut rest)?;
    let used = reader.rest().len().saturating_sub(rest.len());
    reader.take(used).ok_or(AppError::Truncated)?;
    Ok(item)
}

/// `key`, when it follows `previous` in strictly ascending order
/// ([`key_cmp`]), or follows nothing; `refusal` otherwise.
pub(crate) fn follows<'k>(
    previous: Option<&[u8]>,
    key: &'k [u8],
    refusal: AppError,
) -> Result<&'k [u8], AppError>
{
    match previous.map(|previous| key_cmp(previous, key))
    {
        None | Some(Ordering::Less) => Ok(key),
        Some(Ordering::Equal | Ordering::Greater) => Err(refusal),
    }
}

/// The items of one listing, in key order.
pub type Items<'a, T> = List<'a, T>;

impl<'a, T: Item<'a>> List<'a, T>
{
    /// The item whose key is `key`, byte for byte.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<T>
    {
        self.iter().find(|item| item.key() == key)
    }
}

/// The items a walk read, with the first and last key.
pub(crate) struct Walk<'a, T>
{
    pub(crate) items: Items<'a, T>,
    pub(crate) first: Option<&'a [u8]>,
    pub(crate) last: Option<&'a [u8]>,
}

/// Read `count` items at `reader`, strictly ascending by key.
pub(crate) fn read_items<'a, T: Item<'a>>(
    reader: &mut Reader<'a>,
    count: usize,
) -> Result<Walk<'a, T>, AppError>
{
    let start = reader.rest();
    let mut first = None;
    let mut last = None;
    for _ in 0..count
    {
        let item: T = read_item(reader)?;
        last = Some(follows(last, item.key(), AppError::Order)?);
        first = first.or(last);
    }
    let used = start.len().saturating_sub(reader.rest().len());
    let bytes = start.get(..used).unwrap_or_default();
    Ok(Walk {
        items: List::new(bytes, count),
        first,
        last,
    })
}

/// A root's reference to a sub-listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference<'a>
{
    /// The key of the sub-listing's first item.
    pub first: &'a [u8],
    /// The sub-listing's length in bytes.
    pub len: u32,
    /// The SHA-512 of the sub-listing, by which a reader fetches it and
    /// checks what it read.
    pub digest: &'a Digest,
}

impl<'a> Reference<'a>
{
    /// Read a reference at `reader`, its first key judged by `is_key`.
    pub(crate) fn read(reader: &mut Reader<'a>, is_key: fn(&[u8]) -> bool)
    -> Result<Self, AppError>
    {
        let first = string(reader).ok_or(AppError::Truncated)?;
        if !is_key(first)
        {
            return Err(AppError::ReferenceKey);
        }
        let len = reader.u32().ok_or(AppError::Truncated)?;
        if len == 0 || usize::try_from(len).map_or(true, |len| len > LISTING_MAX)
        {
            return Err(AppError::ReferenceLength);
        }
        let digest = reader.array_ref().ok_or(AppError::Truncated)?;
        Ok(Self { first, len, digest })
    }

    /// Write the reference.
    pub(crate) fn put(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError>
    {
        put_string(writer, self.first)?;
        writer.put(&self.len.to_le_bytes())?;
        writer.put(self.digest)
    }
}

/// A root's references to its sub-listings, in key order.
pub type References<'a> = List<'a, Reference<'a>>;

impl<'a> List<'a, Reference<'a>>
{
    /// The reference at `index`.
    #[must_use]
    pub fn reference(&self, index: usize) -> Option<Reference<'a>>
    {
        self.iter().nth(index)
    }
}

/// Read `count` references at `reader`, strictly ascending by first key,
/// each first key judged by `is_key`.
fn read_references<'a>(
    reader: &mut Reader<'a>,
    count: usize,
    is_key: fn(&[u8]) -> bool,
) -> Result<References<'a>, AppError>
{
    let start = reader.rest();
    let mut last = None;
    for _ in 0..count
    {
        let reference = Reference::read(reader, is_key)?;
        last = Some(follows(last, reference.first, AppError::ReferenceOrder)?);
    }
    let used = start.len().saturating_sub(reader.rest().len());
    Ok(List::new(start.get(..used).unwrap_or_default(), count))
}

/// A root's contents: its items, or its references to the sub-listings that
/// hold them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contents<'a, T>
{
    /// The items, in the root.
    Inline(Items<'a, T>),
    /// The references to the sub-listings, in key order.
    Listings(References<'a>),
}

/// Where a listing holds a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location<'a, T>
{
    /// The root holds the item.
    Item(T),
    /// The sub-listing at `index` holds the key's range: the item, if any,
    /// is there ([`Listing::open`], then [`Listing::get`]).
    Listing
    {
        /// The reference's index in the root.
        index: usize,
        /// The reference.
        reference: Reference<'a>,
    },
    /// No item has the key.
    Absent,
}

impl<'a, T: Item<'a>> Contents<'a, T>
{
    /// Read the contents at `reader`.
    pub(crate) fn read(reader: &mut Reader<'a>) -> Result<Self, AppError>
    {
        match reader.u8().ok_or(AppError::Truncated)?
        {
            INLINE =>
            {
                let count = reader.u16().ok_or(AppError::Truncated)?;
                read_items(reader, usize::from(count)).map(|walk| Self::Inline(walk.items))
            }
            LISTINGS =>
            {
                let count = reader.u8().ok_or(AppError::Truncated)?;
                if count == 0
                {
                    return Err(AppError::ListingCount);
                }
                read_references(reader, usize::from(count), T::is_key).map(Self::Listings)
            }
            _ => Err(AppError::ContentsKind),
        }
    }

    /// Where the item keyed `key` is: in the root, in the range of one
    /// sub-listing, or nowhere. An item matches its key byte for byte.
    #[must_use]
    pub fn locate(&self, key: &[u8]) -> Location<'a, T>
    {
        match self
        {
            Self::Inline(items) => items.get(key).map_or(Location::Absent, Location::Item),
            Self::Listings(references) =>
            {
                let mut held = Location::Absent;
                for (index, reference) in references.iter().enumerate()
                {
                    if key_cmp(reference.first, key) == Ordering::Greater
                    {
                        break;
                    }
                    held = Location::Listing { index, reference };
                }
                held
            }
        }
    }
}

/// The contents an encoder writes.
#[derive(Clone, Copy, Debug)]
pub enum ContentsSpec<'s, T>
{
    /// The items, in the root.
    Inline(&'s [T]),
    /// The references to the sub-listings, in key order.
    Listings(&'s [Reference<'s>]),
}

/// Write `contents`.
pub(crate) fn put_contents<T: Put>(
    writer: &mut Writer<'_>,
    contents: &ContentsSpec<'_, T>,
) -> Result<(), EncodeError>
{
    match contents
    {
        ContentsSpec::Inline(items) =>
        {
            let count = u16::try_from(items.len()).map_err(|_| EncodeError::TooLong)?;
            writer.put(&[INLINE])?;
            writer.put(&count.to_le_bytes())?;
            items.iter().try_for_each(|item| item.put(writer))
        }
        ContentsSpec::Listings(references) =>
        {
            let count = u8::try_from(references.len()).map_err(|_| EncodeError::TooLong)?;
            writer.put(&[LISTINGS, count])?;
            references
                .iter()
                .try_for_each(|reference| reference.put(writer))
        }
    }
}

/// A sub-listing, read and checked against its reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing<'a, T>
{
    items: Items<'a, T>,
}

impl<'a, T: Item<'a>> Listing<'a, T>
{
    /// Open `bytes` as the sub-listing at `index` of `contents`: its
    /// length and SHA-512 are its reference's, and it parses
    /// ([`Self::parse`]) in the range its reference and the next one give.
    ///
    /// # Errors
    ///
    /// [`AppError::ListingIndex`] when `contents` lists no sub-listing at
    /// `index`, [`AppError::ListingLength`] when `bytes` is not as long as
    /// the reference states, [`AppError::ListingHash`] when its SHA-512 is not
    /// the reference's, else the error of [`Self::parse`].
    pub fn open(bytes: &'a [u8], contents: &Contents<'_, T>, index: usize)
    -> Result<Self, AppError>
    {
        let Contents::Listings(references) = contents
        else
        {
            return Err(AppError::ListingIndex);
        };
        let reference = references.reference(index).ok_or(AppError::ListingIndex)?;
        if usize::try_from(reference.len).ok() != Some(bytes.len())
        {
            return Err(AppError::ListingLength);
        }
        if crypto::sha512(bytes) != *reference.digest
        {
            return Err(AppError::ListingHash);
        }
        let next = index
            .checked_add(1)
            .and_then(|next| references.reference(next));
        Self::parse(bytes, &reference, next.map(|next| next.first))
    }

    /// Parse `bytes` as the sub-listing `reference` names, `next` being the
    /// next reference's first key, if any. Its SHA-512 is not checked:
    /// [`Self::open`] checks it.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of the first rule `bytes` breaks, in this order:
    /// `ListingLength` (past [`LISTING_MAX`] or not the reference's length),
    /// `Truncated` or `Tag` for the tag, `Truncated` for the count,
    /// `ListingEmpty`, an item's error or `Order`, `Trailing`, then
    /// `ListingRange`.
    pub(crate) fn parse(
        bytes: &'a [u8],
        reference: &Reference<'_>,
        next: Option<&[u8]>,
    ) -> Result<Self, AppError>
    {
        if bytes.len() > LISTING_MAX || usize::try_from(reference.len).ok() != Some(bytes.len())
        {
            return Err(AppError::ListingLength);
        }
        let mut reader = Reader::new(bytes);
        expect_tag(&mut reader, &T::LISTING_TAG)?;
        let count = reader.u16().ok_or(AppError::Truncated)?;
        if count == 0
        {
            return Err(AppError::ListingEmpty);
        }
        let walk = read_items::<T>(&mut reader, usize::from(count))?;
        if !reader.rest().is_empty()
        {
            return Err(AppError::Trailing);
        }
        if !in_range(walk.first, walk.last, reference.first, next)
        {
            return Err(AppError::ListingRange);
        }
        Ok(Self { items: walk.items })
    }

    /// The items.
    #[must_use]
    pub const fn items(&self) -> Items<'a, T>
    {
        self.items
    }

    /// The item whose key is `key`, byte for byte.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<T>
    {
        self.items.get(key)
    }
}

/// Whether a sub-listing whose first and last keys are `first` and `last`
/// lies in its reference's range: its first key is the reference's
/// `reference_first`, byte for byte, and its last lies before `next`, the
/// next reference's first key, if any.
pub(crate) fn in_range(
    first: Option<&[u8]>,
    last: Option<&[u8]>,
    reference_first: &[u8],
    next: Option<&[u8]>,
) -> bool
{
    first == Some(reference_first)
        && match (last, next)
        {
            (_, None) => true,
            (Some(last), Some(next)) => key_cmp(last, next) == Ordering::Less,
            (None, Some(_)) => false,
        }
}

/// Write the sub-listing of `items` into `out`; the number of bytes
/// written.
pub(crate) fn put_listing<T: Put>(
    items: &[T],
    tag: &[u8; TAG_LEN],
    out: &mut [u8],
) -> Result<usize, EncodeError>
{
    let count = u16::try_from(items.len()).map_err(|_| EncodeError::TooLong)?;
    let mut writer = Writer::new(out);
    writer.put(tag)?;
    writer.put(&count.to_le_bytes())?;
    items.iter().try_for_each(|item| item.put(&mut writer))?;
    Ok(writer.len())
}

/// The number of items from the front of `items` that the greedy packing
/// puts in one sub-listing: as many as fit [`LISTING_MAX`] with the tag and
/// count; 0 when `items` is empty or its first item alone does not fit.
pub(crate) fn fit<T: Put>(items: &[T]) -> usize
{
    let mut len = TAG_LEN.saturating_add(2);
    let mut fitted = 0usize;
    for item in items.iter().take(usize::from(u16::MAX))
    {
        len = len.saturating_add(item.encoded_len());
        if len > LISTING_MAX
        {
            break;
        }
        fitted = fitted.saturating_add(1);
    }
    fitted
}

/// The proofs of the steps of a listing's walk: the order of two keys, the
/// range of a sub-listing, and a reference read at its offsets, on every
/// input up to their bounds. The walks' loops are fuzzed (`objsig-app`).
#[cfg(kani)]
mod proofs
{
    use crate::app::ident;
    use crate::property::app as property;

    /// Every key of up to 3 bytes after any key of up to 3 bytes, or none,
    /// is taken in order as the reading takes it. The loops are the
    /// comparisons', at most 4 steps.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_key_is_judged_in_order()
    {
        let (previous, key): ([u8; 3], [u8; 3]) = (kani::any(), kani::any());
        let (previous_len, len): (usize, usize) = (kani::any(), kani::any());
        kani::assume(previous_len <= 3 && len <= 3);
        let previous = kani::any::<bool>().then_some(&previous[..previous_len]);
        property::follows_holds(previous, &key[..len]);
    }

    /// Every first and last key, reference key and next key of up to 2
    /// bytes, each present or not, are judged in range as the reading
    /// does. The loops are the comparisons', at most 3 steps.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_sub_listing_range_is_judged_as_its_reading()
    {
        let (first, last, reference, next): ([u8; 2], [u8; 2], [u8; 2], [u8; 2]) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let lens: (usize, usize, usize, usize) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        kani::assume(lens.0 <= 2 && lens.1 <= 2 && lens.2 <= 2 && lens.3 <= 2);
        let first = kani::any::<bool>().then_some(&first[..lens.0]);
        let last = kani::any::<bool>().then_some(&last[..lens.1]);
        let next = kani::any::<bool>().then_some(&next[..lens.3]);
        property::in_range_holds(first, last, &reference[..lens.2], next);
    }

    /// Every input of up to 72 bytes whose first key is at most 3 bytes
    /// long is read as a reference of lines as the reading does: 72 bytes
    /// hold a key of 3 bytes, the length and the digest, so each refusal
    /// and a reference cut at each field are reached. The loops are the
    /// path's judge and the reading's split, at most 4 steps.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_reference_is_read_at_its_offsets()
    {
        let bytes: [u8; 72] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        kani::assume(property::strings_short(&bytes[..len], &[0]));
        property::reference_holds(&bytes[..len], ident::is_path);
    }
}
