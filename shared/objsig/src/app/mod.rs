// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/mod.rs

//! An app's signed formats (docs/signing.md § Seals and Sets): the seal, an
//! app's signed listing of its entries and files, and the set, a signed
//! listing of apps by identifier; the hash tree a file over one block, a
//! program or a data file alike, is checked against; and the check that places
//! a seal's identifier and groups under the prefixes of the chain that signed
//! it.
//!
//! Each format is a body of the signed object format
//! ([docs/signing.md](../../../../docs/signing.md) § Signed Object Format),
//! verified as any object is, in the role its scope gives; these modules
//! parse the body the verifier returned. Every decoder is a function of a
//! byte slice that refuses input past its one bound before it reads further
//! ([`listing::ROOT_MAX`], [`listing::LISTING_MAX`], and the name forms'
//! bounds in [`ident`]), so no input makes it panic or work longer than its
//! bound allows.
//!
//! Every structure begins with a 16-byte domain tag, so the bytes of one are
//! never read as another. Integers are little-endian, and a string is a
//! one-byte length followed by its bytes.

pub mod ident;
pub mod listing;
pub mod seal;
pub mod set;
pub mod store;
pub mod tree;

use crate::EncodeError;
use core::marker::PhantomData;

use crate::enrol::{self, Pin};
use crate::prefix;
use crate::store::Anchor;
use crate::trailer::Chain;
use crate::trust::Anchors;
use crate::verify::{
    CertificateCache, Expectation, RecordFailure, Refusal, Skip, Stop, Verified, verify_with,
};
use crate::wire::{Reader, Writer};
use crate::{Arch, Role, RoleSet};

pub use listing::{
    Contents, ContentsSpec, Item, Items, LISTING_MAX, Listing, Location, MAX_LISTINGS, ROOT_MAX,
    Reference, References,
};
pub use seal::{
    Callers, Entries, Entry, Interpreter, Line, LineRole, Presents, SEAL_OBJECT_MAX, Seal, SealSpec,
};
pub use set::{Row, RowSpec, Set, SetSpec};

/// The length of every domain tag.
pub const TAG_LEN: usize = 16;

/// A SHA-512 digest: of a file, of a sub-listing, of a seal's body, or of a
/// hash tree's descriptor.
pub type Digest = crate::index::Digest;

/// Why a seal, a set or one of their sub-listings does not parse, or why a
/// seal is not admitted under the record that signed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppError
{
    /// A root is longer than [`ROOT_MAX`].
    RootLength,
    /// A sub-listing is longer than [`LISTING_MAX`], or not as long as its
    /// reference states.
    ListingLength,
    /// A field runs past the end of the bytes.
    Truncated,
    /// Bytes follow the last field.
    Trailing,
    /// The bytes do not begin with the structure's domain tag.
    Tag,
    /// A flags byte has a bit its structure does not define.
    Flags,
    /// A seal's or a set row's identifier is not in the identifier form
    /// ([`ident::is_identifier`]).
    Identifier,
    /// A seal's version is not in its form ([`ident::is_version`]).
    Version,
    /// A group is not in the identifier form.
    Group,
    /// The groups are not strictly ascending.
    GroupOrder,
    /// An entry's name is not in its form ([`ident::is_entry_name`]).
    EntryName,
    /// The entries are not strictly ascending by name.
    EntryOrder,
    /// An entry's executable is not a relative path ([`ident::is_path`]).
    Exec,
    /// An entry's `presents` is not `terminal` (1), `display` (2) or
    /// `none` (3).
    Presents,
    /// An entry's `callers` is not `leader` (1) or `any` (2).
    Callers,
    /// An interpreter's identifier or entry name is not in its form.
    Interpreter,
    /// A line's path is not a relative path.
    Path,
    /// A line's role is not program (6) or data (7).
    LineRole,
    /// The lines, or the rows, are not strictly ascending by their key
    /// ([`ident::key_cmp`]).
    Order,
    /// The contents' kind is not inline (0) or sub-listings (1).
    ContentsKind,
    /// A root lists no sub-listing, or more than [`MAX_LISTINGS`].
    ListingCount,
    /// A reference's first key is not in its item's key form.
    ReferenceKey,
    /// A reference's length is 0 or above [`LISTING_MAX`].
    ReferenceLength,
    /// The references are not strictly ascending by first key.
    ReferenceOrder,
    /// A sub-listing holds no item.
    ListingEmpty,
    /// A sub-listing's first key is not its reference's, or its last does
    /// not lie before the next reference's first key.
    ListingRange,
    /// A sub-listing is asked for by an index its root does not list.
    ListingIndex,
    /// A sub-listing's SHA-512 is not its reference's.
    ListingHash,
    /// A set row's command name is not in the entry name's form.
    Command,
    /// A set row's command names are not strictly ascending.
    CommandOrder,
    /// An entry's executable is a line of another role than program.
    ExecRole,
    /// The seal's identifier is not the one the caller expects
    /// ([`verify_seal`]).
    Name,
}

/// The string at the reader: a one-byte length, then that many bytes;
/// `None` when it runs past the end.
pub(crate) fn string<'a>(reader: &mut Reader<'a>) -> Option<&'a [u8]>
{
    let len = reader.u8()?;
    reader.take(usize::from(len))
}

/// Write `bytes` as a string: its one-byte length, then the bytes.
pub(crate) fn put_string(writer: &mut Writer<'_>, bytes: &[u8]) -> Result<(), EncodeError>
{
    let len = u8::try_from(bytes.len()).map_err(|_| EncodeError::TooLong)?;
    writer.put(&[len])?;
    writer.put(bytes)
}

/// The encoded length of `bytes` as a string.
pub(crate) const fn string_len(bytes: &[u8]) -> usize
{
    bytes.len().saturating_add(1)
}

mod sealed
{
    /// Closes [`super::Element`] to the crate's element types.
    pub trait Sealed {}
}

/// An element of a list a parse read and checked: a string, an entry, a
/// reference, a line, a row.
pub trait Element<'a>: sealed::Sealed + Sized
{
    /// Read one element from the front of `bytes` and advance `bytes` past
    /// it; `None`, with `bytes` unchanged, when it does not read.
    fn read_element(bytes: &mut &'a [u8]) -> Option<Self>;
}

impl sealed::Sealed for &[u8] {}

impl<'a> Element<'a> for &'a [u8]
{
    fn read_element(bytes: &mut &'a [u8]) -> Option<Self>
    {
        let mut reader = Reader::new(bytes);
        let next = string(&mut reader)?;
        *bytes = reader.rest();
        Some(next)
    }
}

/// A list a parse read and checked: its elements' encodings, back to back,
/// and their number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List<'a, T>
{
    bytes: &'a [u8],
    count: usize,
    element: PhantomData<T>,
}

impl<'a, T> List<'a, T>
{
    /// The list of `count` elements `bytes` holds, which its parse read.
    pub(crate) const fn new(bytes: &'a [u8], count: usize) -> Self
    {
        Self {
            bytes,
            count,
            element: PhantomData,
        }
    }

    /// The elements' encodings, back to back.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8]
    {
        self.bytes
    }

    /// The number of elements.
    #[must_use]
    pub const fn count(&self) -> usize
    {
        self.count
    }
}

impl<'a, T: Element<'a>> List<'a, T>
{
    /// The elements, in order.
    #[must_use]
    pub const fn iter(&self) -> ListIter<'a, T>
    {
        ListIter {
            bytes: self.bytes,
            count: self.count,
            element: PhantomData,
        }
    }
}

impl<'a, T: Element<'a>> IntoIterator for List<'a, T>
{
    type Item = T;
    type IntoIter = ListIter<'a, T>;

    fn into_iter(self) -> ListIter<'a, T>
    {
        self.iter()
    }
}

impl<'a, T: Element<'a>> IntoIterator for &List<'a, T>
{
    type Item = T;
    type IntoIter = ListIter<'a, T>;

    fn into_iter(self) -> ListIter<'a, T>
    {
        self.iter()
    }
}

/// The elements of a [`List`], in order.
#[derive(Clone, Debug)]
pub struct ListIter<'a, T>
{
    bytes: &'a [u8],
    count: usize,
    element: PhantomData<T>,
}

impl<'a, T: Element<'a>> Iterator for ListIter<'a, T>
{
    type Item = T;

    fn next(&mut self) -> Option<T>
    {
        self.count = self.count.checked_sub(1)?;
        let element = T::read_element(&mut self.bytes);
        if element.is_none()
        {
            // The parse read these elements; one that does not read again
            // ends the walk rather than repeat a read that failed.
            self.count = 0;
        }
        element
    }
}

/// A list of strings: a seal's groups, a set row's command names.
pub type Strings<'a> = List<'a, &'a [u8]>;

/// The rules of one list of strings: the form each takes and the refusals of
/// a string out of it and of one out of order.
pub(crate) struct StringRules
{
    /// The form of each string.
    pub(crate) form: fn(&[u8]) -> bool,
    /// The refusal of a string not in the form.
    pub(crate) malformed: AppError,
    /// The refusal of a string that does not follow the one before it.
    pub(crate) disordered: AppError,
}

/// Read `count` strings at `reader`, each in `rules`' form, strictly
/// ascending ([`ident::key_cmp`]).
pub(crate) fn read_strings<'a>(
    reader: &mut Reader<'a>,
    count: usize,
    rules: &StringRules,
) -> Result<Strings<'a>, AppError>
{
    let start = reader.rest();
    let mut last = None;
    for _ in 0..count
    {
        let next = string(reader).ok_or(AppError::Truncated)?;
        if !(rules.form)(next)
        {
            return Err(rules.malformed);
        }
        last = Some(listing::follows(last, next, rules.disordered)?);
    }
    let used = start.len().saturating_sub(reader.rest().len());
    Ok(List::new(start.get(..used).unwrap_or_default(), count))
}

/// Write the count of `strings` as a byte, then each string.
pub(crate) fn put_strings(writer: &mut Writer<'_>, strings: &[&[u8]]) -> Result<(), EncodeError>
{
    let count = u8::try_from(strings.len()).map_err(|_| EncodeError::TooLong)?;
    writer.put(&[count])?;
    strings.iter().try_for_each(|next| put_string(writer, next))
}

/// Read the domain tag `tag`.
pub(crate) fn expect_tag(reader: &mut Reader<'_>, tag: &[u8; TAG_LEN]) -> Result<(), AppError>
{
    match reader.array_ref::<TAG_LEN>()
    {
        Some(read) if read == tag => Ok(()),
        Some(_) => Err(AppError::Tag),
        None => Err(AppError::Truncated),
    }
}

/// Whether `name` lies under every prefix of `prefixes`
/// ([`prefix::lies_under`]): under each, so under the longest non-empty
/// one, each matched only at a component boundary.
pub(crate) fn lies_under_all<'p>(name: &[u8], prefixes: impl IntoIterator<Item = &'p [u8]>)
-> bool
{
    prefixes
        .into_iter()
        .all(|prefix| prefix::lies_under(name, prefix))
}

/// A seal the verifier accepted, with its parsed root.
#[derive(Clone, Copy, Debug)]
pub struct Admitted<'a, 's>
{
    /// The verified object: its body is the seal root.
    pub verified: Verified<'a, 's>,
    /// The seal root.
    pub seal: Seal<'a>,
}

/// Why [`verify_seal`] refused a seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealRefusal
{
    /// A signed seal root does not parse, or names another identifier
    /// (`AppError::Name`).
    Seal(AppError),
    /// The verifier refused the object.
    Verify(Refusal),
}

/// Verify `object`, an app's seal, as the seal of `identifier` built for
/// `arch` under the root `root` pins (docs/signing.md § Seals and Sets,
/// § Verification): a record in the app role under `identifier` whose
/// chain's prefixes hold the identifier passes the verifier's checks, its
/// signature last; its anchor is the root `root` pins; the root is parsed,
/// once for the object, and names `identifier`; and the record's chain's
/// prefixes hold each of the seal's groups. A record that fails a check is
/// passed over, so another party's record on the same seal, under another
/// root or another prefix, never blocks it, and bytes no anchored key signed
/// never reach the seal's parser.
///
/// # Errors
///
/// [`SealRefusal::Verify`] with the verifier's refusal (`Root` or
/// `NamePrefix` when the first record that chained to an anchor failed that
/// check), or [`SealRefusal::Seal`] with the error of a signed root that does
/// not parse or names another identifier (`Name`).
pub fn verify_seal<'a, 's>(
    object: &'a [u8],
    store: &impl Anchors<'s>,
    root: &Pin,
    identifier: &[u8],
    arch: Arch,
    cache: &mut CertificateCache,
) -> Result<Admitted<'a, 's>, SealRefusal>
{
    let expect = Expectation {
        roles: RoleSet::of(&[Role::App]),
        name: identifier,
        arch,
    };
    let mut parsed: Option<Seal<'a>> = None;
    let admit = |body: &'a [u8], anchor: &Anchor<'s>, chain: &Chain<'a>| {
        if enrol::pin(anchor.key) != *root
        {
            return Err(Skip::Record(RecordFailure::Root));
        }
        let seal = if let Some(seal) = parsed
        {
            seal
        }
        else
        {
            let seal = Seal::parse(body).map_err(Skip::Object)?;
            if seal.identifier != identifier
            {
                return Err(Skip::Object(AppError::Name));
            }
            parsed = Some(seal);
            seal
        };
        let prefixes = || chain.iter().map(|link| link.body.prefix);
        if seal
            .groups()
            .iter()
            .all(|group| lies_under_all(group, prefixes()))
        {
            Ok(seal)
        }
        else
        {
            Err(Skip::Record(RecordFailure::NamePrefix))
        }
    };
    match verify_with(object, store, &expect, cache, admit)
    {
        Ok((verified, seal)) => Ok(Admitted { verified, seal }),
        Err(Stop::Refused(refusal)) => Err(SealRefusal::Verify(refusal)),
        Err(Stop::Caller(error)) => Err(SealRefusal::Seal(error)),
    }
}

#[cfg(test)]
mod tests
{
    use super::lies_under_all;

    // Defect caught: a prefix matched inside a component, so a key for
    // `org.example` could sign `org.examples.app`; or a name taken under the
    // first prefix of a chain and not checked under a longer one after it.
    #[test]
    fn a_name_lies_under_each_prefix_at_a_component_boundary()
    {
        let chain: [&[u8]; 2] = [b"org", b"org.example"];
        assert!(lies_under_all(b"org.example.app", chain));
        assert!(lies_under_all(b"org.example", chain));
        assert!(!lies_under_all(b"org.examples.app", chain));
        assert!(!lies_under_all(b"org.other.app", chain));
        assert!(lies_under_all(b"org.other.app", [&b""[..], b"org"]));
        assert!(lies_under_all(b"any.name", []));
    }
}

/// The proofs of the string cut and of the prefix check on every input up
/// to their bounds. Each prefix is judged by `prefix::lies_under`, whose own
/// proof holds it to a component boundary.
#[cfg(kani)]
mod proofs
{
    use crate::property::app as property;

    /// Every input of up to 5 bytes is cut into its string as the reading
    /// does: a length byte past the input, one that fills it, and one
    /// short of it. No loop but the slice compares, at most 5 steps.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_string_is_cut_at_its_length()
    {
        let bytes: [u8; 5] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::string_holds(&bytes[..len]);
    }

    /// Every name of up to 5 bytes under every two prefixes of up to 3
    /// bytes is judged as the reading does: a prefix empty, equal to the
    /// name, ending at a `.` of it, and ending inside a component. The
    /// loops are the prefixes' and the compares, at most 6 steps.
    #[kani::proof]
    #[kani::unwind(7)]
    fn every_name_is_judged_under_every_prefix()
    {
        let name: [u8; 5] = kani::any();
        let (first, second): ([u8; 3], [u8; 3]) = (kani::any(), kani::any());
        let (len, first_len, second_len): (usize, usize, usize) =
            (kani::any(), kani::any(), kani::any());
        kani::assume(len <= 5 && first_len <= 3 && second_len <= 3);
        property::lies_under_all_holds(&name[..len], &[&first[..first_len], &second[..second_len]]);
    }
}
