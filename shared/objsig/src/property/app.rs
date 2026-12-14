// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/property/app.rs

//! The contract of the parsers of an app's formats ([`crate::app`]) as one
//! property over any input, [`app_holds`], which the fuzz target
//! `objsig-app` (`xtask/fuzz/targets`) drives and the replay test of the
//! checked-in inputs under `fuzz/objsig-app/` runs on every
//! `cargo xtask test`; the `proofs` modules of the `app` files prove its
//! checks of each step on every input up to their bounds (docs/testing.md
//! § Fuzzing, § Bounded verification). Each check judges a parser against a
//! reading of the format written apart from it with the values
//! docs/signing.md § Seals and Sets gives: the first rule the input breaks,
//! in the order the parser documents, and every field of what it accepts,
//! each slice at its place in the input. A walk's reading reads each item
//! with the step a proof checks, and checks the walk's own rules.

use core::cmp::Ordering;

use super::{bytes_at, same_place, u64_at};
use crate::app::listing::{self, Contents, Item, Listing, Location, ROOT_MAX, Reference};
use crate::app::seal::{Entry, Line, Seal};
use crate::app::set::{Row, Set};
use crate::app::tree::{self, Geometry};
use crate::app::{self, AppError, Digest, ident};
use crate::wire::Reader;

/// Check the contract of every parser of an app's formats on `input`: read
/// as each name form, as a seal root, a set root, a sub-listing of lines and
/// of rows, as a file under its hash tree, and as a name under prefixes.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn app_holds(input: &[u8])
{
    let name = input.get(..input.len().min(300)).unwrap_or(input);
    identifier_holds(name);
    entry_name_holds(name);
    path_holds(name);
    version_holds(name);
    let (left, right) = input.split_at(input.len() / 2);
    key_cmp_holds(left, right);
    follows_holds(None, right);
    follows_holds(Some(left), right);
    let mut keys = input.chunks(input.len().div_ceil(4).max(1));
    let mut key = || keys.next();
    let (first, last, reference_first, next) = (key(), key(), key(), key());
    in_range_holds(first, last, reference_first.unwrap_or_default(), next);
    string_holds(input);
    line_holds(input);
    entry_holds(input);
    row_holds(input);
    reference_holds(input, ident::is_path);
    reference_holds(input, ident::is_identifier);
    let [level, ..] = bytes_at::<4>(input, 8);
    geometry_holds(u64_at(input, 0), u32::from(level), u64_at(input, 12));
    descriptor_holds(u64_at(input, 0), &bytes_at(input, 8), &bytes_at(input, 72));
    seal_holds(input);
    set_holds(input);
    listing_holds::<Lines>(input, ident::is_path);
    listing_holds::<Rows>(input, ident::is_identifier);
    tree_holds(input);
    prefixes_hold(input);
}

// ── Name forms ──────────────────────────────────────────────────────────────

/// Whether `byte` may stand in an identifier's component.
const fn component_byte(byte: u8) -> bool
{
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-')
}

/// Whether `byte` is of the portable set of paths and versions.
const fn portable_byte(byte: u8) -> bool
{
    matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'+')
}

/// The identifier form, read by splitting at `.`: at most 255 bytes, two or
/// more components, each nonempty, of a-z, 0-9 and `-`, with no `-` at
/// either end.
fn identifier_reading(name: &[u8]) -> bool
{
    let components = || name.split(|&byte| byte == b'.');
    name.len() <= 255
        && components().nth(1).is_some()
        && components().all(|component| {
            !component.is_empty()
                && component.iter().all(|&byte| component_byte(byte))
                && component.first() != Some(&b'-')
                && component.last() != Some(&b'-')
        })
}

/// [`ident::is_identifier`] judges `name` as its reading does.
pub(crate) fn identifier_holds(name: &[u8])
{
    assert_eq!(
        ident::is_identifier(name),
        identifier_reading(name),
        "an identifier judged against its reading"
    );
}

/// The entry name form: 1 to 64 bytes of a-z, 0-9, `.`, `_`, `+`, `-`, the
/// first a letter or a digit.
fn entry_name_reading(name: &[u8]) -> bool
{
    (1..=64).contains(&name.len())
        && matches!(name.first(), Some(b'a'..=b'z' | b'0'..=b'9'))
        && name
            .iter()
            .all(|&byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'+' | b'-'))
}

/// [`ident::is_entry_name`] judges `name` as its reading does.
pub(crate) fn entry_name_holds(name: &[u8])
{
    assert_eq!(
        ident::is_entry_name(name),
        entry_name_reading(name),
        "an entry name judged against its reading"
    );
}

/// The relative path form, read by splitting at `/`: 1 to 255 bytes, every
/// component nonempty, of the portable set, and not ending in `.`.
fn path_reading(path: &[u8]) -> bool
{
    (1..=255).contains(&path.len())
        && path.split(|&byte| byte == b'/').all(|component| {
            !component.is_empty()
                && component.last() != Some(&b'.')
                && component.iter().all(|&byte| portable_byte(byte))
        })
}

/// [`ident::is_path`] judges `path` as its reading does.
pub(crate) fn path_holds(path: &[u8])
{
    assert_eq!(
        ident::is_path(path),
        path_reading(path),
        "a path judged against its reading"
    );
}

/// [`ident::is_version`] judges `version` as its reading does: 1 to 64
/// bytes of the portable set.
pub(crate) fn version_holds(version: &[u8])
{
    let reading =
        (1..=64).contains(&version.len()) && version.iter().all(|&byte| portable_byte(byte));
    assert_eq!(
        ident::is_version(version),
        reading,
        "a version judged against its reading"
    );
}

/// The order of keys, read byte by byte at each index with ASCII upper case
/// folded to lower case, a key that ends first before the other.
fn key_cmp_reading(left: &[u8], right: &[u8]) -> Ordering
{
    let fold = |byte: u8| {
        if byte.is_ascii_uppercase()
        {
            byte | 0x20
        }
        else
        {
            byte
        }
    };
    let mut at = 0usize;
    loop
    {
        match (left.get(at), right.get(at))
        {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(&l), Some(&r)) if fold(l) != fold(r) => return fold(l).cmp(&fold(r)),
            (Some(_), Some(_)) => at = at.saturating_add(1),
        }
    }
}

/// [`ident::key_cmp`] orders `left` and `right` as its reading does.
pub(crate) fn key_cmp_holds(left: &[u8], right: &[u8])
{
    assert_eq!(
        ident::key_cmp(left, right),
        key_cmp_reading(left, right),
        "two keys ordered against their reading"
    );
}

/// [`listing::follows`] takes `key` after `previous` exactly when the
/// reading orders it strictly after.
pub(crate) fn follows_holds(previous: Option<&[u8]>, key: &[u8])
{
    let reading = previous.is_none_or(|previous| key_cmp_reading(previous, key) == Ordering::Less);
    let read = listing::follows(previous, key, AppError::Order);
    assert!(
        match read
        {
            Ok(taken) => reading && same_place(taken, key),
            Err(refusal) => !reading && refusal == AppError::Order,
        },
        "a key judged in order against its reading"
    );
}

// ── Steps ───────────────────────────────────────────────────────────────────

/// Whether each string a step reads from `bytes` is at most 3 bytes long,
/// or begins past its end: the first at 0, each next `gaps`' bytes past the
/// one before. A proof takes such inputs, so each name form's judge loops at
/// most 3 times; the judges are proven on their own.
#[cfg(kani)]
pub(crate) fn strings_short(bytes: &[u8], gaps: &[usize]) -> bool
{
    let mut at = 0usize;
    for gap in gaps
    {
        let Some(&len) = bytes.get(at)
        else
        {
            return true;
        };
        if len > 3
        {
            return false;
        }
        at = at
            .saturating_add(usize::from(len))
            .saturating_add(1)
            .saturating_add(*gap);
    }
    true
}

/// The string at the start of `bytes`, read at its offsets: its length byte,
/// then that many bytes.
fn string_reading(bytes: &[u8]) -> Option<&[u8]>
{
    let len = usize::from(*bytes.first()?);
    bytes.get(1..)?.get(..len)
}

/// [`app::string`] reads the string at the start of `bytes` as its reading
/// does, and leaves the reader just past it.
pub(crate) fn string_holds(bytes: &[u8])
{
    let mut reader = Reader::new(bytes);
    let read = app::string(&mut reader);
    let reading = string_reading(bytes);
    let rest = reading.and_then(|string| bytes.get(string.len().saturating_add(1)..));
    assert!(
        match (read, reading)
        {
            (Some(read), Some(reading)) =>
                same_place(read, reading)
                    && rest.is_some_and(|rest| same_place(reader.rest(), rest)),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        },
        "a string read against its reading"
    );
}

/// A line as read: the path, the role byte, the length, the digest, the tree
/// root, and the bytes the line takes.
type LineShape<'a> = (&'a [u8], u8, u64, &'a [u8], Option<&'a [u8]>, usize);

/// The line at the start of `bytes`, read at its offsets: the path (a string
/// in the path form), the role (6 or 7), the length (u64), the digest (64
/// bytes), and the tree root (64 bytes) for a role of 7 and a length past
/// 4,096.
fn line_reading(bytes: &[u8]) -> Result<LineShape<'_>, AppError>
{
    let path = string_reading(bytes).ok_or(AppError::Truncated)?;
    if !ident::is_path(path)
    {
        return Err(AppError::Path);
    }
    let at = path.len().saturating_add(1);
    let role = *bytes.get(at).ok_or(AppError::Truncated)?;
    if role != 6 && role != 7
    {
        return Err(AppError::LineRole);
    }
    let length_at = at.saturating_add(1);
    let digest_at = length_at.saturating_add(8);
    let tree_at = digest_at.saturating_add(64);
    let digest = bytes.get(digest_at..tree_at).ok_or(AppError::Truncated)?;
    let length = u64_at(bytes, length_at);
    if role == 7 && length > 4096
    {
        let end = tree_at.saturating_add(64);
        let tree = bytes.get(tree_at..end).ok_or(AppError::Truncated)?;
        return Ok((path, role, length, digest, Some(tree), end));
    }
    Ok((path, role, length, digest, None, tree_at))
}

/// [`Line`]'s read takes the line at the start of `bytes` as its reading
/// does: the same refusal, or every field at its place and the same length.
pub(crate) fn line_holds(bytes: &[u8])
{
    let mut reader = Reader::new(bytes);
    let read = Line::read_at(&mut reader);
    let used = bytes.len().saturating_sub(reader.rest().len());
    match (read, line_reading(bytes))
    {
        (Ok(line), Ok((path, role, length, digest, tree, end))) =>
        {
            assert!(
                same_place(line.path, path)
                    && line.role.to_u8() == role
                    && line.length == length
                    && same_place(line.digest, digest)
                    && same_optional(line.tree.map(|root| &root[..]), tree)
                    && used == end,
                "a line read as another"
            );
        }
        (read, reading) =>
        {
            assert_eq!(
                read.err(),
                reading.err(),
                "a line judged against its reading"
            );
        }
    }
}

/// Whether two optional slices are both absent or both at one place.
fn same_optional(left: Option<&[u8]>, right: Option<&[u8]>) -> bool
{
    match (left, right)
    {
        (Some(left), Some(right)) => same_place(left, right),
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    }
}

/// An entry as read: its name, its executable, `presents`, `callers`, its
/// flags byte, the interpreter's pin, identifier and entry, and the bytes
/// the entry takes.
type EntryShape<'a> = (
    &'a [u8],
    &'a [u8],
    u8,
    u8,
    u8,
    Option<(&'a [u8], &'a [u8], &'a [u8])>,
    usize,
);

/// The entry at the start of `bytes`, read at its offsets: the name (entry
/// name form), the executable (path form), `presents` (1 to 3), `callers` (1
/// or 2), the flags (bits 0 to 3), and when bit 3 is set the pin (64 bytes),
/// the interpreter's identifier and its entry name.
fn entry_reading(bytes: &[u8]) -> Result<EntryShape<'_>, AppError>
{
    let name = string_reading(bytes).ok_or(AppError::Truncated)?;
    if !ident::is_entry_name(name)
    {
        return Err(AppError::EntryName);
    }
    let at = name.len().saturating_add(1);
    let exec = string_reading(bytes.get(at..).unwrap_or_default()).ok_or(AppError::Truncated)?;
    if !ident::is_path(exec)
    {
        return Err(AppError::Exec);
    }
    let at = at.saturating_add(exec.len()).saturating_add(1);
    let byte = |offset: usize| {
        bytes
            .get(at.saturating_add(offset))
            .copied()
            .ok_or(AppError::Truncated)
    };
    let presents = byte(0)?;
    if !(1..=3).contains(&presents)
    {
        return Err(AppError::Presents);
    }
    let callers = byte(1)?;
    if !(1..=2).contains(&callers)
    {
        return Err(AppError::Callers);
    }
    let flags = byte(2)?;
    if flags > 0x0f
    {
        return Err(AppError::Flags);
    }
    let at = at.saturating_add(3);
    if flags & 0x08 == 0
    {
        return Ok((name, exec, presents, callers, flags, None, at));
    }
    let pin_end = at.saturating_add(64);
    let pin = bytes.get(at..pin_end).ok_or(AppError::Truncated)?;
    let rest = bytes.get(pin_end..).unwrap_or_default();
    let identifier = string_reading(rest).ok_or(AppError::Truncated)?;
    if !ident::is_identifier(identifier)
    {
        return Err(AppError::Interpreter);
    }
    let rest = rest
        .get(identifier.len().saturating_add(1)..)
        .unwrap_or_default();
    let entry = string_reading(rest).ok_or(AppError::Truncated)?;
    if !ident::is_entry_name(entry)
    {
        return Err(AppError::Interpreter);
    }
    let end = pin_end
        .saturating_add(identifier.len())
        .saturating_add(entry.len())
        .saturating_add(2);
    Ok((
        name,
        exec,
        presents,
        callers,
        flags,
        Some((pin, identifier, entry)),
        end,
    ))
}

/// The `N` bytes of `bytes` at `at`, or `Truncated` when they pass its end.
fn bytes_or_truncated<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], AppError>
{
    if bytes.len() < at.saturating_add(N)
    {
        return Err(AppError::Truncated);
    }
    Ok(bytes_at(bytes, at))
}

/// [`Entry`]'s read takes the entry at the start of `bytes` as its reading
/// does: the same refusal, or every field at its place and the same length.
pub(crate) fn entry_holds(bytes: &[u8])
{
    let mut reader = Reader::new(bytes);
    let read = Entry::read_at(&mut reader);
    let used = bytes.len().saturating_sub(reader.rest().len());
    match (read, entry_reading(bytes))
    {
        (Ok(entry), Ok((name, exec, presents, callers, flags, interpreted, end))) =>
        {
            let triple = entry.interpreted.map(|interpreter| {
                (
                    &interpreter.pin[..],
                    interpreter.identifier,
                    interpreter.entry,
                )
            });
            let same_triple = match (triple, interpreted)
            {
                (Some((pin, identifier, entry)), Some((want_pin, want_identifier, want_entry))) =>
                {
                    same_place(pin, want_pin)
                        && same_place(identifier, want_identifier)
                        && same_place(entry, want_entry)
                }
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            };
            assert!(
                same_place(entry.name, name)
                    && same_place(entry.exec, exec)
                    && entry.presents as u8 == presents
                    && entry.callers as u8 == callers
                    && entry.hidden == (flags & 1 != 0)
                    && entry.runs_unsealed == (flags & 2 != 0)
                    && entry.interpreter == (flags & 4 != 0)
                    && same_triple
                    && used == end,
                "an entry read as another"
            );
        }
        (read, reading) =>
        {
            assert_eq!(
                read.err(),
                reading.err(),
                "an entry judged against its reading"
            );
        }
    }
}

/// A row as read: its identifier, pin, seal hash, `display`, the count and
/// the bytes of its command names, and the bytes the row takes.
type RowShape<'a> = (&'a [u8], &'a [u8], &'a [u8], bool, usize, &'a [u8], usize);

/// The row at the start of `bytes`, read at its offsets: the identifier
/// (identifier form), the pin and the seal hash (64 bytes each), the flags
/// (bit 0), the command count, and the command names, each in the entry
/// name form and strictly ascending.
fn row_reading(bytes: &[u8]) -> Result<RowShape<'_>, AppError>
{
    let identifier = string_reading(bytes).ok_or(AppError::Truncated)?;
    if !ident::is_identifier(identifier)
    {
        return Err(AppError::Identifier);
    }
    let pin_at = identifier.len().saturating_add(1);
    let hash_at = pin_at.saturating_add(64);
    let flags_at = hash_at.saturating_add(64);
    let pin = bytes.get(pin_at..hash_at).ok_or(AppError::Truncated)?;
    let seal_hash = bytes.get(hash_at..flags_at).ok_or(AppError::Truncated)?;
    let [flags] = bytes_or_truncated::<1>(bytes, flags_at)?;
    if flags > 1
    {
        return Err(AppError::Flags);
    }
    let count_at = flags_at.saturating_add(1);
    let [count] = bytes_or_truncated::<1>(bytes, count_at)?;
    let commands_at = count_at.saturating_add(1);
    let mut at = commands_at;
    let mut previous: Option<&[u8]> = None;
    for _ in 0..count
    {
        let command =
            string_reading(bytes.get(at..).unwrap_or_default()).ok_or(AppError::Truncated)?;
        if !ident::is_entry_name(command)
        {
            return Err(AppError::Command);
        }
        if previous.is_some_and(|previous| key_cmp_reading(previous, command) != Ordering::Less)
        {
            return Err(AppError::CommandOrder);
        }
        previous = Some(command);
        at = at.saturating_add(command.len()).saturating_add(1);
    }
    let commands = bytes.get(commands_at..at).unwrap_or_default();
    Ok((
        identifier,
        pin,
        seal_hash,
        flags == 1,
        usize::from(count),
        commands,
        at,
    ))
}

/// [`Row`]'s read takes the row at the start of `bytes` as its reading
/// does: the same refusal, or every field at its place and the same length.
pub(crate) fn row_holds(bytes: &[u8])
{
    let mut reader = Reader::new(bytes);
    let read = Row::read_at(&mut reader);
    let used = bytes.len().saturating_sub(reader.rest().len());
    match (read, row_reading(bytes))
    {
        (Ok(row), Ok((identifier, pin, seal_hash, display, count, commands, end))) =>
        {
            assert!(
                same_place(row.identifier, identifier)
                    && same_place(row.pin, pin)
                    && same_place(row.seal_hash, seal_hash)
                    && row.display == display
                    && row.commands.count() == count
                    && same_place(row.commands.as_bytes(), commands)
                    && used == end,
                "a row read as another"
            );
        }
        (read, reading) =>
        {
            assert_eq!(
                read.err(),
                reading.err(),
                "a row judged against its reading"
            );
        }
    }
}

/// A reference as its reading gives it: the first key, the length, the
/// digest, and the bytes it takes.
type ReferenceShape<'a> = (&'a [u8], u32, &'a [u8], usize);

/// The reference at the start of `bytes`, read at its offsets: the first
/// key (a string `is_key` takes), the length (u32, 1 to 65,536) and the
/// digest (64 bytes); and the bytes it takes.
fn reference_reading(
    bytes: &[u8],
    is_key: fn(&[u8]) -> bool,
) -> Result<ReferenceShape<'_>, AppError>
{
    let first = string_reading(bytes).ok_or(AppError::Truncated)?;
    if !is_key(first)
    {
        return Err(AppError::ReferenceKey);
    }
    let len_at = first.len().saturating_add(1);
    let len = u32::from_le_bytes(bytes_or_truncated::<4>(bytes, len_at)?);
    if !(1..=65_536).contains(&len)
    {
        return Err(AppError::ReferenceLength);
    }
    let digest_at = len_at.saturating_add(4);
    let end = digest_at.saturating_add(64);
    let digest = bytes.get(digest_at..end).ok_or(AppError::Truncated)?;
    Ok((first, len, digest, end))
}

/// [`Reference`]'s read takes the reference at the start of `bytes` as its
/// reading does, its key judged by `is_key`.
pub(crate) fn reference_holds(bytes: &[u8], is_key: fn(&[u8]) -> bool)
{
    let mut reader = Reader::new(bytes);
    let read = Reference::read(&mut reader, is_key);
    let used = bytes.len().saturating_sub(reader.rest().len());
    match (read, reference_reading(bytes, is_key))
    {
        (Ok(reference), Ok((first, len, digest, end))) =>
        {
            assert!(
                same_place(reference.first, first)
                    && reference.len == len
                    && same_place(reference.digest, digest)
                    && used == end,
                "a reference read as another"
            );
        }
        (read, reading) =>
        {
            assert_eq!(
                read.err(),
                reading.err(),
                "a reference judged against its reading"
            );
        }
    }
}

/// [`listing::in_range`] takes a sub-listing's first and last keys as the
/// reading does: the first is the reference's byte for byte, and the last,
/// when a next reference follows, orders before that one's first.
pub(crate) fn in_range_holds(
    first: Option<&[u8]>,
    last: Option<&[u8]>,
    reference_first: &[u8],
    next: Option<&[u8]>,
)
{
    let reading = first.is_some_and(|first| first == reference_first)
        && next.is_none_or(|next| {
            last.is_some_and(|last| key_cmp_reading(last, next) == Ordering::Less)
        });
    assert_eq!(
        listing::in_range(first, last, reference_first, next),
        reading,
        "a sub-listing's range judged against its reading"
    );
}

// ── Walks ───────────────────────────────────────────────────────────────────

/// The region of `bytes` from `start`, at which `reader` began, to where it
/// is now.
fn region<'a>(start: &'a [u8], reader: &Reader<'a>) -> &'a [u8]
{
    start
        .get(..start.len().saturating_sub(reader.rest().len()))
        .unwrap_or_default()
}

/// A list as walked: its count and its region.
type ListShape<'a> = (usize, &'a [u8]);

/// A walked list as its reading gives it: its shape, its first key and its
/// last.
type Walked<'a> = (ListShape<'a>, Option<&'a [u8]>, Option<&'a [u8]>);

/// Walk `count` items at `reader` with `read`, each key strictly after the
/// one before (`disordered` otherwise).
fn items_walk<'a, T>(
    reader: &mut Reader<'a>,
    count: usize,
    read: fn(&mut Reader<'a>) -> Result<T, AppError>,
    key: fn(&T) -> &'a [u8],
    disordered: AppError,
) -> Result<Walked<'a>, AppError>
{
    let start = reader.rest();
    let mut first = None;
    let mut last: Option<&[u8]> = None;
    for _ in 0..count
    {
        let item = read(reader)?;
        let key = key(&item);
        if last.is_some_and(|last| key_cmp_reading(last, key) != Ordering::Less)
        {
            return Err(disordered);
        }
        first = first.or(Some(key));
        last = Some(key);
    }
    Ok(((count, region(start, reader)), first, last))
}

/// Read one string at `reader` in the form `form` takes, `malformed`
/// otherwise.
fn string_in_form<'a>(
    reader: &mut Reader<'a>,
    form: fn(&[u8]) -> bool,
    malformed: AppError,
) -> Result<&'a [u8], AppError>
{
    let string = app::string(reader).ok_or(AppError::Truncated)?;
    if form(string)
    {
        Ok(string)
    }
    else
    {
        Err(malformed)
    }
}

/// Contents as walked: the kind, the count and the region of its items or
/// references.
type ContentsShape<'a> = (u8, usize, &'a [u8]);

/// Walk the contents of items `T` at `reader`: the kind (0 or 1), then for
/// 0 a u16 count of items, for 1 a u8 count, 1 or more, of references.
fn contents_walk<'a, T: Item<'a>>(reader: &mut Reader<'a>) -> Result<ContentsShape<'a>, AppError>
{
    let kind = reader.u8().ok_or(AppError::Truncated)?;
    match kind
    {
        0 =>
        {
            let count = reader.u16().ok_or(AppError::Truncated)?;
            let read = |reader: &mut Reader<'a>| {
                let mut rest = reader.rest();
                let item = T::read(&mut rest)?;
                reader.take(reader.rest().len().saturating_sub(rest.len()));
                Ok(item)
            };
            let ((count, bytes), _, _) =
                items_walk(reader, usize::from(count), read, T::key, AppError::Order)?;
            Ok((kind, count, bytes))
        }
        1 =>
        {
            let count = reader.u8().ok_or(AppError::Truncated)?;
            if count == 0
            {
                return Err(AppError::ListingCount);
            }
            let read = |reader: &mut Reader<'a>| Reference::read(reader, T::is_key);
            let ((count, bytes), _, _) = items_walk(
                reader,
                usize::from(count),
                read,
                |reference: &Reference<'a>| reference.first,
                AppError::ReferenceOrder,
            )?;
            Ok((kind, count, bytes))
        }
        _ => Err(AppError::ContentsKind),
    }
}

/// The shape of parsed contents.
fn contents_shape<'a, T: Item<'a>>(contents: &Contents<'a, T>) -> ContentsShape<'a>
{
    match contents
    {
        Contents::Inline(items) => (0, items.count(), items.as_bytes()),
        Contents::Listings(references) => (1, references.count(), references.as_bytes()),
    }
}

/// Whether two shapes of contents are one: the kind, the count and the
/// region at its place.
fn same_contents(left: ContentsShape<'_>, right: ContentsShape<'_>) -> bool
{
    left.0 == right.0 && left.1 == right.1 && same_place(left.2, right.2)
}

/// Whether two list shapes are one.
fn same_list(left: ListShape<'_>, right: ListShape<'_>) -> bool
{
    left.0 == right.0 && same_place(left.1, right.1)
}

/// A seal root as walked: `library`, the identifier, the version, the
/// groups, the entries and the contents.
type SealShape<'a> = (
    bool,
    &'a [u8],
    &'a [u8],
    ListShape<'a>,
    ListShape<'a>,
    ContentsShape<'a>,
);

/// The seal root `body` holds, walked: at most 32 KiB; the tag
/// `seraph/seal/v1`; the flags (bit 0); the identifier; the version; the
/// groups, each in the identifier form, ascending; the entries, ascending by
/// name; the contents of lines; nothing after.
fn seal_walk(body: &[u8]) -> Result<SealShape<'_>, AppError>
{
    if body.len() > ROOT_MAX
    {
        return Err(AppError::RootLength);
    }
    if body.len() < 16
    {
        return Err(AppError::Truncated);
    }
    if bytes_at::<16>(body, 0) != *b"seraph/seal/v1\0\0"
    {
        return Err(AppError::Tag);
    }
    let [flags] = bytes_or_truncated::<1>(body, 16)?;
    if flags > 1
    {
        return Err(AppError::Flags);
    }
    let mut reader = Reader::new(body.get(17..).unwrap_or_default());
    let identifier = string_in_form(&mut reader, ident::is_identifier, AppError::Identifier)?;
    let version = string_in_form(&mut reader, ident::is_version, AppError::Version)?;
    let group_count = reader.u8().ok_or(AppError::Truncated)?;
    let (groups, _, _) = items_walk(
        &mut reader,
        usize::from(group_count),
        |reader| string_in_form(reader, ident::is_identifier, AppError::Group),
        |group| *group,
        AppError::GroupOrder,
    )?;
    let entry_count = reader.u8().ok_or(AppError::Truncated)?;
    let (entries, _, _) = items_walk(
        &mut reader,
        usize::from(entry_count),
        Entry::read_at,
        |entry: &Entry<'_>| entry.name,
        AppError::EntryOrder,
    )?;
    let contents = contents_walk::<Line<'_>>(&mut reader)?;
    if !reader.rest().is_empty()
    {
        return Err(AppError::Trailing);
    }
    Ok((flags == 1, identifier, version, groups, entries, contents))
}

/// [`Seal::parse`] judges `body` as its walk does; an accepted seal's
/// lists hold their counts, and each inline line is located where it is.
pub(crate) fn seal_holds(body: &[u8])
{
    match (Seal::parse(body), seal_walk(body))
    {
        (Ok(seal), Ok((library, identifier, version, groups, entries, contents))) =>
        {
            assert!(
                seal.library == library
                    && same_place(seal.identifier, identifier)
                    && same_place(seal.version, version)
                    && same_list((seal.groups().count(), seal.groups().as_bytes()), groups)
                    && same_list((seal.entries().count(), seal.entries().as_bytes()), entries)
                    && same_contents(contents_shape(&seal.contents), contents),
                "a seal read as another"
            );
            assert_eq!(
                seal.groups().iter().count(),
                groups.0,
                "a group not read again"
            );
            assert_eq!(
                seal.entries().iter().count(),
                entries.0,
                "an entry not read again"
            );
            for entry in seal.entries()
            {
                assert_eq!(
                    seal.entry(entry.name),
                    Some(entry),
                    "an entry not found by its name"
                );
            }
            located_hold(&seal.contents);
        }
        (read, walked) =>
        {
            assert_eq!(read.err(), walked.err(), "a seal judged against its walk");
        }
    }
}

/// Each item of inline contents is located as itself; each reference of
/// listed contents locates its first key in its own sub-listing.
fn located_hold<'a, T: Item<'a> + PartialEq + core::fmt::Debug>(contents: &Contents<'a, T>)
{
    match contents
    {
        Contents::Inline(items) =>
        {
            assert_eq!(
                items.iter().count(),
                items.count(),
                "an item not read again"
            );
            for item in items
            {
                assert_eq!(
                    contents.locate(item.key()),
                    Location::Item(item),
                    "an item located elsewhere"
                );
            }
        }
        Contents::Listings(references) =>
        {
            assert_eq!(
                references.iter().count(),
                references.count(),
                "a reference not read again"
            );
            for (index, reference) in references.iter().enumerate()
            {
                assert_eq!(
                    contents.locate(reference.first),
                    Location::Listing { index, reference },
                    "a key located in another sub-listing"
                );
            }
        }
    }
}

/// The set root `body` holds, walked: at most 32 KiB; the tag
/// `seraph/set/v1`; the sequence (u64); the contents of rows; nothing after.
fn set_walk(body: &[u8]) -> Result<(u64, ContentsShape<'_>), AppError>
{
    if body.len() > ROOT_MAX
    {
        return Err(AppError::RootLength);
    }
    if body.len() < 16
    {
        return Err(AppError::Truncated);
    }
    if bytes_at::<16>(body, 0) != *b"seraph/set/v1\0\0\0"
    {
        return Err(AppError::Tag);
    }
    if body.len() < 24
    {
        return Err(AppError::Truncated);
    }
    let sequence = u64_at(body, 16);
    let mut reader = Reader::new(body.get(24..).unwrap_or_default());
    let contents = contents_walk::<Row<'_>>(&mut reader)?;
    if !reader.rest().is_empty()
    {
        return Err(AppError::Trailing);
    }
    Ok((sequence, contents))
}

/// [`Set::parse`] judges `body` as its walk does; each inline row is
/// located where it is.
pub(crate) fn set_holds(body: &[u8])
{
    match (Set::parse(body), set_walk(body))
    {
        (Ok(set), Ok((sequence, contents))) =>
        {
            assert!(
                set.sequence == sequence && same_contents(contents_shape(&set.contents), contents),
                "a set read as another"
            );
            located_hold(&set.contents);
        }
        (read, walked) =>
        {
            assert_eq!(read.err(), walked.err(), "a set judged against its walk");
        }
    }
}

/// The sub-listing `bytes` holds under `reference` and the next reference's
/// first key `next`, walked: at most 64 KiB and the reference's length; its
/// tag; a count of 1 or more; the items, ascending; nothing after; its
/// first key the reference's and its last before `next`.
fn listing_walk<'a, T: Item<'a>>(
    bytes: &'a [u8],
    reference: &Reference<'_>,
    next: Option<&[u8]>,
) -> Result<ListShape<'a>, AppError>
{
    if bytes.len() > 65_536 || usize::try_from(reference.len).ok() != Some(bytes.len())
    {
        return Err(AppError::ListingLength);
    }
    if bytes.len() < 16
    {
        return Err(AppError::Truncated);
    }
    if bytes_at::<16>(bytes, 0) != T::LISTING_TAG
    {
        return Err(AppError::Tag);
    }
    let count = u16::from_le_bytes(bytes_or_truncated::<2>(bytes, 16)?);
    if count == 0
    {
        return Err(AppError::ListingEmpty);
    }
    let mut reader = Reader::new(bytes.get(18..).unwrap_or_default());
    let read = |reader: &mut Reader<'a>| {
        let mut rest = reader.rest();
        let item = T::read(&mut rest)?;
        reader.take(reader.rest().len().saturating_sub(rest.len()));
        Ok(item)
    };
    let (items, first, last) = items_walk(
        &mut reader,
        usize::from(count),
        read,
        T::key,
        AppError::Order,
    )?;
    if !reader.rest().is_empty()
    {
        return Err(AppError::Trailing);
    }
    let in_range = first == Some(reference.first)
        && next.is_none_or(|next| {
            last.is_some_and(|last| key_cmp_reading(last, next) == Ordering::Less)
        });
    if !in_range
    {
        return Err(AppError::ListingRange);
    }
    Ok(items)
}

/// [`Listing`]'s parse judges `bytes` as its walk does, under the
/// reference its own first item and length give, with no next reference and
/// with one whose first key is its own first; and [`Listing::open`] opens it
/// under a root that references it by its SHA-512, and refuses it under
/// another digest.
/// An item type at every lifetime: a sub-listing's items borrow from its
/// bytes, and the root [`open_holds`] writes is its own, so the property
/// names the type at the lifetime of each.
pub(crate) trait Family
{
    type Of<'b>: Item<'b> + PartialEq + core::fmt::Debug;
}

/// The lines of a seal.
pub(crate) enum Lines {}

impl Family for Lines
{
    type Of<'b> = Line<'b>;
}

/// The rows of a set.
pub(crate) enum Rows {}

impl Family for Rows
{
    type Of<'b> = Row<'b>;
}

pub(crate) fn listing_holds<'a, F: Family>(bytes: &'a [u8], is_key: fn(&[u8]) -> bool)
{
    let mut first_item = bytes.get(18..).unwrap_or_default();
    let first = F::Of::<'a>::read(&mut first_item).map_or(&[][..], |item| item.key());
    let digest: Digest = crypto::sha512(bytes);
    let reference = Reference {
        first,
        len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        digest: &digest,
    };
    for next in [None, Some(first)]
    {
        match (
            Listing::<F::Of<'a>>::parse(bytes, &reference, next),
            listing_walk::<F::Of<'a>>(bytes, &reference, next),
        )
        {
            (Ok(listing), Ok(items)) =>
            {
                assert!(
                    same_list((listing.items().count(), listing.items().as_bytes()), items),
                    "a sub-listing read as another"
                );
                for item in listing.items()
                {
                    assert_eq!(
                        listing.get(item.key()),
                        Some(item),
                        "an item not found by its key"
                    );
                }
            }
            (read, walked) =>
            {
                assert_eq!(
                    read.err(),
                    walked.err(),
                    "a sub-listing judged against its walk"
                );
            }
        }
    }
    if is_key(first)
    {
        open_holds::<F>(bytes, &reference);
    }
}

/// [`Listing::open`] of `bytes` under a root of one reference: under its own
/// digest as the parse judges it, under another digest refused by its hash,
/// and at an index the root does not list refused.
fn open_holds<F: Family>(bytes: &[u8], reference: &Reference<'_>)
{
    let mut other = *reference.digest;
    if let Some(byte) = other.first_mut()
    {
        *byte ^= 1;
    }
    for (digest, opens) in [(reference.digest, true), (&other, false)]
    {
        let mut root = [0u8; 400];
        let mut writer = crate::wire::Writer::new(&mut root);
        let listed = Reference {
            digest,
            ..*reference
        };
        let written = writer
            .put(&[1, 1])
            .and_then(|()| listed.put(&mut writer))
            .map(|()| writer.len());
        let Some(encoded) = written.ok().and_then(|len| root.get(..len))
        else
        {
            return;
        };
        let Ok(contents) = Contents::<F::Of<'_>>::read(&mut Reader::new(encoded))
        else
        {
            return;
        };
        let expected = if opens
        {
            Listing::<F::Of<'_>>::parse(bytes, reference, None).err()
        }
        else
        {
            Some(AppError::ListingHash)
        };
        assert_eq!(
            Listing::<F::Of<'_>>::open(bytes, &contents, 0).err(),
            expected,
            "a sub-listing opened against its parse"
        );
        assert_eq!(
            Listing::<F::Of<'_>>::open(bytes, &contents, 1).err(),
            Some(AppError::ListingIndex),
            "a sub-listing opened past the root's"
        );
    }
}

// ── The hash tree ───────────────────────────────────────────────────────────

/// The shape of the tree of a file of `length` bytes, read by division: the
/// blocks, `length` over 4,096 rounded up, and the levels of nodes, the
/// number of divisions by 64, rounded up, that bring the blocks to 1.
fn geometry_reading(length: u64) -> Option<(u64, u32)>
{
    if length == 0
    {
        return None;
    }
    let blocks = length.div_ceil(4096);
    let mut count = blocks;
    let mut levels = 0u32;
    while count > 1
    {
        count = count.div_ceil(64);
        levels = levels.saturating_add(1);
    }
    Some((blocks, levels))
}

/// [`Geometry`] of `length` is its reading: the blocks, the levels, the
/// count at `level` (the blocks divided by 64 for each level, rounded up),
/// and the length of block `index`.
pub(crate) fn geometry_holds(length: u64, level: u32, index: u64)
{
    let geometry = Geometry::new(length);
    assert_eq!(
        geometry.map(|geometry| (geometry.blocks(), geometry.levels())),
        geometry_reading(length),
        "a tree's shape against its reading"
    );
    let Some(geometry) = geometry
    else
    {
        return;
    };
    assert!(geometry.levels() <= 9, "a tree past its levels");
    if level <= 10
    {
        let mut count = geometry.blocks();
        for _ in 0..level
        {
            count = count.div_ceil(64);
        }
        assert_eq!(
            geometry.count(level),
            count,
            "a level's count against its reading"
        );
    }
    let block_len = (index < geometry.blocks())
        .then(|| length.saturating_sub(index.saturating_mul(4096)).min(4096))
        .and_then(|len| usize::try_from(len).ok());
    assert_eq!(
        geometry.block_len(index),
        block_len,
        "a block's length against its reading"
    );
}

/// [`tree::descriptor`] lays out its fields at their offsets: the tag
/// `seraph/tree/v1`, 4,096 (u32), the length (u64), the salt, the top.
pub(crate) fn descriptor_holds(length: u64, salt: &Digest, top: &Digest)
{
    let descriptor = tree::descriptor(length, salt, top);
    assert!(
        descriptor.len() == 156
            && bytes_at::<16>(&descriptor, 0) == *b"seraph/tree/v1\0\0"
            && bytes_at::<4>(&descriptor, 16) == 4096u32.to_le_bytes()
            && u64_at(&descriptor, 20) == length
            && bytes_at::<64>(&descriptor, 28) == *salt
            && bytes_at::<64>(&descriptor, 92) == *top,
        "a descriptor laid out against its reading"
    );
}

/// The hash at `level` and `index` of the tree of `file` salted with
/// `salt`, read top down by index: a leaf, SHA-512(`seraph/tree/blk` ||
/// salt || block `index`), or a node, SHA-512(`seraph/tree/node` || salt ||
/// the hashes `64 · index` to `64 · index + 63` of the level below, as many
/// as that level holds).
fn hash_reading(file: &[u8], salt: &Digest, level: u32, index: u64) -> Digest
{
    let mut hasher = crypto::Sha512::new();
    let Some(below) = level.checked_sub(1)
    else
    {
        let from = usize::try_from(index.saturating_mul(4096)).unwrap_or(usize::MAX);
        let block = file.get(from..).unwrap_or_default();
        hasher.update(b"seraph/tree/blk\0");
        hasher.update(salt);
        hasher.update(block.get(..block.len().min(4096)).unwrap_or_default());
        return hasher.finalize();
    };
    let mut count = file_length(file).div_ceil(4096);
    for _ in 0..below
    {
        count = count.div_ceil(64);
    }
    hasher.update(b"seraph/tree/node");
    hasher.update(salt);
    let from = index.saturating_mul(64);
    for child in from..count.min(from.saturating_add(64))
    {
        hasher.update(&hash_reading(file, salt, below, child));
    }
    hasher.finalize()
}

/// The length of `file` as a `u64`.
fn file_length(file: &[u8]) -> u64
{
    u64::try_from(file.len()).unwrap_or(u64::MAX)
}

/// [`tree::tree_root`] of `file` is its reading: the descriptor's hash over
/// the length, the file's SHA-512 as the salt, and the top read by index;
/// and the file less its last byte, or with a byte more, has another root.
pub(crate) fn tree_holds(file: &[u8])
{
    let root = tree::tree_root(file);
    let Some((_, levels)) = geometry_reading(file_length(file))
    else
    {
        assert_eq!(
            root,
            Err(tree::TreeError::Length),
            "an empty file's tree against its reading"
        );
        return;
    };
    let salt = crypto::sha512(file);
    let top = hash_reading(file, &salt, levels, 0);
    let reading = crypto::sha512(&tree::descriptor(file_length(file), &salt, &top));
    assert_eq!(root, Ok(reading), "a tree root against its reading");
    let truncated = file.get(..file.len().saturating_sub(1)).unwrap_or_default();
    assert_ne!(
        tree::tree_root(truncated),
        root,
        "a truncated file under its file's root"
    );
}

// ── The prefix check ────────────────────────────────────────────────────────

/// [`app::lies_under_all`] takes `name` under `prefixes` exactly when the
/// reading takes it under each: an empty prefix holds every name, and a
/// prefix holds a name that equals it or begins with it and a `.`.
pub(crate) fn lies_under_all_holds(name: &[u8], prefixes: &[&[u8]])
{
    let under = |prefix: &[u8]| {
        prefix.is_empty()
            || name == prefix
            || (name.len() > prefix.len()
                && name.get(..prefix.len()) == Some(prefix)
                && name.get(prefix.len()) == Some(&b'.'))
    };
    assert_eq!(
        app::lies_under_all(name, prefixes.iter().copied()),
        prefixes.iter().all(|prefix| under(prefix)),
        "a name under prefixes against its reading"
    );
}

/// The prefix check on `input` cut at its first two NULs: the name, then
/// one or two prefixes.
fn prefixes_hold(input: &[u8])
{
    let mut parts = input.splitn(3, |&byte| byte == 0);
    let name = parts.next().unwrap_or_default();
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    lies_under_all_holds(name, &[first]);
    lies_under_all_holds(name, &[first, second]);
}
