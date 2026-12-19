// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/property/records.rs

//! The contract of the fixed-form records of a statement's machine profiles
//! (`crate::record`) as one property over any input,
//! [`sessiond_records_holds`], which the fuzz target `sessiond-records`
//! (`xtask/fuzz/targets`) drives, the replay test of the checked-in inputs
//! under `fuzz/sessiond-records/` runs on every `cargo xtask test`, and the
//! `proofs` module of `crate::record` checks on every input up to its
//! bounds (docs/testing.md § Fuzzing, § Bounded verification).
//!
//! Each check reads the bytes by the layout of
//! services/sessiond/docs/configuration.md § Machine profiles, never through
//! the code it checks: the header ([`header_reading`]), a record's head
//! ([`head_reading`]), its scalars ([`scalars_reading`]), its leader
//! ([`leader_reading`]) and each list ([`list_reading`]), and the encoder's
//! refusals ([`unfit_reading`]). A list's value and the rules that span keys
//! are read by the profile format's own readings
//! (`super::profile_step_reading`, `super::profile_finish_reading`), and the
//! name form is `objsig`'s, proved in its crate.

use svc_grammar::Entry;

use crate::profile::{self, Fields, KEYS, Leader, Profile, RESTART_LIMIT_MAX, key};
use crate::record::{
    self, Decoded, Fault, HEADER_MAGIC, LEADER_FIELD, LIST_FIELDS, NAME_MAX, PROFILE_MAGIC,
    PROFILES_MAX, RECORD_SIZE, Refusal, Unfit, VERSION,
};
use crate::value::TIME_MAX_MS;
use crate::{Error, ErrorKind};

/// The names an input's profile file is read under: its first byte picks
/// one. The last is not of the name form.
const NAMES: [&str; 4] = ["machine", "operator", "p", "Machine"];

/// The keys of the lists, in the order of [`LIST_FIELDS`].
const LIST_KEYS: [usize; 4] = [key::REQUIRES, key::SETS, key::ENDPOINTS, key::USES];

/// The offset of each list's length, then of its field, in the order of
/// [`LIST_FIELDS`], by the layout: the four lengths from byte 452, then the
/// fields one after another from byte 460.
const LIST_AT: [(usize, usize); 4] = [(452, 460), (454, 1036), (456, 1324), (458, 2092)];

/// Check the record codec's contract on `input`: its first byte picks the
/// profile name ([`NAMES`]); the rest's first [`RECORD_SIZE`] bytes, zero
/// past its end, are read as a header and as a record, and the whole rest as
/// that profile's file, written as a record and decoded back.
///
/// # Panics
///
/// When the codec breaks its contract on `input`: a defect of the codec.
pub fn sessiond_records_holds(input: &[u8])
{
    let (selector, rest) = input.split_first().unwrap_or((&0, &[]));
    let name = NAMES
        .get(usize::from(*selector).checked_rem(NAMES.len()).unwrap_or(0))
        .copied()
        .unwrap_or("p");
    let mut bytes = [0u8; RECORD_SIZE];
    for (to, from) in bytes.iter_mut().zip(rest)
    {
        *to = *from;
    }
    header_holds(&bytes);
    record_holds(&bytes);
    file_holds(name.as_bytes(), rest, &mut bytes);
}

/// The little-endian integer of `N` bytes at `offset`, zero past the end.
fn le(bytes: &[u8], offset: usize, n: usize) -> u64
{
    (0..n).rev().fold(0u64, |value, i| {
        let byte = offset
            .checked_add(i)
            .and_then(|at| bytes.get(at))
            .copied()
            .unwrap_or(0);
        (value << 8) | u64::from(byte)
    })
}

/// Whether every byte of `bytes` from `start` to `end` is zero.
fn zeros(bytes: &[u8], start: usize, end: usize) -> bool
{
    bytes
        .get(start..end)
        .is_some_and(|run| run.iter().all(|&b| b == 0))
}

/// Whether the mask `keys` sets the key at `index`.
fn sets(keys: u32, index: usize) -> bool
{
    u32::try_from(index)
        .ok()
        .and_then(|index| keys.checked_shr(index))
        .is_some_and(|word| word & 1 == 1)
}

/// The refusal of the field of the key at `index`.
fn field(index: usize) -> Fault
{
    Fault::Field(KEYS.get(index).copied().unwrap_or_default())
}

/// The header's first 12 bytes `fields` by the layout: the magic, the
/// version, and a count of at most [`PROFILES_MAX`].
fn header_fields_reading(fields: &[u8]) -> Result<usize, Fault>
{
    if fields.get(..8) != Some(&HEADER_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if le(fields, 8, 2) != u64::from(VERSION)
    {
        return Err(Fault::Version);
    }
    let count = usize::try_from(le(fields, 10, 2)).unwrap_or(usize::MAX);
    if count > PROFILES_MAX
    {
        return Err(Fault::Count);
    }
    Ok(count)
}

/// The header `bytes` by the layout: its first 12 bytes
/// ([`header_fields_reading`]), and every byte past the count zero.
fn header_reading(bytes: &[u8; RECORD_SIZE]) -> Result<usize, Fault>
{
    let count = header_fields_reading(bytes.get(..12).unwrap_or_default())?;
    if !zeros(bytes, 12, RECORD_SIZE)
    {
        return Err(Fault::Reserved);
    }
    Ok(count)
}

/// [`record::decode_header_fields`] reads the header's fields `fields` as
/// [`header_fields_reading`] does.
#[cfg(kani)]
pub(crate) fn header_fields_holds(fields: &[u8])
{
    assert_eq!(
        record::decode_header_fields(fields),
        header_fields_reading(fields),
        "a header's fields misjudged"
    );
}

/// [`record::decode_header`] reads the header `bytes` as
/// [`header_reading`] does, and a header it takes is the one
/// [`record::encode_header`] writes for its count.
pub(crate) fn header_holds(bytes: &[u8; RECORD_SIZE])
{
    let read = header_reading(bytes);
    assert_eq!(record::decode_header(bytes), read, "a header misjudged");
    if let Ok(count) = read
    {
        let mut out = [0u8; RECORD_SIZE];
        record::encode_header(count, &mut out);
        assert!(out == *bytes, "a header taken is not its count's encoding");
    }
}

/// A record's head `head`, its bytes up to the end of the name's field,
/// that field all of `head` from byte 16, by the layout: the magic, the
/// version, a key mask of the format's keys without `seeds`, a name of 1 to
/// [`NAME_MAX`] bytes of the name form with zero after it to the field's
/// end, and zero at byte 11.
fn head_fields_reading(head: &[u8]) -> Result<(u32, &str), Fault>
{
    if head.get(..8) != Some(&PROFILE_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if le(head, 8, 2) != u64::from(VERSION)
    {
        return Err(Fault::Version);
    }
    let keys = u32::try_from(le(head, 12, 4)).unwrap_or(u32::MAX);
    let past = u32::try_from(KEYS.len()).unwrap_or(u32::MAX);
    if keys.checked_shr(past).unwrap_or(0) != 0 || sets(keys, key::SEEDS)
    {
        return Err(Fault::Keys);
    }
    let len = usize::from(head.get(10).copied().unwrap_or(0));
    let end = 16usize.saturating_add(len);
    let Some(name) = head.get(16..end)
    else
    {
        return Err(Fault::Name);
    };
    if len == 0
        || len > NAME_MAX
        || !zeros(head, end, head.len())
        || !objsig::app::ident::is_entry_name(name)
    {
        return Err(Fault::Name);
    }
    let name = core::str::from_utf8(name).map_err(|_| Fault::Name)?;
    if !zeros(head, 11, 12)
    {
        return Err(Fault::Reserved);
    }
    Ok((keys, name))
}

/// A record's head by the layout: its first 80 bytes
/// ([`head_fields_reading`]), and zero at bytes 92 to 95 and from 3372 to
/// the end.
pub(crate) fn head_reading(bytes: &[u8; RECORD_SIZE]) -> Result<(u32, &str), Fault>
{
    let (keys, name) = head_fields_reading(bytes.get(..80).unwrap_or_default())?;
    if !(zeros(bytes, 92, 96) && zeros(bytes, 3372, RECORD_SIZE))
    {
        return Err(Fault::Reserved);
    }
    Ok((keys, name))
}

/// [`record::decode_head_fields`] reads the head `head` as
/// [`head_fields_reading`] does.
#[cfg(kani)]
pub(crate) fn head_fields_holds(head: &[u8])
{
    assert_eq!(
        record::decode_head_fields(head),
        head_fields_reading(head),
        "a record's head misjudged"
    );
}

/// The scalar byte at `offset` of the key at `index`: `min` to `max` when
/// `keys` sets the key, zero when not.
fn scalar_byte(
    bytes: &[u8],
    keys: u32,
    index: usize,
    offset: usize,
    range: (u8, u8),
) -> Result<u8, Fault>
{
    let byte = bytes.get(offset).copied().unwrap_or(u8::MAX);
    let fits = if sets(keys, index)
    {
        range.0 <= byte && byte <= range.1
    }
    else
    {
        byte == 0
    };
    if fits { Ok(byte) } else { Err(field(index)) }
}

/// The scalar word at `offset` of `n` bytes of the key at `index`: one
/// `form` takes when `keys` sets the key, zero when not.
fn scalar_word(
    bytes: &[u8],
    keys: u32,
    index: usize,
    (offset, n): (usize, usize),
    form: impl Fn(u64) -> bool,
) -> Result<Option<u64>, Fault>
{
    let word = le(bytes, offset, n);
    match (sets(keys, index), word)
    {
        (true, word) if form(word) => Ok(Some(word)),
        (false, 0) => Ok(None),
        _ => Err(field(index)),
    }
}

/// The scalars of the record `bytes` whose mask is `keys`, by the layout,
/// in the order of their offsets: each enum a byte of 1 or 2 at bytes 80 to
/// 83 (`preset`, `start`, `persist`, `on_exit`, the second variant 2),
/// each yes or no a byte of 0 or 1 at 84 to 86 (`private_image`,
/// `debug_opt_out`, `view_system`), `trust` a byte of 0 to 3 at 87 (bit 0
/// `machine`, bit 1 `owner`), `restart_limit` a word of 1 to
/// [`RESTART_LIMIT_MAX`] at 88, the two sizes whole MiB at 96 and 104 with 0
/// for `none`, `restart_backoff` 1 ms to [`TIME_MAX_MS`] at 112 and
/// `hangup_grace` at most [`TIME_MAX_MS`] at 120; a key not set zero.
pub(crate) fn scalars_reading(
    bytes: &[u8; RECORD_SIZE],
    keys: u32,
) -> Result<Fields<'static>, Fault>
{
    let mut fields = Fields::default();
    let two = (1, 2);
    if scalar_byte(bytes, keys, key::PRESET, 80, two)? == 2
    {
        fields.preset = profile::Preset::Server;
    }
    if scalar_byte(bytes, keys, key::START, 81, two)? == 2
    {
        fields.start = profile::Start::Boot;
    }
    if scalar_byte(bytes, keys, key::PERSIST, 82, two)? == 2
    {
        fields.persist = profile::Persist::None;
    }
    if scalar_byte(bytes, keys, key::ON_EXIT, 83, two)? == 2
    {
        fields.on_exit = profile::OnExit::Shutdown;
    }
    let yes = (0, 1);
    fields.private_image = scalar_byte(bytes, keys, key::PRIVATE_IMAGE, 84, yes)? == 1;
    let debug = scalar_byte(bytes, keys, key::DEBUG_OPT_OUT, 85, yes)?;
    if sets(keys, key::DEBUG_OPT_OUT)
    {
        fields.debug_opt_out = Some(debug == 1);
    }
    fields.view_system = scalar_byte(bytes, keys, key::VIEW_SYSTEM, 86, yes)? == 1;
    let trust = scalar_byte(bytes, keys, key::TRUST, 87, (0, 3))?;
    if sets(keys, key::TRUST)
    {
        fields.trust = Some(profile::Trust {
            machine: trust & 1 == 1,
            owner: trust & 2 == 2,
        });
    }
    let limit = scalar_word(bytes, keys, key::RESTART_LIMIT, (88, 4), |limit| {
        (1..=u64::from(RESTART_LIMIT_MAX)).contains(&limit)
    })?;
    fields.restart_limit = limit.and_then(|limit| u32::try_from(limit).ok());
    let whole_mib = |size: u64| size.trailing_zeros() >= 20;
    fields.memory_max =
        scalar_word(bytes, keys, key::MEMORY_MAX, (96, 8), whole_mib)?.filter(|&size| size != 0);
    fields.services_share = scalar_word(bytes, keys, key::SERVICES_SHARE, (104, 8), whole_mib)?
        .filter(|&size| size != 0);
    fields.restart_backoff_ms = scalar_word(bytes, keys, key::RESTART_BACKOFF, (112, 8), |ms| {
        (1..=TIME_MAX_MS).contains(&ms)
    })?;
    fields.hangup_grace_ms = scalar_word(bytes, keys, key::HANGUP_GRACE, (120, 8), |ms| {
        ms <= TIME_MAX_MS
    })?
    .unwrap_or(0);
    Ok(fields)
}

/// [`record::decode_scalars`] reads the scalars of `bytes` under the mask
/// `keys` as [`scalars_reading`] does.
#[cfg(kani)]
pub(crate) fn scalars_holds(bytes: &[u8; RECORD_SIZE], keys: u32)
{
    let mut fields = Fields::default();
    let got = record::decode_scalars(bytes, keys, &mut fields).map(|()| fields);
    assert_eq!(
        got,
        scalars_reading(bytes, keys),
        "a record's scalars misread"
    );
}

/// The bytes of `bytes` from `start`, `len` of them, as one line of text:
/// printable ASCII, a tab or a space.
fn text(bytes: &[u8], start: usize, len: usize) -> Option<&str>
{
    let run = bytes.get(start..start.checked_add(len)?)?;
    run.iter()
        .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
        .then(|| core::str::from_utf8(run).ok())
        .flatten()
}

/// The leader of the kind byte `kind`, the path's or identifier's length
/// and field `text` and the entry's length and field `entry`, under the mask
/// `keys`: when `keys` sets it, a kind of 1 (a program) or 2 (an app), each
/// length at most its field's size, each text then zero to its field's end,
/// an entry of none for a program, the words reading as a leader
/// (`super::leader_of_reading`); when not, the kind, both lengths and both
/// fields zero.
fn leader_fields_reading<'a>(
    keys: u32,
    kind: u8,
    (text_len, text_field): (usize, &'a [u8]),
    (entry_len, entry_field): (usize, &'a [u8]),
) -> Result<Option<Leader<'a>>, Fault>
{
    let refused = field(key::LEADER);
    if !sets(keys, key::LEADER)
    {
        let blank = kind == 0
            && text_len == 0
            && entry_len == 0
            && zeros(text_field, 0, text_field.len())
            && zeros(entry_field, 0, entry_field.len());
        return if blank { Ok(None) } else { Err(refused) };
    }
    if text_len > text_field.len() || entry_len > entry_field.len()
    {
        return Err(refused);
    }
    if !zeros(text_field, text_len, text_field.len())
        || !zeros(entry_field, entry_len, entry_field.len())
    {
        return Err(refused);
    }
    let words = match (
        kind,
        text(text_field, 0, text_len),
        text(entry_field, 0, entry_len),
    )
    {
        (1, Some(path), Some("")) => [Some("program"), Some(path), None, None],
        (2, Some(identifier), Some(entry)) => [Some("app"), Some(identifier), Some(entry), None],
        _ => return Err(refused),
    };
    super::leader_of_reading(words).map(Some).ok_or(refused)
}

/// The leader of the record `bytes` whose mask is `keys`, by the layout:
/// the kind byte at 128, the entry's length at 129, the path's or
/// identifier's length at 130, its field of [`LEADER_FIELD`] bytes from 132
/// and the entry's of [`NAME_MAX`] bytes from 388, read as
/// [`leader_fields_reading`] reads them.
fn leader_reading(bytes: &[u8; RECORD_SIZE], keys: u32) -> Result<Option<Leader<'_>>, Fault>
{
    let kind = bytes.get(128).copied().unwrap_or(0);
    let entry_len = usize::from(bytes.get(129).copied().unwrap_or(0));
    let text_len = usize::try_from(le(bytes, 130, 2)).unwrap_or(usize::MAX);
    let text_field = bytes.get(132..132 + LEADER_FIELD).unwrap_or_default();
    let entry_field = bytes.get(388..388 + NAME_MAX).unwrap_or_default();
    leader_fields_reading(keys, kind, (text_len, text_field), (entry_len, entry_field))
}

/// [`record::decode_leader_fields`] reads the leader of `kind`, `text` and
/// `entry` under the mask `keys` as [`leader_fields_reading`] does.
#[cfg(kani)]
pub(crate) fn leader_fields_holds(keys: u32, kind: u8, text: (usize, &[u8]), entry: (usize, &[u8]))
{
    assert_eq!(
        record::decode_leader_fields(keys, kind, text, entry),
        leader_fields_reading(keys, kind, text, entry),
        "a record's leader misread"
    );
}

/// The list `text` of the key `index` that `fields` holds.
fn list<'a>(fields: &Fields<'a>, index: usize) -> &'a str
{
    match index
    {
        key::REQUIRES => fields.requires,
        key::SETS => fields.sets,
        key::ENDPOINTS => fields.endpoints,
        key::USES => fields.uses,
        _ => "",
    }
}

/// The text of the list of the key at `slot` of [`LIST_KEYS`] whose length
/// is `len` and whose field is `run`, under the mask `keys`: when `keys`
/// sets its key, a length of 1 to the field's size, its text then zero to
/// the field's end, the text one line (each byte a tab or printable ASCII)
/// of its words joined by one space (no tab, no space first, last or after
/// a space); when not, a length and a field of zero, and no text.
fn list_text_reading(
    keys: u32,
    slot: usize,
    (len, run): (usize, &[u8]),
) -> Result<Option<&[u8]>, Fault>
{
    let refused = field(LIST_KEYS.get(slot).copied().unwrap_or(usize::MAX));
    if !LIST_KEYS.get(slot).is_some_and(|&index| sets(keys, index))
    {
        return if len == 0 && zeros(run, 0, run.len())
        {
            Ok(None)
        }
        else
        {
            Err(refused)
        };
    }
    if len == 0 || len > run.len() || !zeros(run, len, run.len())
    {
        return Err(refused);
    }
    let value = run.get(..len).unwrap_or_default();
    let one_line = value
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b));
    let joined = !value.contains(&b'\t')
        && value.first() != Some(&b' ')
        && value.last() != Some(&b' ')
        && !value.windows(2).any(|pair| pair == b"  ");
    if one_line && joined
    {
        Ok(Some(value))
    }
    else
    {
        Err(refused)
    }
}

/// The list text `value` of the key at `slot` of [`LIST_KEYS`], of the
/// profile `name`, as the key's line takes it
/// (`super::profile_step_reading`). A value the line refuses is the
/// field's refusal; a rule of the line that spans the profile (a list naming
/// it) is [`Fault::Profile`].
fn list_value_reading<'a>(slot: usize, name: &str, value: &'a str) -> Result<&'a str, Fault>
{
    let Some(&index) = LIST_KEYS.get(slot)
    else
    {
        return Err(Fault::Field(""));
    };
    let mut fields = Fields::default();
    let entry = Entry {
        line: 1,
        key: KEYS.get(index).copied().unwrap_or_default(),
        value,
    };
    match super::profile_step_reading(&mut fields, name, entry)
    {
        Ok(()) => Ok(list(&fields, index)),
        Err(Error {
            kind: ErrorKind::Value(_),
            ..
        }) => Err(field(index)),
        Err(Error { kind, .. }) => Err(Fault::Profile(kind)),
    }
}

/// The list of the key at `slot` of [`LIST_KEYS`] whose length and field
/// are `list`, under the mask `keys`, of the profile `name`: its text
/// ([`list_text_reading`]) as the key's line takes it
/// ([`list_value_reading`]); empty when the mask does not set the key.
fn list_field_reading<'a>(
    keys: u32,
    slot: usize,
    name: &str,
    list: (usize, &'a [u8]),
) -> Result<&'a str, Fault>
{
    let Some(bytes) = list_text_reading(keys, slot, list)?
    else
    {
        return Ok("");
    };
    let refused = field(LIST_KEYS.get(slot).copied().unwrap_or(usize::MAX));
    let value = core::str::from_utf8(bytes).map_err(|_| refused)?;
    list_value_reading(slot, name, value)
}

/// The list at `slot` of [`LIST_FIELDS`] of the record `bytes` whose
/// mask is `keys` and whose profile is `name`, by the layout: its length
/// and its field at the slot's offsets ([`LIST_AT`]), read as
/// [`list_field_reading`] reads them.
fn list_reading<'a>(
    bytes: &'a [u8; RECORD_SIZE],
    keys: u32,
    slot: usize,
    name: &str,
) -> Result<&'a str, Fault>
{
    let (Some(&(len_at, start)), Some(&size)) = (LIST_AT.get(slot), LIST_FIELDS.get(slot))
    else
    {
        return Err(Fault::Field(""));
    };
    let len = usize::try_from(le(bytes, len_at, 2)).unwrap_or(usize::MAX);
    let list = bytes
        .get(start..start.saturating_add(size))
        .unwrap_or_default();
    list_field_reading(keys, slot, name, (len, list))
}

/// [`record::list_text`] reads the text of the list of the key at `slot`
/// whose length and field are `list`, under the mask `keys`, as
/// [`list_text_reading`] does.
#[cfg(kani)]
pub(crate) fn list_text_holds(keys: u32, slot: usize, list: (usize, &[u8]))
{
    let Some(&index) = LIST_KEYS.get(slot)
    else
    {
        return;
    };
    assert_eq!(
        record::list_text(keys, index, list),
        list_text_reading(keys, slot, list),
        "a record's list text misread"
    );
}

/// [`record::take_list`] takes the list text `value` of the key at `slot`,
/// of the profile `name`, as [`list_value_reading`] does.
#[cfg(kani)]
pub(crate) fn list_value_holds(slot: usize, name: &str, value: &str)
{
    let Some(&index) = LIST_KEYS.get(slot)
    else
    {
        return;
    };
    let mut fields = Fields::default();
    let got = record::take_list(index, name, value, &mut fields).map(|()| list(&fields, index));
    assert_eq!(
        got,
        list_value_reading(slot, name, value),
        "a record's list misread"
    );
}

/// The fields of the record `bytes` by the layout: its head, its scalars,
/// its leader and its lists in the order of [`LIST_FIELDS`], the first
/// refusal of them; each key the mask sets taken as set at line 1.
fn fields_reading(bytes: &[u8; RECORD_SIZE]) -> Result<(&str, Fields<'_>, u32), Fault>
{
    let (keys, name) = head_reading(bytes)?;
    let mut fields = scalars_reading(bytes, keys)?;
    for (index, line) in fields.lines.iter_mut().enumerate()
    {
        *line = usize::from(sets(keys, index));
    }
    fields.leader = leader_reading(bytes, keys)?;
    for (slot, &index) in LIST_KEYS.iter().enumerate()
    {
        let value = list_reading(bytes, keys, slot, name)?;
        match index
        {
            key::REQUIRES => fields.requires = value,
            key::SETS => fields.sets = value,
            key::ENDPOINTS => fields.endpoints = value,
            _ => fields.uses = value,
        }
    }
    Ok((name, fields, keys))
}

/// [`record::decode`] reads the record `bytes` as [`fields_reading`]
/// then the rules that span keys (`super::profile_finish_reading`) do, and
/// a record it takes is the one [`record::encode`] writes for its profile.
pub(crate) fn record_holds(bytes: &[u8; RECORD_SIZE])
{
    let read = fields_reading(bytes);
    assert_eq!(
        record::decode_fields(bytes),
        read,
        "a record's fields misread"
    );
    let want = read.and_then(|(name, fields, keys)| {
        super::profile_finish_reading(name, &fields)
            .map(|profile| (Decoded { profile, keys }, fields))
            .map_err(|error| Fault::Profile(error.kind))
    });
    assert_eq!(
        record::decode(bytes),
        want.map(|(decoded, _)| decoded),
        "a record misjudged"
    );
    if let Ok((decoded, fields)) = want
    {
        let mut out = [0u8; RECORD_SIZE];
        assert_eq!(
            record::encode(decoded.profile.name, &fields, &mut out),
            Ok(())
        );
        assert!(
            out == *bytes,
            "a record taken is not its profile's one encoding"
        );
    }
}

/// The words of `value`, its runs between spaces and tabs.
fn words(value: &str) -> impl Iterator<Item = &str>
{
    value.split([' ', '\t']).filter(|word| !word.is_empty())
}

/// The length of `value`'s words joined by one space.
fn joined_len(value: &str) -> usize
{
    words(value).fold(0usize, |len, word| {
        len.saturating_add(word.len())
            .saturating_add(usize::from(len != 0))
    })
}

/// Why the encoder writes no record of the profile `name` whose lines set
/// `fields`, in its order: a name of none or more than [`NAME_MAX`]
/// bytes, `seeds` set, no leader or one past its fields, then each list,
/// in the order of [`LIST_FIELDS`], whose words joined by one space
/// overrun its field.
fn unfit_reading(name: &str, fields: &Fields<'_>) -> Result<(), Unfit>
{
    if name.is_empty() || name.len() > NAME_MAX
    {
        return Err(Unfit::Name);
    }
    if fields.lines.get(key::SEEDS).is_some_and(|&line| line != 0) || fields.seeds != 0
    {
        return Err(Unfit::Seeds);
    }
    let (text, entry) = match fields.leader
    {
        Some(Leader::Program(path)) => (path, ""),
        Some(Leader::App { identifier, entry }) => (identifier, entry),
        None => return Err(Unfit::Leader),
    };
    if text.is_empty() || text.len() > LEADER_FIELD || entry.len() > NAME_MAX
    {
        return Err(Unfit::Leader);
    }
    for (slot, &index) in LIST_KEYS.iter().enumerate()
    {
        let size = LIST_FIELDS.get(slot).copied().unwrap_or(0);
        let set = fields.lines.get(index).is_some_and(|&line| line != 0);
        if set && joined_len(list(fields, index)) > size
        {
            return Err(Unfit::List(KEYS.get(index).copied().unwrap_or_default()));
        }
    }
    Ok(())
}

/// The profile `p` with its lists empty.
fn bare<'a>(p: &Profile<'a>) -> Profile<'a>
{
    Profile {
        requires: "",
        sets: "",
        endpoints: "",
        uses: "",
        ..*p
    }
}

/// Whether the profiles `a` and `b` are the same but for the spacing of
/// their lists' words.
fn same_profile(a: &Profile<'_>, b: &Profile<'_>) -> bool
{
    bare(a) == bare(b)
        && words(a.requires).eq(words(b.requires))
        && words(a.sets).eq(words(b.sets))
        && words(a.endpoints).eq(words(b.endpoints))
        && words(a.uses).eq(words(b.uses))
}

/// [`record::encode_file`] on the profile file `text` named `name`
/// refuses what the profile decoder refuses and what [`unfit_reading`]
/// reads unfit, and otherwise writes the record that decodes to the same
/// profile, its mask the keys the file set.
pub(crate) fn file_holds(name: &[u8], text: &[u8], out: &mut [u8; RECORD_SIZE])
{
    let got = record::encode_file(name, text, out);
    let decoded = profile::decode_fields(name, text)
        .and_then(|(name, fields)| profile::finish(name, &fields).map(|p| (name, fields, p)));
    let (name, fields, profile) = match decoded
    {
        Ok(taken) => taken,
        Err(error) =>
        {
            assert_eq!(
                got,
                Err(Refusal::Profile(error)),
                "a profile file misjudged"
            );
            return;
        }
    };
    assert_eq!(
        got,
        unfit_reading(name, &fields).map_err(Refusal::Unfit),
        "a profile's fit misjudged"
    );
    if got.is_ok()
    {
        let keys = (0..KEYS.len())
            .filter(|&index| fields.lines.get(index).is_some_and(|&line| line != 0))
            .fold(0u32, |keys, index| {
                keys | u32::try_from(index)
                    .ok()
                    .and_then(|i| 1u32.checked_shl(i))
                    .unwrap_or(0)
            });
        let back = record::decode(out);
        assert!(
            back.is_ok_and(|back| back.keys == keys && same_profile(&back.profile, &profile)),
            "a record written does not decode to its profile: {back:?}"
        );
        record_holds(out);
    }
}

#[cfg(test)]
mod tests
{
    use std::path::Path;

    use super::*;

    /// The checked-in fuzz inputs of the kinds given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/sessiond-records");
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
    fn every_checked_in_fuzz_input_holds_the_codecs_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for bytes in &inputs
        {
            sessiond_records_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a taken header, a taken
    // record of each leader form with every list, and a profile file the
    // encoder writes, so the fuzz target starts from refusals alone.
    #[test]
    fn the_seeds_reach_a_header_a_record_of_each_leader_and_a_written_file()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let record = |seed: &Vec<u8>| {
            let mut bytes = [0u8; RECORD_SIZE];
            for (to, from) in bytes.iter_mut().zip(seed.iter().skip(1))
            {
                *to = *from;
            }
            bytes
        };
        assert!(
            seeds
                .iter()
                .any(|seed| record::decode_header(&record(seed)).is_ok_and(|n| n > 0))
        );
        let records: Vec<_> = seeds.iter().map(record).collect();
        let taken: Vec<_> = records
            .iter()
            .filter_map(|bytes| {
                record::decode(bytes)
                    .ok()
                    .map(|d| (d.profile.leader, d.keys))
            })
            .collect();
        assert!(
            taken
                .iter()
                .any(|(leader, _)| matches!(leader, Leader::Program(_)))
        );
        assert!(
            taken
                .iter()
                .any(|(leader, _)| matches!(leader, Leader::App { .. }))
        );
        let lists = LIST_KEYS
            .iter()
            .fold(0u32, |mask, &index| mask | (1 << index));
        assert!(taken.iter().any(|&(_, keys)| keys & lists == lists));
        assert!(seeds.iter().any(|seed| {
            let (selector, rest) = seed.split_first().unwrap();
            let name = NAMES[usize::from(*selector) % NAMES.len()];
            record::encode_file(name.as_bytes(), rest, &mut [0; RECORD_SIZE]).is_ok()
        }));
    }
}
