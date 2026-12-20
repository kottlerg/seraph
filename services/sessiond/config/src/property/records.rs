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
//! ([`leader_reading`]) and each list ([`list_reading`]), the encoder's
//! refusals ([`unfit_reading`]), and a space record ([`space_reading`]),
//! whose line is read by the spaces format's own reading
//! (`super::spaces::space_line_reading`). A list's value and the rules that span keys
//! are read by the profile format's own readings
//! (`super::profile_step_reading`, `super::profile_finish_reading`), and the
//! name form is `objsig`'s, proved in its crate.

use svc_grammar::Entry;

use crate::profile::{self, Fields, KEYS, Leader, Profile, RESTART_LIMIT_MAX, key};
use crate::record::{
    self, Counts, Decoded, Fault, HEADER_MAGIC, LEADER_FIELD, LIST_FIELDS, NAME_MAX, PROFILE_MAGIC,
    PROFILES_MAX, RECORD_SIZE, Refusal, SPACE_FIELD, SPACE_MAGIC, SPACES_MAX, Unfit, VERSION,
};
use crate::value::TIME_MAX_MS;
use crate::{Error, ErrorKind};

/// The names an input's profile file is read under: its first byte picks
/// one. The last is not of the name form.
const NAMES: [&str; 4] = ["machine", "operator", "p", "Machine"];

/// The keys of the lists, in the order of [`LIST_FIELDS`].
const LIST_KEYS: [usize; 6] = [
    key::REQUIRES,
    key::SETS,
    key::ENDPOINTS,
    key::USES,
    key::CLIENTS,
    key::LOG_SCOPE,
];

/// The offset of each list's length, then of its field, in the order of
/// [`LIST_FIELDS`], by the layout: the first four lengths from byte 452, then
/// their fields one after another from byte 460; the fifth's length at byte
/// 3372, then its field from byte 3374; the sixth's length at byte 3950,
/// then its field from byte 3952.
const LIST_AT: [(usize, usize); 6] = [
    (452, 460),
    (454, 1036),
    (456, 1324),
    (458, 2092),
    (3372, 3374),
    (3950, 3952),
];

/// Check the record codec's contract on `input`: its first byte picks the
/// profile name ([`NAMES`]); the rest's first [`RECORD_SIZE`] bytes, zero
/// past its end, are read as a header, as a record and as a space record,
/// and the whole rest as that profile's file, written as a record and decoded
/// back, and as a spaces file, each space written as a space record and
/// decoded back.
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
    space_holds(&bytes);
    file_holds(name.as_bytes(), rest, &mut bytes);
    spaces_file_holds(rest, &mut bytes);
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

/// The header's first 14 bytes `fields` by the layout: the magic, the
/// version, a profile count of at most [`PROFILES_MAX`], and a space count of
/// at most [`SPACES_MAX`].
fn header_fields_reading(fields: &[u8]) -> Result<Counts, Fault>
{
    if fields.get(..8) != Some(&HEADER_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if le(fields, 8, 2) != u64::from(VERSION)
    {
        return Err(Fault::Version);
    }
    let profiles = usize::try_from(le(fields, 10, 2)).unwrap_or(usize::MAX);
    let spaces = usize::try_from(le(fields, 12, 2)).unwrap_or(usize::MAX);
    if profiles > PROFILES_MAX || spaces > SPACES_MAX
    {
        return Err(Fault::Count);
    }
    Ok(Counts { profiles, spaces })
}

/// The header `bytes` by the layout: its first 14 bytes
/// ([`header_fields_reading`]), and every byte past the counts zero.
fn header_reading(bytes: &[u8; RECORD_SIZE]) -> Result<Counts, Fault>
{
    let counts = header_fields_reading(bytes.get(..14).unwrap_or_default())?;
    if !zeros(bytes, 14, RECORD_SIZE)
    {
        return Err(Fault::Reserved);
    }
    Ok(counts)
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
    if let Ok(counts) = read
    {
        let mut out = [0u8; RECORD_SIZE];
        record::encode_header(counts, &mut out);
        assert!(out == *bytes, "a header taken is not its counts' encoding");
    }
}

/// A space record's first 16 bytes `head` by the layout: the magic, the
/// version, a line length of 1 to [`SPACE_FIELD`], and zero at bytes 12 to
/// 15.
fn space_head_reading(head: &[u8]) -> Result<usize, Fault>
{
    if head.get(..8) != Some(&SPACE_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if le(head, 8, 2) != u64::from(VERSION)
    {
        return Err(Fault::Version);
    }
    if !zeros(head, 12, 16)
    {
        return Err(Fault::Reserved);
    }
    let len = usize::try_from(le(head, 10, 2)).unwrap_or(usize::MAX);
    if len == 0 || len > SPACE_FIELD
    {
        return Err(Fault::Field("space"));
    }
    Ok(len)
}

/// [`record::decode_space_head`] reads a space record's head `head` as
/// [`space_head_reading`] does.
#[cfg(kani)]
pub(crate) fn space_head_holds(head: &[u8])
{
    assert_eq!(
        record::decode_space_head(head),
        space_head_reading(head),
        "a space record's head misjudged"
    );
}

/// A space record `bytes` by the layout: its head ([`space_head_reading`]),
/// zero past its line, and a line of printable ASCII and spaces, no tab, no
/// space first, last or after a space, that a spaces file's line reads as
/// (`super::spaces::space_line_reading`): the line's text.
fn space_reading(bytes: &[u8; RECORD_SIZE]) -> Result<&str, Fault>
{
    let len = space_head_reading(bytes.get(..16).unwrap_or_default())?;
    let end = 16usize.saturating_add(len);
    if !zeros(bytes, end, RECORD_SIZE)
    {
        return Err(Fault::Reserved);
    }
    let refusal = Fault::Field("space");
    let text = bytes.get(16..end).ok_or(refusal)?;
    let printable = text.iter().all(|&b| (0x20..0x7f).contains(&b));
    let joined =
        !text.starts_with(b" ") && !text.ends_with(b" ") && !text.windows(2).any(|w| w == b"  ");
    if !printable || !joined
    {
        return Err(refusal);
    }
    let text = core::str::from_utf8(text).map_err(|_| refusal)?;
    super::spaces::space_line_reading("space", text).map_err(Fault::Space)?;
    Ok(text)
}

/// [`record::decode_space`] reads the space record `bytes` as
/// [`space_reading`] does, and a space it takes is written back by
/// [`record::encode_space`] as `bytes`.
pub(crate) fn space_holds(bytes: &[u8; RECORD_SIZE])
{
    let read = space_reading(bytes);
    let decoded = record::decode_space(bytes);
    assert_eq!(
        decoded.map(|space| space.name),
        read.map(|text| text.split(' ').next().unwrap_or_default()),
        "a space record misjudged"
    );
    if let Ok(space) = decoded
    {
        assert!(
            space.words().eq(read.unwrap_or_default().split(' ')),
            "a space record's line misread"
        );
        let mut out = [0u8; RECORD_SIZE];
        assert_eq!(record::encode_space(&space, &mut out), Ok(()));
        assert!(
            out == *bytes,
            "a space record taken is not its space's encoding"
        );
    }
}

/// Each space of the spaces file `text`, when it decodes, is written as a
/// space record into `out` and decoded back to the same space.
pub(crate) fn spaces_file_holds(text: &[u8], out: &mut [u8; RECORD_SIZE])
{
    let Ok(spaces) = crate::spaces::decode(text)
    else
    {
        return;
    };
    for space in spaces.spaces()
    {
        assert_eq!(
            record::encode_space(&space, out),
            Ok(()),
            "a space taken is unfit"
        );
        let back = record::decode_space(out);
        assert!(
            back.is_ok_and(|back| back.words().eq(space.words())),
            "a space record written does not decode to its space: {back:?}"
        );
        space_holds(out);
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
/// ([`head_fields_reading`]), and zero at bytes 93 to 95.
pub(crate) fn head_reading(bytes: &[u8; RECORD_SIZE]) -> Result<(u32, &str), Fault>
{
    let (keys, name) = head_fields_reading(bytes.get(..80).unwrap_or_default())?;
    if !zeros(bytes, 93, 96)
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
/// in this order: each enum a byte of 1 or 2 at bytes 80 to 83, 128 and 92
/// (`preset`, `start`, `persist`, `on_exit`, `endpoint_restart`,
/// `administration`, the second variant 2),
/// each yes or no a byte of 0 or 1 at 84, 85 and 87 (`private_image`,
/// `debug_opt_out`, `unsealed`), `trust` a byte of 0 to 3 at 86 (bit 0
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
    if scalar_byte(bytes, keys, key::ENDPOINT_RESTART, 128, two)? == 2
    {
        fields.endpoint_restart = profile::EndpointRestart::Revoke;
    }
    if scalar_byte(bytes, keys, key::ADMINISTRATION, 92, two)? == 2
    {
        fields.administration = profile::Administration::Machine;
    }
    let yes = (0, 1);
    fields.private_image = scalar_byte(bytes, keys, key::PRIVATE_IMAGE, 84, yes)? == 1;
    let debug = scalar_byte(bytes, keys, key::DEBUG_OPT_OUT, 85, yes)?;
    if sets(keys, key::DEBUG_OPT_OUT)
    {
        fields.debug_opt_out = Some(debug == 1);
    }
    let unsealed = scalar_byte(bytes, keys, key::UNSEALED, 87, yes)?;
    if sets(keys, key::UNSEALED)
    {
        fields.unsealed = Some(unsealed == 1);
    }
    let trust = scalar_byte(bytes, keys, key::TRUST, 86, (0, 3))?;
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

/// The leader of the identifier's length and field `text` and the entry's
/// length and field `entry`, under the mask `keys`: when `keys` sets it,
/// each length at most its field's size, each text then zero to its field's
/// end, the words reading as an app leader (`super::leader_of_reading`);
/// when not, both lengths and both fields zero.
fn leader_fields_reading<'a>(
    keys: u32,
    (text_len, text_field): (usize, &'a [u8]),
    (entry_len, entry_field): (usize, &'a [u8]),
) -> Result<Option<Leader<'a>>, Fault>
{
    let refused = field(key::LEADER);
    if !sets(keys, key::LEADER)
    {
        let blank = text_len == 0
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
        text(text_field, 0, text_len),
        text(entry_field, 0, entry_len),
    )
    {
        (Some(identifier), Some(entry)) => [Some("app"), Some(identifier), Some(entry), None],
        _ => return Err(refused),
    };
    super::leader_of_reading(words).map(Some).ok_or(refused)
}

/// The leader of the record `bytes` whose mask is `keys`, by the layout:
/// the entry's length at 129, the identifier's length at 130, its field of [`LEADER_FIELD`] bytes from 132
/// and the entry's of [`NAME_MAX`] bytes from 388, read as
/// [`leader_fields_reading`] reads them.
fn leader_reading(bytes: &[u8; RECORD_SIZE], keys: u32) -> Result<Option<Leader<'_>>, Fault>
{
    let entry_len = usize::from(bytes.get(129).copied().unwrap_or(0));
    let text_len = usize::try_from(le(bytes, 130, 2)).unwrap_or(usize::MAX);
    let text_field = bytes.get(132..132 + LEADER_FIELD).unwrap_or_default();
    let entry_field = bytes.get(388..388 + NAME_MAX).unwrap_or_default();
    leader_fields_reading(keys, (text_len, text_field), (entry_len, entry_field))
}

/// [`record::decode_leader_fields`] reads the leader of `text` and `entry`
/// under the mask `keys` as [`leader_fields_reading`] does.
#[cfg(kani)]
pub(crate) fn leader_fields_holds(keys: u32, text: (usize, &[u8]), entry: (usize, &[u8]))
{
    assert_eq!(
        record::decode_leader_fields(keys, text, entry),
        leader_fields_reading(keys, text, entry),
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
        key::CLIENTS => fields.clients,
        key::LOG_SCOPE => fields.log_scope,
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
            key::USES => fields.uses = value,
            key::CLIENTS => fields.clients = value,
            _ => fields.log_scope = value,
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
        encoding_holds(bytes, decoded.profile.name, &fields);
    }
}

/// The record `bytes` taken as the profile `name` whose lines set `fields`
/// is the one encoding [`record::encode`] writes for it.
fn encoding_holds(bytes: &[u8; RECORD_SIZE], name: &str, fields: &Fields<'_>)
{
    let mut out = [0u8; RECORD_SIZE];
    assert_eq!(record::encode(name, fields, &mut out), Ok(()));
    assert!(
        out == *bytes,
        "a record taken is not its profile's one encoding"
    );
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
    let Some(Leader {
        identifier: text,
        entry,
    }) = fields.leader
    else
    {
        return Err(Unfit::Leader);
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
        clients: "",
        log_scope: "",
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
        && words(a.clients).eq(words(b.clients))
        && words(a.log_scope).eq(words(b.log_scope))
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

    // Defect caught: seeds that no longer reach a space record taken, a
    // header taken that counts spaces, and a spaces file whose spaces are
    // written, so the fuzz target starts from refusals alone on those paths.
    #[test]
    fn the_seeds_reach_a_space_record_a_header_of_spaces_and_a_spaces_file()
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
        let records: Vec<_> = seeds.iter().map(record).collect();
        assert!(
            records
                .iter()
                .any(|bytes| record::decode_space(bytes).is_ok())
        );
        assert!(
            records
                .iter()
                .any(|bytes| record::decode_header(bytes).is_ok_and(|n| n.spaces > 0))
        );
        assert!(seeds.iter().any(|seed| {
            crate::spaces::decode(seed.get(1..).unwrap_or_default())
                .is_ok_and(|spaces| spaces.spaces().count() > 1)
        }));
    }

    // Defect caught: seeds that no longer reach a taken record that sets
    // `endpoint_restart` as revoke and `clients`, a profile file that sets
    // them and is written, and each refusal of theirs, so the fuzz target
    // starts from the older keys alone.
    #[test]
    fn the_seeds_reach_endpoint_restart_and_clients()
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
        assert!(seeds.iter().any(|seed| {
            record::decode(&record(seed)).is_ok_and(|d| {
                d.profile.endpoint_restart == profile::EndpointRestart::Revoke
                    && d.profile.clients().count() > 0
            })
        }));
        let file = |seed: &Vec<u8>| {
            let (selector, rest) = seed.split_first().unwrap();
            let name = NAMES[usize::from(*selector) % NAMES.len()];
            record::encode_file(name.as_bytes(), rest, &mut [0; RECORD_SIZE])
        };
        assert!(seeds.iter().any(|seed| file(seed).is_ok()
            && String::from_utf8_lossy(seed).contains("endpoint_restart = revoke")));
        for kind in [
            ErrorKind::ShapeWithoutEndpoints,
            ErrorKind::ClientsWithoutEndpoints,
        ]
        {
            assert!(seeds.iter().any(|seed| matches!(
                file(seed),
                Err(Refusal::Profile(Error { kind: got, .. })) if got == kind
            )));
        }
    }

    // Defect caught: seeds that no longer reach a taken record that sets
    // `administration` to machine and a profile file that sets it and is
    // written, so the fuzz target never reaches the key's byte.
    #[test]
    fn the_seeds_reach_administration()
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
        assert!(seeds.iter().any(|seed| {
            record::decode(&record(seed))
                .is_ok_and(|d| d.profile.administration == profile::Administration::Machine)
        }));
        let file = |seed: &Vec<u8>| {
            let (selector, rest) = seed.split_first().unwrap();
            let name = NAMES[usize::from(*selector) % NAMES.len()];
            record::encode_file(name.as_bytes(), rest, &mut [0; RECORD_SIZE])
        };
        assert!(seeds.iter().any(|seed| file(seed).is_ok()
            && String::from_utf8_lossy(seed).contains("administration = machine")));
    }

    // Defect caught: seeds that no longer reach a taken header, a taken
    // record of an app leader with every list, and a profile file the
    // encoder writes, so the fuzz target starts from refusals alone.
    #[test]
    fn the_seeds_reach_a_header_a_record_of_an_app_leader_and_a_written_file()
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
                .any(|seed| record::decode_header(&record(seed)).is_ok_and(|n| n.profiles > 0))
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
