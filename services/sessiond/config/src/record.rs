// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/record.rs

//! The fixed-form records of a provisioning statement's machine profiles: what
//! the configuration reader writes once it has decoded each profile's text, and
//! what sessiond decodes, under the parser rule, once the reader has exited
//! (docs/session-supervision.md § The configuration reader). sessiond decodes
//! no text of a statement: a record holds each scalar of a profile in binary at
//! a fixed offset, and the leader and each list as the words its key takes,
//! joined by one space, in a field of a fixed size, which the value readers of
//! [`crate::profile`] judge as they judge a profile's line.
//!
//! The reader's buffer is [`BUFFER_SIZE`] bytes: a header of [`RECORD_SIZE`]
//! bytes ([`encode_header`], [`decode_header`]), then up to [`PROFILES_MAX`]
//! records of [`RECORD_SIZE`] bytes each ([`encode`], [`decode`]). Integers are
//! little-endian. The form is canonical: every byte the format holds at zero is
//! zero, a key the profile does not set has every byte of its field zero, and a
//! list's words are joined by one space, so an accepted record is the one
//! encoding of its profile. services/sessiond/docs/configuration.md § Machine
//! profiles states the layout and is the authority for it.

use core::ops::Range;

use crate::ErrorKind;
use crate::profile::{self, Fields, KEYS, Leader, OnExit, Persist, Preset, Start, Trust};
use crate::value::tokens;

/// The bytes of the buffer's header and of each record: one page each.
pub const RECORD_SIZE: usize = 4096;

/// The most machine profiles one statement gives (docs/limits.md).
pub const PROFILES_MAX: usize = 16;

/// The bytes of the reader's buffer: the header, then [`PROFILES_MAX`]
/// records.
pub const BUFFER_SIZE: usize = RECORD_SIZE * (PROFILES_MAX + 1);

/// The header's magic.
pub const HEADER_MAGIC: [u8; 8] = *b"SRPHSTMT";

/// A machine profile record's magic.
pub const PROFILE_MAGIC: [u8; 8] = *b"SRPHMPRF";

/// The version of the header and of each record.
pub const VERSION: u16 = 1;

/// The longest name, an entry name (`objsig::app::ident::ENTRY_NAME_MAX`).
pub const NAME_MAX: usize = objsig::app::ident::ENTRY_NAME_MAX;

/// The field of a program leader's path or an app leader's identifier, in
/// bytes: `procmgr_labels::CREATE_NAME_MAX`, the longer of the path's bound
/// and `objsig::app::ident::IDENTIFIER_MAX`.
pub const LEADER_FIELD: usize = ipc::procmgr_labels::CREATE_NAME_MAX;

/// The fields of the lists, in bytes: `requires`, `sets`, `endpoints` and
/// `uses`, each the list's words joined by one space.
pub const LIST_FIELDS: [usize; 4] = [576, 288, 768, 1280];

/// The keys of the lists, in the order of [`LIST_FIELDS`].
const LIST_KEYS: [usize; 4] = [
    profile::key::REQUIRES,
    profile::key::SETS,
    profile::key::ENDPOINTS,
    profile::key::USES,
];

/// The offsets of the header's and a record's fields.
pub(crate) mod at
{
    use core::ops::Range;

    pub const MAGIC: Range<usize> = 0..8;
    pub const VERSION: Range<usize> = 8..10;
    /// A header's record count.
    pub const COUNT: Range<usize> = 10..12;
    pub const NAME_LEN: Range<usize> = 10..11;
    pub const KEYS: Range<usize> = 12..16;
    pub const NAME: Range<usize> = 16..80;
    pub const PRESET: usize = 80;
    pub const START: usize = 81;
    pub const PERSIST: usize = 82;
    pub const ON_EXIT: usize = 83;
    pub const PRIVATE_IMAGE: usize = 84;
    pub const DEBUG_OPT_OUT: usize = 85;
    pub const VIEW_SYSTEM: usize = 86;
    pub const TRUST: usize = 87;
    pub const RESTART_LIMIT: Range<usize> = 88..92;
    pub const MEMORY_MAX: Range<usize> = 96..104;
    pub const SERVICES_SHARE: Range<usize> = 104..112;
    pub const RESTART_BACKOFF: Range<usize> = 112..120;
    pub const HANGUP_GRACE: Range<usize> = 120..128;
    pub const LEADER_KIND: Range<usize> = 128..129;
    pub const ENTRY_LEN: Range<usize> = 129..130;
    pub const LEADER_LEN: Range<usize> = 130..132;
    pub const LEADER: Range<usize> = 132..388;
    pub const ENTRY: Range<usize> = 388..452;
    /// The lengths of the lists, one `u16` each, in the order of
    /// `LIST_FIELDS`.
    pub const LIST_LENS: [Range<usize>; 4] = [452..454, 454..456, 456..458, 458..460];
    /// The fields of the lists, in the order of `LIST_FIELDS`.
    pub const LISTS: [Range<usize>; 4] = [460..1036, 1036..1324, 1324..2092, 2092..3372];
    /// The bytes held at zero between the fields: after the name's length,
    /// after the restart limit, and after the last list.
    pub const ZERO: [Range<usize>; 3] = [11..12, 92..96, 3372..4096];
}

/// A leader's kind byte: a program by path.
const LEADER_PROGRAM: u8 = 1;
/// A leader's kind byte: an app's entry.
const LEADER_APP: u8 = 2;

/// Why the encoder cannot write a profile as a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit
{
    /// The profile's name is empty or longer than [`NAME_MAX`].
    Name,
    /// The profile sets `seeds`, a test image's key, which no machine
    /// profile sets.
    Seeds,
    /// The list of the key, its words joined by one space, is longer than its
    /// field.
    List(&'static str),
    /// The profile sets no leader, or one longer than its field.
    Leader,
}

/// Why the configuration reader writes no record of a profile's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The file is no profile, as an image profile's file is judged
    /// ([`profile::decode`]).
    Profile(crate::Error),
    /// The profile is one no record holds.
    Unfit(Unfit),
}

/// Decode the profile file `bytes` whose stem is `name` by every rule an
/// image profile's file is decoded by ([`profile::decode`]), then write it as
/// a record into `out` ([`encode`]): the configuration reader's one step per
/// member of the statement's `profiles/`.
///
/// # Errors
/// [`Refusal::Profile`] with the decoder's error, [`Refusal::Unfit`] with
/// the encoder's.
pub fn encode_file(name: &[u8], bytes: &[u8], out: &mut [u8; RECORD_SIZE]) -> Result<(), Refusal>
{
    let (name, fields) = profile::decode_fields(name, bytes).map_err(Refusal::Profile)?;
    profile::finish(name, &fields).map_err(Refusal::Profile)?;
    encode(name, &fields, out).map_err(Refusal::Unfit)
}

/// Why sessiond refuses a record, or the buffer's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// The magic is not the header's or the record's.
    Magic,
    /// The version is not [`VERSION`].
    Version,
    /// The header's count is above [`PROFILES_MAX`].
    Count,
    /// The key mask holds a bit past [`KEYS`], or `seeds`'.
    Keys,
    /// The name's length is not 1 to [`NAME_MAX`], a byte past it is not zero,
    /// or the name is not of the name form.
    Name,
    /// A byte the format holds at zero is not zero.
    Reserved,
    /// The field of the key holds a value outside its form, or, for a key the
    /// profile does not set, a byte that is not zero.
    Field(&'static str),
    /// The profile's keys break a rule of the profile format: a list's order,
    /// a list naming the profile, or a rule that spans keys
    /// (`profile::finish`).
    Profile(ErrorKind),
}

/// A record's profile, and the keys it sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded<'a>
{
    /// The profile, judged by the rules that span its keys.
    pub profile: profile::Profile<'a>,
    /// The keys the profile sets, bit `i` for `KEYS[i]`.
    pub keys: u32,
}

impl Decoded<'_>
{
    /// The first key, in the order of [`KEYS`], the profile sets and `admits`
    /// does not admit (in sessiond, image policy's
    /// `machine-config.profile-fields`); `None` when it admits every one.
    pub fn first_unadmitted(&self, admits: impl Fn(&str) -> bool) -> Option<&'static str>
    {
        KEYS.iter()
            .enumerate()
            .find(|&(index, key)| holds(self.keys, index) && !admits(key))
            .map(|(_, key)| *key)
    }
}

/// Whether the mask `keys` holds bit `index`.
pub(crate) fn holds(keys: u32, index: usize) -> bool
{
    u32::try_from(index)
        .ok()
        .and_then(|index| keys.checked_shr(index))
        .is_some_and(|word| word & 1 == 1)
}

/// The mask of every key of [`KEYS`].
pub(crate) const ALL_KEYS: u32 = (1 << KEYS.len()) - 1;

/// Write the buffer's header for `count` records into `out`; a count past
/// [`PROFILES_MAX`] is written as [`PROFILES_MAX`].
pub fn encode_header(count: usize, out: &mut [u8; RECORD_SIZE])
{
    out.fill(0);
    put(out, at::MAGIC, &HEADER_MAGIC);
    put(out, at::VERSION, &VERSION.to_le_bytes());
    let count = u16::try_from(count.min(PROFILES_MAX)).unwrap_or(0);
    put(out, at::COUNT, &count.to_le_bytes());
}

/// The count of records the header `header` gives, 0 to [`PROFILES_MAX`].
///
/// # Errors
/// [`Fault::Magic`], [`Fault::Version`], [`Fault::Count`] for a count past
/// [`PROFILES_MAX`], and [`Fault::Reserved`] for a byte past the count that is
/// not zero.
pub fn decode_header(header: &[u8; RECORD_SIZE]) -> Result<usize, Fault>
{
    if header.get(at::MAGIC) != Some(&HEADER_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if word16(header, at::VERSION) != VERSION
    {
        return Err(Fault::Version);
    }
    let count = usize::from(word16(header, at::COUNT));
    if count > PROFILES_MAX
    {
        return Err(Fault::Count);
    }
    if !zero(header, at::COUNT.end..RECORD_SIZE)
    {
        return Err(Fault::Reserved);
    }
    Ok(count)
}

/// Write the machine profile `name` whose lines set `fields`, which
/// `profile::finish` took, as a record into `out`.
///
/// # Errors
/// [`Unfit`]: a name past [`NAME_MAX`], `seeds` set, no leader, or a list
/// past its field.
pub fn encode(name: &str, fields: &Fields<'_>, out: &mut [u8; RECORD_SIZE]) -> Result<(), Unfit>
{
    out.fill(0);
    let set = |index: usize| fields.lines.get(index).is_some_and(|&line| line != 0);
    let name_len = u8::try_from(name.len()).map_err(|_| Unfit::Name)?;
    if name.is_empty() || name.len() > NAME_MAX
    {
        return Err(Unfit::Name);
    }
    if set(profile::key::SEEDS) || fields.seeds != 0
    {
        return Err(Unfit::Seeds);
    }
    let keys = (0..KEYS.len())
        .filter(|&index| set(index))
        .filter_map(|index| u32::try_from(index).ok())
        .fold(0u32, |keys, index| {
            keys | 1u32.checked_shl(index).unwrap_or(0)
        });
    put(out, at::MAGIC, &PROFILE_MAGIC);
    put(out, at::VERSION, &VERSION.to_le_bytes());
    put(out, at::NAME_LEN, &[name_len]);
    put(out, at::KEYS, &keys.to_le_bytes());
    put(out, prefix(at::NAME, name.len()), name.as_bytes());
    encode_scalars(fields, &set, out);
    encode_leader(fields.leader.ok_or(Unfit::Leader)?, out)?;
    for (index, &key) in LIST_KEYS.iter().enumerate()
    {
        if set(key)
        {
            encode_list(index, key, list_of(fields, key), out)?;
        }
    }
    Ok(())
}

/// The validated text of the list `key` in `fields`.
fn list_of<'a>(fields: &Fields<'a>, key: usize) -> &'a str
{
    match key
    {
        profile::key::REQUIRES => fields.requires,
        profile::key::SETS => fields.sets,
        profile::key::ENDPOINTS => fields.endpoints,
        profile::key::USES => fields.uses,
        _ => "",
    }
}

/// Write the scalars of `fields` whose keys `set` holds: each enum as its
/// variant's number from 1, each `yes` or `no` as 1 or 0, `trust` as bit 0 for
/// `machine` and bit 1 for `owner`, a size in bytes with 0 for `none`, and a
/// time in milliseconds.
fn encode_scalars(fields: &Fields<'_>, set: &impl Fn(usize) -> bool, out: &mut [u8; RECORD_SIZE])
{
    use profile::key;
    let trust = fields.trust.unwrap_or(Trust::of_preset(fields.preset));
    let bytes = [
        (
            key::PRESET,
            at::PRESET,
            u8::from(fields.preset == Preset::Server).saturating_add(1),
        ),
        (
            key::START,
            at::START,
            u8::from(fields.start == Start::Boot).saturating_add(1),
        ),
        (
            key::PERSIST,
            at::PERSIST,
            u8::from(fields.persist == Persist::None).saturating_add(1),
        ),
        (
            key::ON_EXIT,
            at::ON_EXIT,
            u8::from(fields.on_exit == OnExit::Shutdown).saturating_add(1),
        ),
        (
            key::PRIVATE_IMAGE,
            at::PRIVATE_IMAGE,
            u8::from(fields.private_image),
        ),
        (
            key::DEBUG_OPT_OUT,
            at::DEBUG_OPT_OUT,
            u8::from(fields.debug_opt_out.unwrap_or(true)),
        ),
        (
            key::VIEW_SYSTEM,
            at::VIEW_SYSTEM,
            u8::from(fields.view_system),
        ),
        (
            key::TRUST,
            at::TRUST,
            u8::from(trust.machine) | (u8::from(trust.owner) << 1),
        ),
    ];
    for (index, offset, value) in bytes
    {
        if set(index)
            && let Some(byte) = out.get_mut(offset)
        {
            *byte = value;
        }
    }
    if set(key::RESTART_LIMIT)
    {
        put(
            out,
            at::RESTART_LIMIT,
            &fields.restart_limit.unwrap_or(0).to_le_bytes(),
        );
    }
    for (index, range, value) in [
        (
            key::MEMORY_MAX,
            at::MEMORY_MAX,
            fields.memory_max.unwrap_or(0),
        ),
        (
            key::SERVICES_SHARE,
            at::SERVICES_SHARE,
            fields.services_share.unwrap_or(0),
        ),
        (
            key::RESTART_BACKOFF,
            at::RESTART_BACKOFF,
            fields.restart_backoff_ms.unwrap_or(0),
        ),
        (key::HANGUP_GRACE, at::HANGUP_GRACE, fields.hangup_grace_ms),
    ]
    {
        if set(index)
        {
            put(out, range, &value.to_le_bytes());
        }
    }
}

/// Write the leader `leader`.
fn encode_leader(leader: Leader<'_>, out: &mut [u8; RECORD_SIZE]) -> Result<(), Unfit>
{
    let (kind, text, entry) = match leader
    {
        Leader::Program(path) => (LEADER_PROGRAM, path, ""),
        Leader::App { identifier, entry } => (LEADER_APP, identifier, entry),
    };
    let text_len = u16::try_from(text.len()).map_err(|_| Unfit::Leader)?;
    let entry_len = u8::try_from(entry.len()).map_err(|_| Unfit::Leader)?;
    if text.is_empty() || text.len() > LEADER_FIELD || entry.len() > NAME_MAX
    {
        return Err(Unfit::Leader);
    }
    put(out, at::LEADER_KIND, &[kind]);
    put(out, at::ENTRY_LEN, &[entry_len]);
    put(out, at::LEADER_LEN, &text_len.to_le_bytes());
    put(out, prefix(at::LEADER, text.len()), text.as_bytes());
    put(out, prefix(at::ENTRY, entry.len()), entry.as_bytes());
    Ok(())
}

/// Write the list `text` of the key `key` into the field at `index` of
/// [`LIST_FIELDS`], its words joined by one space.
fn encode_list(
    index: usize,
    key: usize,
    text: &str,
    out: &mut [u8; RECORD_SIZE],
) -> Result<(), Unfit>
{
    let unfit = Unfit::List(KEYS.get(key).copied().unwrap_or_default());
    let range = at::LISTS.get(index).cloned().ok_or(unfit)?;
    let lens = at::LIST_LENS.get(index).cloned().ok_or(unfit)?;
    let field = out.get_mut(range).ok_or(unfit)?;
    let mut len = 0usize;
    for word in tokens(text)
    {
        if len != 0
        {
            *field.get_mut(len).ok_or(unfit)? = b' ';
            len = len.saturating_add(1);
        }
        let end = len.saturating_add(word.len());
        field
            .get_mut(len..end)
            .ok_or(unfit)?
            .copy_from_slice(word.as_bytes());
        len = end;
    }
    let len = u16::try_from(len).map_err(|_| unfit)?;
    put(out, lens, &len.to_le_bytes());
    Ok(())
}

/// Decode the record `record`: its profile, judged by the value forms of its
/// keys and the rules that span them, and the keys it sets. Nothing of the
/// record is trusted: each length is checked against its field, each value
/// against its key's form, and every byte the form holds at zero.
///
/// # Errors
/// The first [`Fault`]: the magic, the version, the key mask, the name, the
/// bytes held at zero, the scalars, the leader, each list in the order of
/// [`LIST_FIELDS`], then the rules that span keys.
pub fn decode(record: &[u8; RECORD_SIZE]) -> Result<Decoded<'_>, Fault>
{
    let (name, fields, keys) = decode_fields(record)?;
    let profile = profile::finish(name, &fields).map_err(|error| Fault::Profile(error.kind))?;
    Ok(Decoded { profile, keys })
}

/// The record's name, the fields its keys set, each set key's line taken as
/// 1, and its key mask: [`decode`] before the rules that span keys.
///
/// # Errors
/// As [`decode`], but for [`Fault::Profile`] of a rule that spans keys.
pub(crate) fn decode_fields(record: &[u8; RECORD_SIZE]) -> Result<(&str, Fields<'_>, u32), Fault>
{
    let (keys, name) = decode_head(record)?;
    let mut fields = Fields::default();
    for (index, line) in fields.lines.iter_mut().enumerate()
    {
        *line = usize::from(holds(keys, index));
    }
    decode_scalars(record, keys, &mut fields)?;
    decode_leader(record, keys, &mut fields)?;
    for (index, &key) in LIST_KEYS.iter().enumerate()
    {
        decode_list(record, keys, index, key, name, &mut fields)?;
    }
    Ok((name, fields, keys))
}

/// The record's key mask and name: its magic, its version, its mask, its
/// name, and the bytes held at zero between the fields, in that order.
///
/// # Errors
/// [`Fault::Magic`], [`Fault::Version`], [`Fault::Keys`], [`Fault::Name`],
/// [`Fault::Reserved`].
pub(crate) fn decode_head(record: &[u8; RECORD_SIZE]) -> Result<(u32, &str), Fault>
{
    if record.get(at::MAGIC) != Some(&PROFILE_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if word16(record, at::VERSION) != VERSION
    {
        return Err(Fault::Version);
    }
    let keys = u32::from_le_bytes(array(record, at::KEYS));
    if keys & !ALL_KEYS != 0 || holds(keys, profile::key::SEEDS)
    {
        return Err(Fault::Keys);
    }
    let name = decode_name(record)?;
    if at::ZERO.iter().any(|range| !zero(record, range.clone()))
    {
        return Err(Fault::Reserved);
    }
    Ok((keys, name))
}

/// The record's name, of the name form.
fn decode_name(record: &[u8; RECORD_SIZE]) -> Result<&str, Fault>
{
    let len = usize::from(array::<1>(record, at::NAME_LEN)[0]);
    if len == 0 || len > NAME_MAX || !zero(record, suffix(at::NAME, len))
    {
        return Err(Fault::Name);
    }
    let bytes = record.get(prefix(at::NAME, len)).unwrap_or_default();
    profile::profile_name(bytes).map_err(|_| Fault::Name)
}

/// The refusal of the field of the key at `index`.
fn refused(index: usize) -> Fault
{
    Fault::Field(KEYS.get(index).copied().unwrap_or_default())
}

/// The byte at `offset` of the key at `index`: when `keys` sets the key, one
/// of `min` to `max`; when not, zero.
fn byte(
    record: &[u8; RECORD_SIZE],
    keys: u32,
    index: usize,
    offset: usize,
    min: u8,
    max: u8,
) -> Result<u8, Fault>
{
    let value = record.get(offset).copied().unwrap_or(u8::MAX);
    let fits = if holds(keys, index)
    {
        (min..=max).contains(&value)
    }
    else
    {
        value == 0
    };
    fits.then_some(value).ok_or(refused(index))
}

/// Read the scalars of the keys `keys` sets into `fields`, checking that
/// every other scalar's field is zero.
pub(crate) fn decode_scalars(
    record: &[u8; RECORD_SIZE],
    keys: u32,
    fields: &mut Fields<'_>,
) -> Result<(), Fault>
{
    use profile::key;
    if byte(record, keys, key::PRESET, at::PRESET, 1, 2)? == 2
    {
        fields.preset = Preset::Server;
    }
    if byte(record, keys, key::START, at::START, 1, 2)? == 2
    {
        fields.start = Start::Boot;
    }
    if byte(record, keys, key::PERSIST, at::PERSIST, 1, 2)? == 2
    {
        fields.persist = Persist::None;
    }
    if byte(record, keys, key::ON_EXIT, at::ON_EXIT, 1, 2)? == 2
    {
        fields.on_exit = OnExit::Shutdown;
    }
    fields.private_image = byte(record, keys, key::PRIVATE_IMAGE, at::PRIVATE_IMAGE, 0, 1)? == 1;
    let debug = byte(record, keys, key::DEBUG_OPT_OUT, at::DEBUG_OPT_OUT, 0, 1)?;
    fields.debug_opt_out = holds(keys, key::DEBUG_OPT_OUT).then_some(debug == 1);
    fields.view_system = byte(record, keys, key::VIEW_SYSTEM, at::VIEW_SYSTEM, 0, 1)? == 1;
    let trust = byte(record, keys, key::TRUST, at::TRUST, 0, 3)?;
    fields.trust = holds(keys, key::TRUST).then_some(Trust {
        machine: trust & 1 == 1,
        owner: trust & 2 == 2,
    });
    let limit = u32::from_le_bytes(array(record, at::RESTART_LIMIT));
    fields.restart_limit = scalar(keys, key::RESTART_LIMIT, limit, |limit| {
        (1..=profile::RESTART_LIMIT_MAX).contains(&limit)
    })?;
    let read = |range| u64::from_le_bytes(array(record, range));
    fields.memory_max = size(keys, key::MEMORY_MAX, read(at::MEMORY_MAX))?;
    fields.services_share = size(keys, key::SERVICES_SHARE, read(at::SERVICES_SHARE))?;
    fields.restart_backoff_ms = scalar(
        keys,
        key::RESTART_BACKOFF,
        read(at::RESTART_BACKOFF),
        |ms| (1..=crate::value::TIME_MAX_MS).contains(&ms),
    )?;
    fields.hangup_grace_ms = scalar(keys, key::HANGUP_GRACE, read(at::HANGUP_GRACE), |ms| {
        ms <= crate::value::TIME_MAX_MS
    })?
    .unwrap_or(0);
    Ok(())
}

/// The scalar `value` of the key at `index`: `Some` when `keys` sets the key
/// and `form` takes the value, `None` when it does not set it and the value
/// is zero.
fn scalar<T: Copy + Default + PartialEq>(
    keys: u32,
    index: usize,
    value: T,
    form: impl Fn(T) -> bool,
) -> Result<Option<T>, Fault>
{
    if holds(keys, index)
    {
        return form(value).then_some(Some(value)).ok_or(refused(index));
    }
    (value == T::default())
        .then_some(None)
        .ok_or(refused(index))
}

/// A memory key's value: 0 for `none`, else a whole number of MiB, the
/// values a size takes (`value::size`); zero when the key is not set.
fn size(keys: u32, index: usize, value: u64) -> Result<Option<u64>, Fault>
{
    const MIB: u64 = 1 << 20;
    let taken = scalar(keys, index, value, |bytes| bytes % MIB == 0)?;
    Ok(taken.filter(|&bytes| bytes != 0))
}

/// Read the leader into `fields` when `keys` sets it, by
/// `profile::leader_of`; check its fields zero otherwise.
pub(crate) fn decode_leader<'a>(
    record: &'a [u8; RECORD_SIZE],
    keys: u32,
    fields: &mut Fields<'a>,
) -> Result<(), Fault>
{
    let refusal = refused(profile::key::LEADER);
    let [kind] = array::<1>(record, at::LEADER_KIND);
    let entry_len = usize::from(array::<1>(record, at::ENTRY_LEN)[0]);
    let text_len = usize::from(word16(record, at::LEADER_LEN));
    if !holds(keys, profile::key::LEADER)
    {
        let blank = kind == 0
            && entry_len == 0
            && text_len == 0
            && zero(record, at::LEADER)
            && zero(record, at::ENTRY);
        return blank.then_some(()).ok_or(refusal);
    }
    if text_len > LEADER_FIELD
        || entry_len > NAME_MAX
        || !zero(record, suffix(at::LEADER, text_len))
        || !zero(record, suffix(at::ENTRY, entry_len))
    {
        return Err(refusal);
    }
    let text = text_of(record, prefix(at::LEADER, text_len)).ok_or(refusal)?;
    let entry = text_of(record, prefix(at::ENTRY, entry_len)).ok_or(refusal)?;
    let leader = match kind
    {
        LEADER_PROGRAM if entry_len == 0 =>
        {
            profile::leader_of([Some("program"), Some(text), None, None])
        }
        LEADER_APP => profile::leader_of([Some("app"), Some(text), Some(entry), None]),
        _ => None,
    };
    fields.leader = Some(leader.ok_or(refusal)?);
    Ok(())
}

/// Read the list at `index` of [`LIST_FIELDS`], of the key `key`, into
/// `fields` when `keys` sets it, through the reader its line takes
/// (`profile::take`); check its field zero otherwise.
pub(crate) fn decode_list<'a>(
    record: &'a [u8; RECORD_SIZE],
    keys: u32,
    index: usize,
    key: usize,
    name: &str,
    fields: &mut Fields<'a>,
) -> Result<(), Fault>
{
    let refusal = refused(key);
    let range = at::LISTS.get(index).cloned().ok_or(refusal)?;
    let lens = at::LIST_LENS.get(index).cloned().ok_or(refusal)?;
    let len = usize::from(word16(record, lens));
    if !holds(keys, key)
    {
        return (len == 0 && zero(record, range))
            .then_some(())
            .ok_or(refusal);
    }
    if len == 0 || len > range.len() || !zero(record, suffix(range.clone(), len))
    {
        return Err(refusal);
    }
    let text = text_of(record, prefix(range, len)).ok_or(refusal)?;
    let joined = text.bytes().try_fold(b' ', |previous, byte| {
        joined_step(previous, byte).then_some(byte)
    });
    if joined.is_none_or(|last| last == b' ')
    {
        return Err(refusal);
    }
    profile::take(fields, key, name, text).map_err(|kind| match kind
    {
        ErrorKind::Value(_) => refusal,
        ErrorKind::TooLong
        | ErrorKind::NotAscii
        | ErrorKind::NoSeparator
        | ErrorKind::UnknownKey
        | ErrorKind::Repeated
        | ErrorKind::KeyName
        | ErrorKind::Order
        | ErrorKind::Name
        | ErrorKind::MissingLeader
        | ErrorKind::OwnerField
        | ErrorKind::SelfRequires
        | ErrorKind::ShareNotBelowMax
        | ErrorKind::RestartUnbounded
        | ErrorKind::ServerNotAtBoot
        | ErrorKind::RestartNotServer
        | ErrorKind::SelfUses
        | ErrorKind::SelfClient
        | ErrorKind::EndpointsNotServer
        | ErrorKind::EndpointsAppLeader
        | ErrorKind::SeedsAppLeader
        | ErrorKind::WithoutAdmit => Fault::Profile(kind),
    })
}

/// One step of the check that a list's text is its words joined by one
/// space: the byte `byte` after the byte `previous` is no tab, and no space
/// after a space. The walk starts from a space, so a leading space fails, and
/// the text's last byte is checked to be no space.
pub(crate) fn joined_step(previous: u8, byte: u8) -> bool
{
    byte != b'\t' && !(previous == b' ' && byte == b' ')
}

/// The bytes of `record` at `range` as text: printable ASCII, a tab or a
/// space, no line break.
fn text_of(record: &[u8], range: Range<usize>) -> Option<&str>
{
    let bytes = record.get(range)?;
    let one_line = bytes
        .iter()
        .all(|&b| b != b'\n' && b != b'\r' && crate::value::is_text_byte(b));
    if !one_line
    {
        return None;
    }
    core::str::from_utf8(bytes).ok()
}

/// The first `len` bytes of `range`, clamped to it.
fn prefix(range: Range<usize>, len: usize) -> Range<usize>
{
    range.start..range.start.saturating_add(len).min(range.end)
}

/// The bytes of `range` past its first `len`, clamped to it.
fn suffix(range: Range<usize>, len: usize) -> Range<usize>
{
    range.start.saturating_add(len).min(range.end)..range.end
}

/// Whether every byte of `bytes` at `range` is zero; a range past the end
/// is not.
fn zero(bytes: &[u8], range: Range<usize>) -> bool
{
    bytes
        .get(range)
        .is_some_and(|run| run.iter().all(|&b| b == 0))
}

/// The `u16` at `range`, 0 past the end.
fn word16(bytes: &[u8], range: Range<usize>) -> u16
{
    u16::from_le_bytes(array(bytes, range))
}

/// The `N` bytes at `range`, zero past the end.
fn array<const N: usize>(bytes: &[u8], range: Range<usize>) -> [u8; N]
{
    bytes
        .get(range)
        .and_then(|run| <[u8; N]>::try_from(run).ok())
        .unwrap_or([0; N])
}

/// Copy `value` into `out` at `range`, which the encoder's offsets keep
/// within the record.
fn put(out: &mut [u8], range: Range<usize>, value: &[u8])
{
    if let Some(slot) = out.get_mut(range)
        && slot.len() == value.len()
    {
        slot.copy_from_slice(value);
    }
}

/// The record decoder proved in the induction form (docs/testing.md
/// § Bounded verification, Parser proofs). [`decode`] is [`decode_fields`]
/// then `profile::finish`, proved in `crate::profile`; [`decode_fields`] is
/// the head ([`decode_head`]), the scalars ([`decode_scalars`]), the leader
/// ([`decode_leader`]), then the loop over [`LIST_KEYS`] that drives
/// [`decode_list`], each proved below against its reading in
/// `property::records`; [`decode_header`] is proved whole. Each harness
/// leaves the bytes of the structure it proves to `kani::any` and every
/// other byte zero, so a byte outside the structure, which the structure's
/// own check never reads, does not widen the search. The loops left to the
/// replay test and the fuzz target, which run `property::sessiond_records_holds`
/// over whole records, are the list loop, the walk of a list's text by
/// [`joined_step`] (proved as one step), and the reads that feed the
/// harnesses: [`zero`] over a field's tail and [`text_of`] over a field's
/// text, past the bytes a harness leaves free.
#[cfg(kani)]
mod proofs
{
    use super::{RECORD_SIZE, joined_step};
    use crate::property;

    /// A record of zeros but the `N` bytes from `start`, which are any.
    fn window<const N: usize>(start: usize) -> [u8; RECORD_SIZE]
    {
        let mut bytes = [0u8; RECORD_SIZE];
        let free: [u8; N] = kani::any();
        bytes[start..start + N].copy_from_slice(&free);
        bytes
    }

    /// Every header is judged as its layout reads: the magic, the version
    /// and the count any, and one byte past the count, at any offset, any,
    /// so the check of the bytes held at zero is proved on each of them. Its
    /// walks cover the 4084 bytes past the count.
    #[kani::proof]
    #[kani::unwind(4097)]
    fn every_header_is_judged()
    {
        let mut bytes = window::<12>(0);
        let at: usize = kani::any();
        kani::assume((12..RECORD_SIZE).contains(&at));
        bytes[at] = kani::any();
        property::records::header_holds(&bytes);
    }

    /// Every record's head is judged as its layout reads: its first 16
    /// bytes (magic, version, name length, the byte after it, mask) any,
    /// the name's first 4 bytes any, and one byte at any offset of the
    /// name's room past them or of the bytes held at zero any. A name of up
    /// to 4 bytes reaches every branch of the length check and of the name
    /// form's first byte and later bytes; the form itself is `objsig`'s,
    /// proved there. The walks cover the name's room of 64 bytes and the 724
    /// bytes held at zero past the lists.
    #[kani::proof]
    #[kani::unwind(725)]
    fn every_record_head_is_judged()
    {
        let mut bytes = window::<20>(0);
        let at: usize = kani::any();
        kani::assume(
            (20..80).contains(&at) || (92..96).contains(&at) || (3372..RECORD_SIZE).contains(&at),
        );
        bytes[at] = kani::any();
        property::records::head_holds(&bytes);
    }

    /// Every record's scalars, bytes 80 to 127, any, under any mask, are
    /// read as the layout reads them. No loop but the fixed copies of the
    /// words, of at most 8 bytes, and the comparison of the two readings,
    /// whose `lines` array is 152 bytes.
    #[kani::proof]
    #[kani::unwind(153)]
    fn every_record_scalar_is_judged()
    {
        let bytes = window::<48>(80);
        property::records::scalars_holds(&bytes, kani::any());
    }

    /// Every record's leader is read as the layout reads it: the kind and
    /// both lengths any, the first 6 bytes of the path or identifier and of
    /// the entry any, under any mask. Six bytes reach both forms (`/a`,
    /// `a.b` with `a`), a word too long for either field, and a byte out
    /// of the alphabet; the forms are `objsig`'s, proved there. The walks
    /// cover the leader's 256 bytes.
    #[kani::proof]
    #[kani::unwind(257)]
    fn every_record_leader_is_judged()
    {
        let mut bytes = window::<10>(128);
        let entry: [u8; 6] = kani::any();
        bytes[388..394].copy_from_slice(&entry);
        property::records::leader_holds(&bytes, kani::any());
    }

    /// Every record's list at `slot` is read as the layout reads it: its
    /// length and the first 4 bytes of its field any, under any mask, for a
    /// profile named `p`. Four bytes reach one word, two joined by a space,
    /// a doubled or leading or trailing space, a tab, the profile's own name
    /// and a byte out of the alphabet; the value readers are proved in
    /// `crate::value`. The walks cover the longest field, 1280 bytes.
    fn list_is_judged(slot: usize, length: usize, field: usize)
    {
        let mut bytes = window::<2>(length);
        let text: [u8; 4] = kani::any();
        bytes[field..field + 4].copy_from_slice(&text);
        property::records::list_holds(&bytes, kani::any(), slot, "p");
    }

    /// [`list_is_judged`] on `requires`.
    #[kani::proof]
    #[kani::unwind(1281)]
    fn every_record_requires_is_judged()
    {
        list_is_judged(0, 452, 460);
    }

    /// [`list_is_judged`] on `sets`.
    #[kani::proof]
    #[kani::unwind(1281)]
    fn every_record_sets_is_judged()
    {
        list_is_judged(1, 454, 1036);
    }

    /// [`list_is_judged`] on `endpoints`.
    #[kani::proof]
    #[kani::unwind(1281)]
    fn every_record_endpoints_is_judged()
    {
        list_is_judged(2, 456, 1324);
    }

    /// [`list_is_judged`] on `uses`.
    #[kani::proof]
    #[kani::unwind(1281)]
    fn every_record_uses_is_judged()
    {
        list_is_judged(3, 458, 2092);
    }

    /// One step of the joined-words walk, from any byte to any byte: a tab
    /// is refused, and a space after a space; any other byte is taken.
    #[kani::proof]
    fn each_joined_step_is_judged()
    {
        let previous: u8 = kani::any();
        let byte: u8 = kani::any();
        assert_eq!(
            joined_step(previous, byte),
            byte != b'\t' && !(previous == b' ' && byte == b' ')
        );
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::profile::step;

    /// The fields the profile `text` of the name `name` sets.
    fn fields<'a>(name: &str, text: &'a str) -> Fields<'a>
    {
        let mut fields = Fields::default();
        for entry in svc_grammar::entries(text)
        {
            step(&mut fields, name, entry.expect("a line of key = value"))
                .expect("a line the profile takes");
        }
        fields
    }

    /// The record of the profile `text` named `name`.
    fn record(name: &str, text: &str) -> [u8; RECORD_SIZE]
    {
        let mut out = [0u8; RECORD_SIZE];
        encode(name, &fields(name, text), &mut out).expect("a profile a record holds");
        out
    }

    const SERVER: &str = "leader = program /system/bin/echo\n\
        preset = server\n\
        start = boot\n\
        requires = base console\n\
        memory_max = 64M\n\
        services_share = 16M\n\
        restart_limit = 3\n\
        restart_backoff = 2s\n\
        hangup_grace = 0ms\n\
        private_image = yes\n\
        debug_opt_out = no\n\
        sets = /system/sets/a.set   /system/sets/b.set\n\
        view_system = yes\n\
        endpoints = echo:0+1 log\n\
        uses = db:sql:2\n\
        persist = none\n\
        on_exit = shutdown\n\
        trust = system machine\n";

    #[test]
    fn a_profile_decodes_from_its_record_as_from_its_text()
    {
        for (name, text) in [
            ("console", "leader = program /bin/shell\n"),
            ("srv", SERVER),
        ]
        {
            let record = record(name, text);
            let decoded = decode(&record).expect("its own record");
            let mut expected = profile::decode(name.as_bytes(), text.as_bytes()).expect("the text");
            assert!(tokens(decoded.profile.sets).eq(tokens(expected.sets)));
            expected.sets = decoded.profile.sets;
            assert_eq!(decoded.profile, expected);
        }
    }

    #[test]
    fn a_list_is_written_with_one_space_between_its_words()
    {
        let record = record("srv", SERVER);
        let sets = at::LISTS[1].clone();
        let text = b"/system/sets/a.set /system/sets/b.set";
        assert_eq!(&record[sets.start..sets.start + text.len()], text);
        assert_eq!(
            usize::from(word16(&record, at::LIST_LENS[1].clone())),
            text.len()
        );
    }

    #[test]
    fn the_key_mask_names_the_keys_set_and_no_other()
    {
        let console = record("console", "leader = program /bin/shell\nview_system = no\n");
        let decoded = decode(&console).expect("record");
        assert_eq!(decoded.keys, 1 | (1 << profile::key::VIEW_SYSTEM));
        assert_eq!(
            decoded.first_unadmitted(|key| key == "leader"),
            Some("view_system")
        );
        assert_eq!(decoded.first_unadmitted(|_| true), None);
    }

    #[test]
    fn a_byte_off_the_canonical_form_is_refused()
    {
        let good = record("srv", SERVER);
        let cases: [(usize, u8, Fault); 9] = [
            (0, b'X', Fault::Magic),
            (at::VERSION.start, 2, Fault::Version),
            (at::KEYS.start + 3, 0x80, Fault::Keys),
            (at::NAME.start + 10, b'a', Fault::Name),
            (at::ZERO[1].start, 1, Fault::Reserved),
            (RECORD_SIZE - 1, 1, Fault::Reserved),
            (at::PRESET, 3, Fault::Field("preset")),
            (at::LISTS[1].end - 1, b'x', Fault::Field("sets")),
            (at::LISTS[1].start + 18, b'\t', Fault::Field("sets")),
        ];
        for (offset, byte, fault) in cases
        {
            let mut bad = good;
            bad[offset] = byte;
            assert_eq!(decode(&bad).map(|_| ()), Err(fault), "byte {offset}");
        }
    }

    #[test]
    fn a_field_of_a_key_not_set_holds_zero()
    {
        let good = record("console", "leader = program /bin/shell\n");
        for (offset, key) in [
            (at::PRESET, "preset"),
            (at::TRUST, "trust"),
            (at::MEMORY_MAX.start + 2, "memory_max"),
            (at::LISTS[0].start, "requires"),
            (at::LIST_LENS[3].start, "uses"),
        ]
        {
            let mut bad = good;
            bad[offset] = 1;
            assert_eq!(
                decode(&bad).map(|_| ()),
                Err(Fault::Field(key)),
                "byte {offset}"
            );
        }
    }

    #[test]
    fn a_value_outside_its_key_form_is_refused()
    {
        let good = record("srv", SERVER);
        let mut size = good;
        size[at::MEMORY_MAX.start] = 1;
        assert_eq!(decode(&size).map(|_| ()), Err(Fault::Field("memory_max")));
        let mut limit = good;
        limit[at::RESTART_LIMIT.start] = 101;
        assert_eq!(
            decode(&limit).map(|_| ()),
            Err(Fault::Field("restart_limit"))
        );
        let mut doubled = good;
        let requires = at::LISTS[0].start;
        doubled[requires..requires + 12].copy_from_slice(b"console base");
        assert_eq!(
            decode(&doubled).map(|_| ()),
            Err(Fault::Profile(ErrorKind::Order))
        );
        let mut long = good;
        long[at::LIST_LENS[0].clone()].copy_from_slice(&600u16.to_le_bytes());
        assert_eq!(decode(&long).map(|_| ()), Err(Fault::Field("requires")));
    }

    #[test]
    fn a_rule_that_spans_keys_is_judged()
    {
        let mut out = [0u8; RECORD_SIZE];
        let mut taken = fields("srv", SERVER);
        taken.start = Start::Open;
        encode("srv", &taken, &mut out).expect("written");
        assert_eq!(
            decode(&out).map(|_| ()),
            Err(Fault::Profile(ErrorKind::ServerNotAtBoot))
        );
    }

    // Defect caught: the reader writing a record of a file an image profile's
    // decoder refuses, by a line or by a rule across keys, or of one no
    // record holds.
    #[test]
    fn a_file_is_written_only_when_it_decodes_as_a_profile()
    {
        let mut out = [0u8; RECORD_SIZE];
        encode_file(b"srv", SERVER.as_bytes(), &mut out).expect("written");
        assert_eq!(out, record("srv", SERVER));
        let mut text = String::from(SERVER);
        text.push_str("colour = blue\n");
        assert_eq!(
            encode_file(b"srv", text.as_bytes(), &mut out),
            Err(Refusal::Profile(crate::Error {
                line: SERVER.lines().count() + 1,
                kind: ErrorKind::UnknownKey,
            }))
        );
        let opened = SERVER.replace("start = boot", "start = open");
        assert!(matches!(
            encode_file(b"srv", opened.as_bytes(), &mut out),
            Err(Refusal::Profile(crate::Error {
                kind: ErrorKind::ServerNotAtBoot,
                ..
            }))
        ));
        assert!(matches!(
            encode_file(b"Bad Name", SERVER.as_bytes(), &mut out),
            Err(Refusal::Profile(_))
        ));
        let seeded = format!("{SERVER}seeds = logd.query\n");
        assert_eq!(
            encode_file(b"srv", seeded.as_bytes(), &mut out),
            Err(Refusal::Unfit(Unfit::Seeds))
        );
    }

    #[test]
    fn a_profile_no_record_holds_is_unfit()
    {
        let mut out = [0u8; RECORD_SIZE];
        let seeded = fields("t", "leader = program /bin/shell\nseeds = logd.query\n");
        assert_eq!(encode("t", &seeded, &mut out), Err(Unfit::Seeds));
        assert_eq!(
            encode("", &fields("t", "leader = program /bin/shell\n"), &mut out),
            Err(Unfit::Name)
        );
        assert_eq!(
            encode("t", &Fields::default(), &mut out),
            Err(Unfit::Leader)
        );
    }

    #[test]
    fn the_header_gives_its_count()
    {
        let mut header = [0u8; RECORD_SIZE];
        encode_header(3, &mut header);
        assert_eq!(decode_header(&header), Ok(3));
        encode_header(PROFILES_MAX + 5, &mut header);
        assert_eq!(decode_header(&header), Ok(PROFILES_MAX));
        header[at::COUNT.start] = 17;
        assert_eq!(decode_header(&header), Err(Fault::Count));
        header[at::COUNT.start] = 1;
        header[100] = 1;
        assert_eq!(decode_header(&header), Err(Fault::Reserved));
        header[0] = 0;
        assert_eq!(decode_header(&header), Err(Fault::Magic));
    }
}
