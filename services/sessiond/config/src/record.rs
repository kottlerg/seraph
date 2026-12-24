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
//! bytes ([`encode_header`], [`decode_header`]), then [`PROFILES_MAX`] slots of
//! [`RECORD_SIZE`] bytes for the profiles' records ([`encode`], [`decode`]),
//! then [`SPACES_MAX`] slots of [`RECORD_SIZE`] bytes for the records of the
//! statement's spaces ([`encode_space`], [`decode_space`]), each kind's records
//! in its slots' order from the first. Integers are little-endian. The form is
//! canonical: every byte the format holds at zero is zero, a key the profile
//! does not set has every byte of its field zero, and a list's words, and a
//! space line's, are joined by one space, so an accepted record is the one
//! encoding of its profile or its space. services/sessiond/docs/configuration.md § Machine
//! profiles states the layout and is the authority for it.

use core::ops::Range;

use crate::ErrorKind;
use crate::profile::{
    self, Administration, EndpointRestart, Fields, KEYS, Leader, OnExit, Persist, Preset, Start,
    Trust,
};
use crate::value::{is_line, tokens};

/// The bytes of the buffer's header and of each record: one page each.
pub const RECORD_SIZE: usize = 4096;

/// The most machine profiles one statement gives (docs/limits.md).
pub const PROFILES_MAX: usize = 16;

/// The most spaces one statement defines: the spaces file's bound
/// (`spaces::SPACES_MAX`).
pub const SPACES_MAX: usize = crate::spaces::SPACES_MAX;

/// The bytes of the reader's buffer: the header, then [`PROFILES_MAX`]
/// profile records, then [`SPACES_MAX`] space records.
pub const BUFFER_SIZE: usize = RECORD_SIZE * (1 + PROFILES_MAX + SPACES_MAX);

/// The offset of the first space record's slot in the reader's buffer.
pub const SPACES_AT: usize = RECORD_SIZE * (1 + PROFILES_MAX);

/// The field of a space record's line, in bytes: the longest line a spaces
/// file takes, its words joined by one space, the space's name then
/// `spaces::GRANTS_MAX` grants of the longest profile name with `:read`.
pub const SPACE_FIELD: usize = crate::spaces::NAME_MAX
    + crate::spaces::GRANTS_MAX * (1 + NAME_MAX + crate::spaces::READ_SUFFIX.len());

/// The header's magic.
pub const HEADER_MAGIC: [u8; 8] = *b"SRPHSTMT";

/// A machine profile record's magic.
pub const PROFILE_MAGIC: [u8; 8] = *b"SRPHMPRF";

/// A space record's magic.
pub const SPACE_MAGIC: [u8; 8] = *b"SRPHSPCE";

/// The version of the header and of each record.
pub const VERSION: u16 = 2;

/// The longest name, an entry name (`objsig::app::ident::ENTRY_NAME_MAX`).
pub const NAME_MAX: usize = objsig::app::ident::ENTRY_NAME_MAX;

/// The field of an app leader's identifier, in bytes:
/// `procmgr_labels::CREATE_NAME_MAX`, which `objsig::app::ident::IDENTIFIER_MAX`
/// does not exceed.
pub const LEADER_FIELD: usize = ipc::procmgr_labels::CREATE_NAME_MAX;

/// The field of `log_scope`, in bytes: what the record holds past the
/// other fields. It holds `sessions` and two names of [`NAME_MAX`] bytes,
/// joined by one space; a longer value does not fit, and the profile is
/// refused ([`Unfit::List`]), as a longer list of another key is.
pub const LOG_SCOPE_FIELD: usize = RECORD_SIZE - 3952;
const _: () = assert!(LOG_SCOPE_FIELD >= "sessions".len() + 2 * (1 + NAME_MAX));

/// The fields of the lists, in bytes: `requires`, `sets`, `endpoints`,
/// `uses`, `clients` and `log_scope`, each the list's words joined by one
/// space.
pub const LIST_FIELDS: [usize; 6] = [576, 288, 768, 1280, 576, LOG_SCOPE_FIELD];

/// The keys of the lists, in the order of [`LIST_FIELDS`].
const LIST_KEYS: [usize; 6] = [
    profile::key::REQUIRES,
    profile::key::SETS,
    profile::key::ENDPOINTS,
    profile::key::USES,
    profile::key::CLIENTS,
    profile::key::LOG_SCOPE,
];

/// The offsets of the header's and a record's fields.
pub(crate) mod at
{
    use core::ops::Range;

    pub const MAGIC: Range<usize> = 0..8;
    pub const VERSION: Range<usize> = 8..10;
    /// A header's count of profile records.
    pub const COUNT: Range<usize> = 10..12;
    /// A header's count of space records.
    pub const SPACE_COUNT: Range<usize> = 12..14;
    /// A space record's line length.
    pub const LINE_LEN: Range<usize> = 10..12;
    /// The bytes a space record holds at zero after its line length.
    pub const LINE_ZERO: Range<usize> = 12..16;
    /// A space record's line.
    pub const LINE: Range<usize> = 16..16 + super::SPACE_FIELD;
    pub const NAME_LEN: Range<usize> = 10..11;
    pub const KEYS: Range<usize> = 12..16;
    pub const NAME: Range<usize> = 16..80;
    pub const PRESET: usize = 80;
    pub const START: usize = 81;
    pub const PERSIST: usize = 82;
    pub const ON_EXIT: usize = 83;
    pub const PRIVATE_IMAGE: usize = 84;
    pub const DEBUG_OPT_OUT: usize = 85;
    pub const TRUST: usize = 86;
    pub const UNSEALED: usize = 87;
    pub const RESTART_LIMIT: Range<usize> = 88..92;
    pub const ADMINISTRATION: usize = 92;
    pub const MEMORY_MAX: Range<usize> = 96..104;
    pub const SERVICES_SHARE: Range<usize> = 104..112;
    pub const RESTART_BACKOFF: Range<usize> = 112..120;
    pub const HANGUP_GRACE: Range<usize> = 120..128;
    pub const ENDPOINT_RESTART: usize = 128;
    pub const ENTRY_LEN: Range<usize> = 129..130;
    pub const LEADER_LEN: Range<usize> = 130..132;
    pub const LEADER: Range<usize> = 132..388;
    pub const ENTRY: Range<usize> = 388..452;
    /// The lengths of the lists, one `u16` each, in the order of
    /// `LIST_FIELDS`: the first four's after the leader's entry, and each
    /// later one's before its field.
    pub const LIST_LENS: [Range<usize>; 6] = [
        452..454,
        454..456,
        456..458,
        458..460,
        3372..3374,
        3950..3952,
    ];
    /// The fields of the lists, in the order of `LIST_FIELDS`.
    pub const LISTS: [Range<usize>; 6] = [
        460..1036,
        1036..1324,
        1324..2092,
        2092..3372,
        3374..3950,
        3952..super::RECORD_SIZE,
    ];
    /// The byte held at zero after the name's length.
    pub const HEAD_ZERO: Range<usize> = 11..12;
    /// The bytes held at zero past the head: after `administration`.
    pub const RESERVED: Range<usize> = 93..96;
}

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
    /// A space's line, its words joined by one space, is longer than
    /// [`SPACE_FIELD`].
    Space,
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
    /// A space record's line breaks a rule of the spaces format
    /// (`spaces::line`).
    Space(ErrorKind),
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

/// The records a buffer's header counts: its profile records and its space
/// records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts
{
    /// The profile records, 0 to [`PROFILES_MAX`].
    pub profiles: usize,
    /// The space records, 0 to [`SPACES_MAX`].
    pub spaces: usize,
}

/// Write the buffer's header for `counts` into `out`; a count past its bound
/// ([`PROFILES_MAX`], [`SPACES_MAX`]) is written as the bound.
pub fn encode_header(counts: Counts, out: &mut [u8; RECORD_SIZE])
{
    out.fill(0);
    put(out, at::MAGIC, &HEADER_MAGIC);
    put(out, at::VERSION, &VERSION.to_le_bytes());
    let profiles = u16::try_from(counts.profiles.min(PROFILES_MAX)).unwrap_or(0);
    put(out, at::COUNT, &profiles.to_le_bytes());
    let spaces = u16::try_from(counts.spaces.min(SPACES_MAX)).unwrap_or(0);
    put(out, at::SPACE_COUNT, &spaces.to_le_bytes());
}

/// The counts of records the header `header` gives.
///
/// # Errors
/// [`Fault::Magic`], [`Fault::Version`], [`Fault::Count`] for a count past
/// its bound, and [`Fault::Reserved`] for a byte past the counts that is not
/// zero.
pub fn decode_header(header: &[u8; RECORD_SIZE]) -> Result<Counts, Fault>
{
    let counts = decode_header_fields(header.get(..at::SPACE_COUNT.end).unwrap_or_default())?;
    if !zero(header, at::SPACE_COUNT.end..RECORD_SIZE)
    {
        return Err(Fault::Reserved);
    }
    Ok(counts)
}

/// The counts the header's fields `fields` give, the header's bytes before
/// those it holds at zero: [`decode_header`] before its walk of the bytes
/// held at zero.
///
/// # Errors
/// [`Fault::Magic`], [`Fault::Version`], [`Fault::Count`].
pub(crate) fn decode_header_fields(fields: &[u8]) -> Result<Counts, Fault>
{
    if fields.get(at::MAGIC) != Some(&HEADER_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if word16(fields, at::VERSION) != VERSION
    {
        return Err(Fault::Version);
    }
    let profiles = usize::from(word16(fields, at::COUNT));
    let spaces = usize::from(word16(fields, at::SPACE_COUNT));
    if profiles > PROFILES_MAX || spaces > SPACES_MAX
    {
        return Err(Fault::Count);
    }
    Ok(Counts { profiles, spaces })
}

/// Write the space `space`, a line `spaces::line` took, as a record into
/// `out`: its words joined by one space.
///
/// # Errors
/// [`Unfit::Space`] when the joined line is longer than [`SPACE_FIELD`],
/// which no line `spaces::line` takes is.
pub fn encode_space(
    space: &crate::spaces::Space<'_>,
    out: &mut [u8; RECORD_SIZE],
) -> Result<(), Unfit>
{
    out.fill(0);
    put(out, at::MAGIC, &SPACE_MAGIC);
    put(out, at::VERSION, &VERSION.to_le_bytes());
    let line = out.get_mut(at::LINE).ok_or(Unfit::Space)?;
    let mut len = 0usize;
    for word in space.words()
    {
        let sep = usize::from(len != 0);
        let end = len
            .checked_add(sep)
            .and_then(|start| start.checked_add(word.len()))
            .filter(|&end| end <= line.len())
            .ok_or(Unfit::Space)?;
        if sep == 1
        {
            *line.get_mut(len).ok_or(Unfit::Space)? = b' ';
        }
        line.get_mut(len.saturating_add(sep)..end)
            .ok_or(Unfit::Space)?
            .copy_from_slice(word.as_bytes());
        len = end;
    }
    let len = u16::try_from(len).map_err(|_| Unfit::Space)?;
    put(out, at::LINE_LEN, &len.to_le_bytes());
    Ok(())
}

/// The space a space record holds, read under the parser rule: its head
/// ([`decode_space_head`]), the bytes held at zero past its line, then its
/// line, one line of text whose words are joined by one space, read as a
/// spaces file's line is (`spaces::line`).
///
/// # Errors
/// [`decode_space_head`]'s; [`Fault::Reserved`] for a byte past the line
/// that is not zero; [`Fault::Field`] of `space` for a line that is not
/// joined text; [`Fault::Space`] for a line `spaces::line` refuses.
pub fn decode_space(record: &[u8; RECORD_SIZE]) -> Result<crate::spaces::Space<'_>, Fault>
{
    let len = decode_space_head(record.get(..at::LINE.start).unwrap_or_default())?;
    let end = at::LINE.start.saturating_add(len);
    if !zero(record, end..RECORD_SIZE)
    {
        return Err(Fault::Reserved);
    }
    let text = record
        .get(at::LINE.start..end)
        .ok_or(Fault::Field(crate::spaces::SPACE_KEY))?;
    space_line(text)
}

/// The line length a space record's head `head`, its bytes before the line,
/// gives: [`decode_space`] before its walk of the bytes held at zero.
///
/// # Errors
/// [`Fault::Magic`], [`Fault::Version`], [`Fault::Reserved`] for a byte
/// held at zero after the length that is not, [`Fault::Field`] of `space`
/// for a length of 0 or past [`SPACE_FIELD`].
pub(crate) fn decode_space_head(head: &[u8]) -> Result<usize, Fault>
{
    if head.get(at::MAGIC) != Some(&SPACE_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if word16(head, at::VERSION) != VERSION
    {
        return Err(Fault::Version);
    }
    if !zero(head, at::LINE_ZERO)
    {
        return Err(Fault::Reserved);
    }
    let len = usize::from(word16(head, at::LINE_LEN));
    if len == 0 || len > SPACE_FIELD
    {
        return Err(Fault::Field(crate::spaces::SPACE_KEY));
    }
    Ok(len)
}

/// The space the line `text` of a space record reads as: one line of text,
/// its words joined by one space, that `spaces::line` takes.
///
/// # Errors
/// [`Fault::Field`] of `space` for text that is not one joined line;
/// [`Fault::Space`] with `spaces::line`'s refusal.
pub(crate) fn space_line(text: &[u8]) -> Result<crate::spaces::Space<'_>, Fault>
{
    let refusal = Fault::Field(crate::spaces::SPACE_KEY);
    if !is_line(text)
    {
        return Err(refusal);
    }
    let joined = text.iter().try_fold(b' ', |previous, &byte| {
        joined_step(previous, byte).then_some(byte)
    });
    if joined.is_none_or(|last| last == b' ')
    {
        return Err(refusal);
    }
    let text = core::str::from_utf8(text).map_err(|_| refusal)?;
    crate::spaces::line(crate::spaces::SPACE_KEY, text).map_err(Fault::Space)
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
        profile::key::CLIENTS => fields.clients,
        profile::key::LOG_SCOPE => fields.log_scope,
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
            key::ENDPOINT_RESTART,
            at::ENDPOINT_RESTART,
            u8::from(fields.endpoint_restart == EndpointRestart::Revoke).saturating_add(1),
        ),
        (
            key::ADMINISTRATION,
            at::ADMINISTRATION,
            u8::from(fields.administration == Administration::Machine).saturating_add(1),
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
            key::TRUST,
            at::TRUST,
            u8::from(trust.machine) | (u8::from(trust.owner) << 1),
        ),
        (
            key::UNSEALED,
            at::UNSEALED,
            u8::from(fields.unsealed.unwrap_or(false)),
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
    let Leader {
        identifier: text,
        entry,
    } = leader;
    let text_len = u16::try_from(text.len()).map_err(|_| Unfit::Leader)?;
    let entry_len = u8::try_from(entry.len()).map_err(|_| Unfit::Leader)?;
    if text.is_empty() || text.len() > LEADER_FIELD || entry.len() > NAME_MAX
    {
        return Err(Unfit::Leader);
    }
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
    let (keys, name) = decode_head_fields(record.get(..at::NAME.end).unwrap_or_default())?;
    if !zero(record, at::RESERVED)
    {
        return Err(Fault::Reserved);
    }
    Ok((keys, name))
}

/// The key mask and name of the head `head`, the record's bytes up to the
/// name's field's end, its name's field all of `head` past the key mask:
/// [`decode_head`] before its walks of the bytes held at zero past the head.
///
/// # Errors
/// [`Fault::Magic`], [`Fault::Version`], [`Fault::Keys`], [`Fault::Name`],
/// [`Fault::Reserved`] for the byte after the name's length.
pub(crate) fn decode_head_fields(head: &[u8]) -> Result<(u32, &str), Fault>
{
    if head.get(at::MAGIC) != Some(&PROFILE_MAGIC[..])
    {
        return Err(Fault::Magic);
    }
    if word16(head, at::VERSION) != VERSION
    {
        return Err(Fault::Version);
    }
    let keys = u32::from_le_bytes(array(head, at::KEYS));
    if keys & !ALL_KEYS != 0 || holds(keys, profile::key::SEEDS)
    {
        return Err(Fault::Keys);
    }
    let len = usize::from(array::<1>(head, at::NAME_LEN)[0]);
    let name = decode_name(len, head.get(at::NAME.start..).unwrap_or_default())?;
    if !zero(head, at::HEAD_ZERO)
    {
        return Err(Fault::Reserved);
    }
    Ok((keys, name))
}

/// The name of `len` bytes at the start of its field `field`, of the name
/// form, every byte of the field past it zero.
fn decode_name(len: usize, field: &[u8]) -> Result<&str, Fault>
{
    if len == 0 || len > NAME_MAX || !zero(field, len..field.len())
    {
        return Err(Fault::Name);
    }
    let bytes = field.get(..len).unwrap_or_default();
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
    if byte(
        record,
        keys,
        key::ENDPOINT_RESTART,
        at::ENDPOINT_RESTART,
        1,
        2,
    )? == 2
    {
        fields.endpoint_restart = EndpointRestart::Revoke;
    }
    if byte(record, keys, key::ADMINISTRATION, at::ADMINISTRATION, 1, 2)? == 2
    {
        fields.administration = Administration::Machine;
    }
    fields.private_image = byte(record, keys, key::PRIVATE_IMAGE, at::PRIVATE_IMAGE, 0, 1)? == 1;
    let debug = byte(record, keys, key::DEBUG_OPT_OUT, at::DEBUG_OPT_OUT, 0, 1)?;
    fields.debug_opt_out = holds(keys, key::DEBUG_OPT_OUT).then_some(debug == 1);
    let unsealed = byte(record, keys, key::UNSEALED, at::UNSEALED, 0, 1)?;
    fields.unsealed = holds(keys, key::UNSEALED).then_some(unsealed == 1);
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
    let entry_len = usize::from(array::<1>(record, at::ENTRY_LEN)[0]);
    let text_len = usize::from(word16(record, at::LEADER_LEN));
    let text = record.get(at::LEADER).unwrap_or_default();
    let entry = record.get(at::ENTRY).unwrap_or_default();
    fields.leader = decode_leader_fields(keys, (text_len, text), (entry_len, entry))?;
    Ok(())
}

/// The leader the identifier's length and field `text` and the entry's length and field `entry` give when `keys`
/// sets the leader, by `profile::leader_of`; `None` when it does not and
/// every one of them is zero: [`decode_leader`] after its fixed reads.
///
/// # Errors
/// [`Fault::Field`] of `leader`.
pub(crate) fn decode_leader_fields<'a>(
    keys: u32,
    (text_len, text): (usize, &'a [u8]),
    (entry_len, entry): (usize, &'a [u8]),
) -> Result<Option<Leader<'a>>, Fault>
{
    let refusal = refused(profile::key::LEADER);
    if !holds(keys, profile::key::LEADER)
    {
        let blank = entry_len == 0
            && text_len == 0
            && zero(text, 0..text.len())
            && zero(entry, 0..entry.len());
        return blank.then_some(None).ok_or(refusal);
    }
    if !zero(text, text_len..text.len()) || !zero(entry, entry_len..entry.len())
    {
        return Err(refusal);
    }
    let text = text_of(text, 0..text_len).ok_or(refusal)?;
    let entry = text_of(entry, 0..entry_len).ok_or(refusal)?;
    profile::leader_of([Some("app"), Some(text), Some(entry), None])
        .map(Some)
        .ok_or(refusal)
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
    let field = record.get(range).ok_or(refusal)?;
    decode_list_field(keys, key, name, (len, field), fields)
}

/// Read the list of the key `key` whose length is `len` and whose field is
/// `field` into `fields` when `keys` sets the key, through the reader its
/// line takes (`profile::take`); check the length and the field zero
/// otherwise: [`decode_list`] after its fixed reads, which is
/// [`list_text`], the read of its bytes as text, then [`take_list`].
///
/// # Errors
/// As [`decode_list`].
pub(crate) fn decode_list_field<'a>(
    keys: u32,
    key: usize,
    name: &str,
    list: (usize, &'a [u8]),
    fields: &mut Fields<'a>,
) -> Result<(), Fault>
{
    let Some(bytes) = list_text(keys, key, list)?
    else
    {
        return Ok(());
    };
    let text = core::str::from_utf8(bytes).map_err(|_| refused(key))?;
    take_list(key, name, text, fields)
}

/// The text of the list of the key `key` whose length is `len` and whose
/// field is `field`, under the mask `keys`: when `keys` sets the key, the
/// field's first `len` bytes, 1 or more, of one line of text, its words
/// joined by one space, with zero past them to the field's end; `None` when
/// it does not set it and the length and the field are zero.
///
/// # Errors
/// [`Fault::Field`] of the key.
pub(crate) fn list_text(
    keys: u32,
    key: usize,
    (len, field): (usize, &[u8]),
) -> Result<Option<&[u8]>, Fault>
{
    let refusal = refused(key);
    if !holds(keys, key)
    {
        return (len == 0 && zero(field, 0..field.len()))
            .then_some(None)
            .ok_or(refusal);
    }
    if len == 0 || !zero(field, len..field.len())
    {
        return Err(refusal);
    }
    let text = field
        .get(..len)
        .filter(|text| is_line(text))
        .ok_or(refusal)?;
    let joined = text.iter().try_fold(b' ', |previous, &byte| {
        joined_step(previous, byte).then_some(byte)
    });
    if joined.is_none_or(|last| last == b' ')
    {
        return Err(refusal);
    }
    Ok(Some(text))
}

/// Read the list text `text` of the key `key` into `fields` through the
/// reader its line takes (`profile::take`), for the profile `name`.
///
/// # Errors
/// [`Fault::Field`] of the key for a value its reader refuses,
/// [`Fault::Profile`] for a rule of the line that spans the profile.
pub(crate) fn take_list<'a>(
    key: usize,
    name: &str,
    text: &'a str,
    fields: &mut Fields<'a>,
) -> Result<(), Fault>
{
    let refusal = refused(key);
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
        | ErrorKind::SelfClients
        | ErrorKind::ShareNotBelowMax
        | ErrorKind::RestartUnbounded
        | ErrorKind::ServerNotAtBoot
        | ErrorKind::RestartNotServer
        | ErrorKind::SelfUses
        | ErrorKind::SelfClient
        | ErrorKind::EndpointsNotServer
        | ErrorKind::ShapeWithoutEndpoints
        | ErrorKind::ClientsWithoutEndpoints
        | ErrorKind::LeaderGrantsPastMax
        | ErrorKind::WithoutAdmit
        | ErrorKind::TooMany => Fault::Profile(kind),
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
    if !is_line(bytes)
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
/// [`decode_list`]. [`decode_header`], [`decode_head`], [`decode_leader`]
/// and [`decode_list`] are fixed reads of the record's bytes that feed a
/// function of the structure's fields alone, proved below against its
/// reading in `property::records` on fields of a few bytes:
/// [`decode_header_fields`], [`decode_head_fields`] (then, for the header and
/// the head, the walk of the bytes held at zero past them by [`zero`]),
/// [`decode_leader_fields`], and [`decode_list_field`], which is
/// [`list_text`], the read of its bytes as text, then [`take_list`], each
/// proved on its own. A field's length is checked against the field's own
/// size, so a field of a few bytes reaches every branch a field of the
/// layout's size does. [`decode_scalars`] reads fixed offsets only and is
/// proved on the record whole. The loops left to the replay test and the
/// fuzz target, which run `property::sessiond_records_holds` over whole
/// records, are the list loop, the walk of a list's text by [`joined_step`]
/// (proved as one step), and the reads: the fixed reads that feed the
/// harnesses, [`zero`] over the bytes held at zero and over a field's tail
/// past a harness's field (proved on its own on 6 bytes), the read of a
/// list's text as UTF-8 between [`list_text`] and [`take_list`], and
/// [`text_of`] over a leader's field longer than a harness's.
#[cfg(kani)]
mod proofs
{
    use super::{RECORD_SIZE, Unfit, at, encode_list, joined_step, word16, zero};
    use crate::{profile, property};

    /// A `log_scope` of [`super::LOG_SCOPE_FIELD`] (144) bytes, `sessions`
    /// and three ascending names.
    const SCOPE_FITS: &str = "sessions aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ccccc";
    /// One byte more than its field holds.
    const SCOPE_LONG: &str = "sessions aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb cccccc";

    /// The field of `log_scope` takes a value to its last byte, written with
    /// its length, and refuses a value one byte longer whole, as a longer list
    /// of another key is refused, so no record holds a truncated scope. Each
    /// text is constant; the bound covers the walk of its 145 bytes.
    #[kani::proof]
    #[kani::unwind(147)]
    fn log_scope_fits_its_field_to_the_byte()
    {
        assert!(SCOPE_FITS.len() == super::LOG_SCOPE_FIELD);
        assert!(SCOPE_LONG.len() == super::LOG_SCOPE_FIELD + 1);
        let mut out = [0u8; RECORD_SIZE];
        assert!(encode_list(5, profile::key::LOG_SCOPE, SCOPE_FITS, &mut out) == Ok(()));
        assert!(usize::from(word16(&out, at::LIST_LENS[5].clone())) == SCOPE_FITS.len());
        let mut out = [0u8; RECORD_SIZE];
        assert!(
            encode_list(5, profile::key::LOG_SCOPE, SCOPE_LONG, &mut out)
                == Err(Unfit::List("log_scope"))
        );
    }

    /// Every header's fields are judged as their layout reads: the magic, the
    /// version and the two counts, 14 bytes, any. No loop but the comparison
    /// of the magic's 8 bytes.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_header_is_judged()
    {
        let fields: [u8; at::SPACE_COUNT.end] = kani::any();
        property::records::header_fields_holds(&fields);
    }

    /// Every space record's head is judged as its layout reads: the magic,
    /// the version, the line's length and the bytes held at zero after it, 16
    /// bytes, any. The length reaches 0, each length to past
    /// [`super::SPACE_FIELD`]. No loop but the comparison of the magic's 8
    /// bytes and the walk of the 4 bytes held at zero. The line is
    /// [`super::joined_step`], proved below, then `spaces::line`, proved in
    /// `crate::spaces`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_space_head_is_judged()
    {
        let head: [u8; at::LINE.start] = kani::any();
        property::records::space_head_holds(&head);
    }

    /// Every record's head is judged as its layout reads: the magic, the
    /// version, the name's length, the byte after it, the mask and a name's
    /// field of 3 bytes, 19 bytes, any. The length reaches 0, each length
    /// within the field, one past it and one past [`super::NAME_MAX`]; three
    /// bytes reach the name form's first byte, a later one and a byte past
    /// the name; the form itself is `objsig`'s, proved there.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_record_head_is_judged()
    {
        let head: [u8; at::NAME.start + 3] = kani::any();
        property::records::head_fields_holds(&head);
    }

    /// Every record's scalars, bytes 80 to 128, any, under any mask, are
    /// read as the layout reads them. No loop but the fixed copies of the
    /// words, of at most 8 bytes, and the comparison of the two readings,
    /// whose `lines` array is 184 bytes.
    #[kani::proof]
    #[kani::unwind(185)]
    fn every_record_scalar_is_judged()
    {
        let mut bytes = [0u8; RECORD_SIZE];
        let scalars: [u8; 49] = kani::any();
        bytes[80..129].copy_from_slice(&scalars);
        property::records::scalars_holds(&bytes, kani::any());
    }

    /// The leader of the fields `text` and `entry` at the lengths
    /// `text_len` and `entry_len`, under any mask.
    fn leader_is_judged(text: (usize, &[u8]), entry: (usize, &[u8]))
    {
        property::records::leader_fields_holds(kani::any(), text, entry);
    }

    /// Every record's leader is read as the layout reads it, under any mask:
    /// a path's field `/a` and an entry's `a`, each with
    /// zero past it, at each text length of 0 to the field's 4 bytes, one past
    /// it and the largest, and each entry length of 0 to 2, one past the field
    /// and the largest; then fields of zero at lengths of 0, 1 and the
    /// largest, and each field of zero beside the other's text, both lengths
    /// 0. The checks compare a length only with its field's size, so these
    /// reach every branch of them: the blank leader taken, and refused for a
    /// length or a field that is not zero, a length past its field, a text cut
    /// short or run into the zero past it, and both forms' predicates on each. Each length is a constant of its call, so
    /// the solver reads each text as a constant. The forms are `objsig`'s, proved
    /// there, and the words' structure is `profile::leader_of`'s, proved in
    /// `crate::profile`; this proves the reads around them.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_record_leader_is_judged()
    {
        for text_len in [0, 1, 2, 3, 4, 5, usize::from(u16::MAX)]
        {
            for entry_len in [0, 1, 2, 5, usize::from(u8::MAX)]
            {
                leader_is_judged((text_len, b"/a\0\0"), (entry_len, b"a\0\0\0"));
            }
        }
        let blank = b"\0\0\0\0";
        for text_len in [0, 1, usize::from(u16::MAX)]
        {
            for entry_len in [0, 1, usize::from(u8::MAX)]
            {
                leader_is_judged((text_len, blank), (entry_len, blank));
            }
        }
        leader_is_judged((0, blank), (0, b"a\0\0\0"));
        leader_is_judged((0, b"/a\0\0"), (0, blank));
    }

    /// Each case of the leader's forms is read as the layout reads it, under
    /// any mask, each field at its text's length: an app
    /// (`a.b` with `a`), an identifier and an entry out of their forms, a
    /// byte out of the alphabet, and a byte past a text that is not zero, in
    /// either field. Each case is its own call on constant fields at constant
    /// lengths, so the solver reads them as constants; the bound covers the
    /// longest word the forms compare, `app`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn each_record_leader_form_is_judged()
    {
        leader_is_judged((3, b"a.b\0"), (1, b"a\0\0\0"));
        leader_is_judged((1, b"a\0\0\0"), (1, b"a\0\0\0"));
        leader_is_judged((3, b"a.b\0"), (1, b"A\0\0\0"));
        leader_is_judged((2, b"/\x01\0\0"), (0, b"\0\0\0\0"));
        leader_is_judged((2, b"/a\0x"), (0, b"\0\0\0\0"));
        leader_is_judged((3, b"a.b\0"), (1, b"a\0x\0"));
    }

    /// Every record's list text is read as the layout reads it, under any
    /// mask, on `requires`: a field of zero at lengths of 0, 1 and the
    /// largest, and a field of `a` with zero past it at each length of 0 to
    /// the field's 4 bytes, one past it and the largest, which reach every
    /// branch of the length's checks, since they compare it only with the
    /// field's size: the blank list taken, and refused for a length or a field
    /// that is not zero, a length past the field, and the word cut short or
    /// run into the zero past it; then, each at its own
    /// length on a constant field of 8 bytes, a byte past the text that is not
    /// zero, and each text the line and joined-words checks refuse: a
    /// doubled, leading or trailing space, a tab, a line break and a byte out
    /// of the alphabet. These checks are the same for every list, but for the
    /// key the refusal names. The bound covers the field of 8 bytes.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_record_list_is_judged()
    {
        let text =
            |len, field: &[u8]| property::records::list_text_holds(kani::any(), 0, (len, field));
        for len in [0, 1, usize::from(u16::MAX)]
        {
            text(len, b"\0\0\0\0");
        }
        for len in [0, 1, 2, 3, 4, 5, usize::from(u16::MAX)]
        {
            text(len, b"a\0\0\0");
        }
        text(1, b"a\0x\0\0\0\0\0");
        text(4, b"a  b\0\0\0\0");
        text(2, b" a\0\0\0\0\0\0");
        text(2, b"a \0\0\0\0\0\0");
        text(3, b"a\tb\0\0\0\0\0");
        text(3, b"a\nb\0\0\0\0\0");
        text(2, b"a\x7f\0\0\0\0\0\0");
    }

    /// The list text at `slot` of a profile named `p` is taken as the key's
    /// line takes it: `taken`, a value of the key's form, and `p`, the
    /// profile's own name, so the line's reader takes a value and refuses
    /// one, and the key's refusal is named. The value readers are proved in
    /// `crate::value` and the line's step in `crate::profile`; this proves
    /// the mapping of the step's outcome to the record's. Each text is
    /// constant, so the solver reads it as a constant; the bound covers the
    /// walk of `KEYS`'s 23 keys.
    fn list_holds_on(slot: usize, taken: &str)
    {
        property::records::list_value_holds(slot, "p", taken);
        property::records::list_value_holds(slot, "p", "p");
    }

    /// [`list_holds_on`] on `requires`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn every_record_requires_is_judged()
    {
        list_holds_on(0, "a b");
    }

    /// [`list_holds_on`] on `sets`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn every_record_sets_is_judged()
    {
        list_holds_on(1, "/a.set");
    }

    /// [`list_holds_on`] on `endpoints`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn every_record_endpoints_is_judged()
    {
        list_holds_on(2, "e:0+1 l");
    }

    /// [`list_holds_on`] on `uses`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn every_record_uses_is_judged()
    {
        list_holds_on(3, "d:s:2");
    }

    /// [`list_holds_on`] on `clients`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn every_record_clients_is_judged()
    {
        list_holds_on(4, "a b");
    }

    /// [`list_holds_on`] on `log_scope`.
    #[kani::proof]
    #[kani::unwind(24)]
    fn every_record_log_scope_is_judged()
    {
        list_holds_on(5, "sessions a b");
    }

    /// The walk of a run held at zero: [`zero`] over any range of any 6
    /// bytes is true exactly when the range lies within them and each byte
    /// of it is zero.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_zero_run_is_judged()
    {
        let bytes: [u8; 6] = kani::any();
        let (start, end): (usize, usize) = (kani::any(), kani::any());
        let within = start <= end && end <= bytes.len();
        let mut every = within;
        let mut at = 0;
        while every && at < bytes.len()
        {
            if (start..end).contains(&at) && bytes[at] != 0
            {
                every = false;
            }
            at += 1;
        }
        assert_eq!(zero(&bytes, start..end), every);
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

    const SERVER: &str = "leader = app test.seraph.a main\n\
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
        endpoints = echo:0+1 log\n\
        uses = db:sql:2\n\
        persist = none\n\
        on_exit = shutdown\n\
        trust = system machine\n\
        log_scope = sessions base   console\n";

    #[test]
    fn a_profile_decodes_from_its_record_as_from_its_text()
    {
        for (name, text) in [
            ("console", "leader = app test.seraph.a main\n"),
            ("srv", SERVER),
        ]
        {
            let record = record(name, text);
            let decoded = decode(&record).expect("its own record");
            let mut expected = profile::decode(name.as_bytes(), text.as_bytes()).expect("the text");
            assert!(tokens(decoded.profile.sets).eq(tokens(expected.sets)));
            expected.sets = decoded.profile.sets;
            assert!(tokens(decoded.profile.log_scope).eq(tokens(expected.log_scope)));
            expected.log_scope = decoded.profile.log_scope;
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

    // Defect caught: `endpoint_restart` or `clients` dropped by the record, or
    // read from another field, so a machine profile's restart shape or client
    // list differs from its text.
    #[test]
    fn a_record_carries_endpoint_restart_and_clients()
    {
        let text = format!("{SERVER}endpoint_restart = revoke\nclients = a b\n");
        let record = record("srv", &text);
        assert_eq!(record[at::ENDPOINT_RESTART], 2);
        let clients = at::LISTS[4].clone();
        assert_eq!(&record[clients.start..clients.start + 3], b"a b");
        assert_eq!(usize::from(word16(&record, at::LIST_LENS[4].clone())), 3);
        let decoded = decode(&record).expect("its own record");
        let expected = profile::decode(b"srv", text.as_bytes()).expect("the text");
        assert_eq!(decoded.profile.endpoint_restart, EndpointRestart::Revoke);
        assert!(decoded.profile.clients().eq(["a", "b"]));
        assert!(tokens(decoded.profile.sets).eq(tokens(expected.sets)));
        let both = (1 << profile::key::ENDPOINT_RESTART) | (1 << profile::key::CLIENTS);
        assert_eq!(decoded.keys & both, both);
        let keep = format!("{SERVER}endpoint_restart = keep\n");
        let kept = record_of(&keep);
        assert_eq!(kept[at::ENDPOINT_RESTART], 1);
        assert_eq!(
            decode(&kept).expect("keep").profile.endpoint_restart,
            EndpointRestart::Keep
        );
        assert_eq!(record_of(SERVER)[at::ENDPOINT_RESTART], 0);
    }

    /// The record of the profile `text` named `srv`.
    fn record_of(text: &str) -> [u8; RECORD_SIZE]
    {
        record("srv", text)
    }

    // Defect caught: a byte of `endpoint_restart` outside 1 and 2 taken, or a
    // byte set for a key the profile does not set, so a record carries a shape
    // its text never stated.
    #[test]
    fn a_bad_endpoint_restart_byte_is_refused()
    {
        let text = format!("{SERVER}endpoint_restart = revoke\n");
        let good = record_of(&text);
        for byte in [0u8, 3, 255]
        {
            let mut bad = good;
            bad[at::ENDPOINT_RESTART] = byte;
            assert_eq!(
                decode(&bad).map(|_| ()),
                Err(Fault::Field("endpoint_restart")),
                "byte {byte}"
            );
        }
        let mut unset = record_of(SERVER);
        unset[at::ENDPOINT_RESTART] = 1;
        assert_eq!(
            decode(&unset).map(|_| ()),
            Err(Fault::Field("endpoint_restart"))
        );
    }

    // Defect caught: a record written before `endpoint_restart` and
    // `clients` were keys, whose byte 128 and `clients` field were reserved
    // zero bytes, read other than as one stating neither key, so the keys
    // would need a version of their own.
    #[test]
    fn a_record_without_the_new_keys_decodes_as_before()
    {
        let record = record_of(SERVER);
        let clients = at::LISTS[4].clone();
        assert_eq!(record[at::ENDPOINT_RESTART], 0);
        assert!(record[clients].iter().all(|&byte| byte == 0));
        let decoded = decode(&record).expect("a record stating neither key");
        assert_eq!(decoded.profile.endpoint_restart, EndpointRestart::Keep);
        assert_eq!(decoded.profile.clients().count(), 0);
    }

    // Defect caught: `administration` dropped by the record or read from
    // another byte, a byte outside 1 and 2 taken, a byte set for a profile
    // that does not set the key taken, or a record written while byte 92 was
    // held at zero read other than as one that sets no `administration`, so
    // a machine profile's session holds the crash-read capability its text
    // did not ask for, or the key would need a version of its own.
    #[test]
    fn a_record_carries_administration()
    {
        let text = format!("{SERVER}administration = machine\n");
        let machine = record_of(&text);
        assert_eq!(machine[at::ADMINISTRATION], 2);
        let decoded = decode(&machine).expect("its own record");
        assert_eq!(decoded.profile.administration, Administration::Machine);
        let key = 1 << profile::key::ADMINISTRATION;
        assert_eq!(decoded.keys & key, key);
        let none = record_of(&format!("{SERVER}administration = none\n"));
        assert_eq!(none[at::ADMINISTRATION], 1);
        assert_eq!(
            decode(&none).expect("none").profile.administration,
            Administration::None
        );
        let unset = record_of(SERVER);
        assert_eq!(unset[at::ADMINISTRATION], 0);
        let earlier = decode(&unset).expect("a record setting no administration");
        assert_eq!(earlier.profile.administration, Administration::None);
        assert_eq!(earlier.keys & key, 0);
        for byte in [0u8, 3, 255]
        {
            let mut bad = machine;
            bad[at::ADMINISTRATION] = byte;
            assert_eq!(
                decode(&bad).map(|_| ()),
                Err(Fault::Field("administration")),
                "byte {byte}"
            );
        }
        let mut forged = unset;
        forged[at::ADMINISTRATION] = 2;
        assert_eq!(
            decode(&forged).map(|_| ()),
            Err(Fault::Field("administration"))
        );
    }

    // Defect caught: a `clients` list past its field written truncated, so a
    // server admits a client list its text did not state.
    #[test]
    fn clients_past_their_field_are_unfit()
    {
        let names: Vec<String> = (0..60).map(|i| format!("client-{i:02}-name")).collect();
        let long = names.join(" ");
        assert!(long.len() > LIST_FIELDS[4]);
        let text = format!("{SERVER}clients = {long}\n");
        let mut out = [0u8; RECORD_SIZE];
        assert_eq!(
            encode("srv", &fields("srv", &text), &mut out),
            Err(Unfit::List("clients"))
        );
    }

    // A `log_scope` of 144 bytes, its field, is written; one byte more is
    // refused whole at load with the error class of a longer `requires` or
    // `clients`, and a record whose length passes the field is refused, never
    // read truncated.
    #[test]
    fn log_scope_fits_its_field_to_the_byte()
    {
        let text = |scope: &str| format!("leader = app test.seraph.a main\nlog_scope = {scope}\n");
        let base = format!("sessions {} {}", "a".repeat(NAME_MAX), "b".repeat(NAME_MAX));
        let fits = format!("{base} ccccc");
        let long = format!("{base} cccccc");
        assert_eq!(
            (fits.len(), long.len()),
            (LIST_FIELDS[5], LIST_FIELDS[5] + 1)
        );
        let mut out = [0u8; RECORD_SIZE];
        assert_eq!(
            encode_file(b"srv", text(&fits).as_bytes(), &mut out),
            Ok(())
        );
        assert!(tokens(decode(&out).expect("its own record").profile.log_scope).eq(tokens(&fits)));
        let mut bad = out;
        bad[at::LIST_LENS[5].clone()]
            .copy_from_slice(&u16::try_from(long.len()).unwrap().to_le_bytes());
        assert_eq!(decode(&bad).map(|_| ()), Err(Fault::Field("log_scope")));
        assert_eq!(
            encode_file(b"srv", text(&long).as_bytes(), &mut out),
            Err(Refusal::Unfit(Unfit::List("log_scope")))
        );
    }

    #[test]
    fn a_log_scope_is_written_and_read_back_with_one_space_between_its_names()
    {
        let bytes = record("srv", SERVER);
        let field = at::LISTS[5].clone();
        let text = b"sessions base console";
        assert_eq!(&bytes[field.start..field.start + text.len()], text);
        assert_eq!(
            usize::from(word16(&bytes, at::LIST_LENS[5].clone())),
            text.len()
        );
        assert_ne!(
            decode(&bytes).unwrap().keys & (1 << profile::key::LOG_SCOPE),
            0
        );
        for scope in ["own", "own+system", "all", "sessions a b c d e f g h"]
        {
            let text = format!("leader = app test.seraph.a main\nlog_scope = {scope}\n");
            let bytes = record("p", &text);
            let decoded = decode(&bytes).expect("its own record");
            assert_eq!(decoded.profile.log_scope, scope);
        }
    }

    #[test]
    fn the_key_mask_names_the_keys_set_and_no_other()
    {
        let console = record(
            "console",
            "leader = app test.seraph.a main\ndebug_opt_out = no\n",
        );
        let decoded = decode(&console).expect("record");
        assert_eq!(decoded.keys, 1 | (1 << profile::key::DEBUG_OPT_OUT));
        assert_eq!(
            decoded.first_unadmitted(|key| key == "leader"),
            Some("debug_opt_out")
        );
        assert_eq!(decoded.first_unadmitted(|_| true), None);
    }

    #[test]
    fn a_byte_off_the_canonical_form_is_refused()
    {
        let good = record("srv", SERVER);
        let cases: [(usize, u8, Fault); 11] = [
            (0, b'X', Fault::Magic),
            (at::VERSION.start, 1, Fault::Version),
            (at::KEYS.start + 3, 0x80, Fault::Keys),
            (at::NAME.start + 10, b'a', Fault::Name),
            (at::HEAD_ZERO.start, 1, Fault::Reserved),
            (at::RESERVED.start, 1, Fault::Reserved),
            (at::RESERVED.end - 1, 1, Fault::Reserved),
            (RECORD_SIZE - 1, 1, Fault::Field("log_scope")),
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
        let good = record("console", "leader = app test.seraph.a main\n");
        for (offset, key) in [
            (at::PRESET, "preset"),
            (at::TRUST, "trust"),
            (at::ADMINISTRATION, "administration"),
            (at::MEMORY_MAX.start + 2, "memory_max"),
            (at::LISTS[0].start, "requires"),
            (at::LIST_LENS[3].start, "uses"),
            (at::LIST_LENS[4].start, "clients"),
            (at::LISTS[4].start, "clients"),
            (at::LIST_LENS[5].start, "log_scope"),
            (at::LISTS[5].start, "log_scope"),
            (RECORD_SIZE - 1, "log_scope"),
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

    // Defect caught: a byte one decoder takes inside a value and the other
    // refuses, as a carriage return in `sets`, so the reader writes a record
    // sessiond refuses and the profile is lost.
    #[test]
    fn a_byte_within_a_value_is_judged_alike_in_a_file_and_in_its_record()
    {
        // Each value's middle byte lies within a word.
        let server = SERVER
            .replace("restart_limit = 3", "restart_limit = 30")
            .replace("   /system/sets/b.set", "");
        for (index, line) in server.lines().enumerate()
        {
            let (key, value) = line.split_once(" = ").expect("a line of key = value");
            for byte in 0..=u8::MAX
            {
                let at = value.len() / 2;
                let mut text = Vec::new();
                for (other, line) in server.lines().enumerate()
                {
                    if other == index
                    {
                        text.extend_from_slice(format!("{key} = {}", &value[..at]).as_bytes());
                        text.push(byte);
                        text.extend_from_slice(&value.as_bytes()[at..]);
                    }
                    else
                    {
                        text.extend_from_slice(line.as_bytes());
                    }
                    text.push(b'\n');
                }
                let mut out = [0u8; RECORD_SIZE];
                let written = encode_file(b"srv", &text, &mut out);
                if written.is_ok()
                {
                    decode(&out).unwrap_or_else(|fault| {
                        panic!("{key} with {byte:#04x}: written, then refused: {fault:?}")
                    });
                }
                if byte == b'\r'
                {
                    assert_eq!(
                        written,
                        Err(Refusal::Profile(crate::Error {
                            line: index + 1,
                            kind: ErrorKind::Value(
                                KEYS.iter().find(|&&known| known == key).unwrap()
                            ),
                        })),
                        "{key}"
                    );
                }
            }
        }
    }

    // Defect caught: a record's list held to another alphabet than its line,
    // so sessiond takes a value from a record that no file gives it.
    #[test]
    fn a_byte_within_a_records_list_is_judged_as_in_its_line()
    {
        let base = "leader = app test.seraph.a main\npreset = server\nstart = boot\n";
        for (slot, (&key, value)) in LIST_KEYS
            .iter()
            .zip(["abc", "/abc.set", "abc", "abc:d", "abc", "sessions abc"])
            .enumerate()
        {
            let endpoints = if KEYS[key] == "clients"
            {
                "endpoints = e\n"
            }
            else
            {
                ""
            };
            let line = format!("{base}{endpoints}{} = ", KEYS[key]);
            let at = value.find('b').expect("the value's middle byte");
            let clean = record("srv", &format!("{line}{value}\n"));
            // A tab separates words in a line and a line feed ends it, and no
            // record holds either.
            for byte in (0..=u8::MAX).filter(|byte| !b"\t\n".contains(byte))
            {
                let mut text = format!("{line}{value}\n").into_bytes();
                text[line.len() + at] = byte;
                let mut held = clean;
                held[at::LISTS[slot].start + at] = byte;
                assert_eq!(
                    decode(&held).is_ok(),
                    profile::decode(b"srv", &text).is_ok(),
                    "{} with {byte:#04x}",
                    KEYS[key]
                );
            }
        }
    }

    #[test]
    fn a_profile_no_record_holds_is_unfit()
    {
        let mut out = [0u8; RECORD_SIZE];
        let seeded = fields("t", "leader = app test.seraph.a main\nseeds = logd.query\n");
        assert_eq!(encode("t", &seeded, &mut out), Err(Unfit::Seeds));
        assert_eq!(
            encode(
                "",
                &fields("t", "leader = app test.seraph.a main\n"),
                &mut out
            ),
            Err(Unfit::Name)
        );
        assert_eq!(
            encode("t", &Fields::default(), &mut out),
            Err(Unfit::Leader)
        );
    }

    #[test]
    fn the_header_gives_its_counts()
    {
        let mut header = [0u8; RECORD_SIZE];
        let counts = |profiles, spaces| Counts { profiles, spaces };
        encode_header(counts(3, 2), &mut header);
        assert_eq!(decode_header(&header), Ok(counts(3, 2)));
        encode_header(counts(PROFILES_MAX + 5, SPACES_MAX + 1), &mut header);
        assert_eq!(decode_header(&header), Ok(counts(PROFILES_MAX, SPACES_MAX)));
        header[at::COUNT.start] = 17;
        assert_eq!(decode_header(&header), Err(Fault::Count));
        header[at::COUNT.start] = 1;
        header[at::SPACE_COUNT.start] = 9;
        assert_eq!(decode_header(&header), Err(Fault::Count));
        header[at::SPACE_COUNT.start] = 0;
        header[100] = 1;
        assert_eq!(decode_header(&header), Err(Fault::Reserved));
        header[0] = 0;
        assert_eq!(decode_header(&header), Err(Fault::Magic));
    }

    #[test]
    fn a_space_record_holds_its_line_joined_by_one_space()
    {
        let text = b"space = media base\tfamily:read  operator\n";
        let spaces = crate::spaces::decode(text).unwrap();
        let space = spaces.spaces().next().unwrap();
        let mut out = [0u8; RECORD_SIZE];
        encode_space(&space, &mut out).unwrap();
        let line = b"media base family:read operator";
        assert_eq!(&out[at::LINE][..line.len()], line);
        let back = decode_space(&out).unwrap();
        assert_eq!(back.name, "media");
        assert!(
            back.words()
                .eq(["media", "base", "family:read", "operator"])
        );
        assert_eq!(back.grant_to("family").map(|g| g.read_only), Some(true));
    }

    #[test]
    fn a_space_record_out_of_form_is_refused()
    {
        let space = crate::spaces::line("space", "media base").unwrap();
        let mut good = [0u8; RECORD_SIZE];
        encode_space(&space, &mut good).unwrap();
        let refused = |at: usize, byte: u8| {
            let mut bytes = good;
            bytes[at] = byte;
            decode_space(&bytes).map(|space| space.name.len())
        };
        let field = Err(Fault::Field("space"));
        assert_eq!(refused(0, b'X'), Err(Fault::Magic));
        assert_eq!(refused(8, 1), Err(Fault::Version));
        assert_eq!(refused(13, 1), Err(Fault::Reserved));
        assert_eq!(refused(at::LINE_LEN.start, 0), field);
        assert_eq!(refused(at::LINE.start + 20, 1), Err(Fault::Reserved));
        // "media  ase": two spaces; "media\tbase": a tab; "media base " is
        // past the length's 10 bytes, so the length 11 reads a trailing space.
        assert_eq!(refused(at::LINE.start + 6, b' '), field);
        assert_eq!(refused(at::LINE.start + 5, b'\t'), field);
        let mut long = good;
        long[at::LINE.start + 10] = b' ';
        long[at::LINE_LEN.start] = 11;
        assert_eq!(decode_space(&long).map(|_| 0), field);
        // "media Base": a grant that is no profile name.
        assert_eq!(
            refused(at::LINE.start + 6, b'B'),
            Err(Fault::Space(ErrorKind::Value("space")))
        );
        // "media" alone: no grant.
        let mut bare = good;
        bare[at::LINE.start + 5..at::LINE.start + 10].fill(0);
        bare[at::LINE_LEN.start] = 5;
        assert_eq!(
            decode_space(&bare),
            Err(Fault::Space(ErrorKind::Value("space")))
        );
        let mut over = good;
        over[at::LINE_LEN.start..at::LINE_LEN.end]
            .copy_from_slice(&u16::try_from(SPACE_FIELD + 1).unwrap().to_le_bytes());
        assert_eq!(decode_space(&over).map(|_| 0), field);
    }
}
