// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/pstore.rs

//! logd's persistent store: the ring of records it keeps in the
//! persistent-store region, RAM that one boot leaves to the next across a
//! warm reset (`services/logd/docs/sinks.md` § Persistent store).
//!
//! The kernel owns the region's first page (`syscall_abi::PstoreHeader`);
//! the ring is the rest, from [`RING_OFFSET`]: a header of
//! [`RING_HEADER_BYTES`] and a data area that holds whole records between
//! two byte positions, `tail` and `head`, that only grow. A record's
//! offset in the data area is its position modulo the area's length, so a
//! record may wrap the area's end.
//!
//! logd's owner thread alone writes the ring, through [`Words`], whose
//! stores are 64-bit and whose fence orders them to memory: [`Writer::append`]
//! moves `tail` past the records the new one overwrites and stores it,
//! writes the record, and only then stores `head` over it, so a reset at
//! any store leaves every record between `tail` and `head` whole. The next
//! boot's logd reads a copy of the ring ([`read_header`], [`Walk`]): the
//! input is RAM a crash, the firmware or a stray DMA may have changed, so the
//! reader checks every field and each record's CRC-32C and its own position,
//! skips 8 bytes past any record that fails, and counts what it skipped.
//! Its contract is `crate::property::pstore_holds`, which the fuzz target
//! `pstore` and the proofs below drive.

use ipc::log_query::{ENTRY_RECORD, ENTRY_TEXT};
use ipc::stream_labels::LEVEL_DEBUG;

use crate::MAX_NAME_LEN;
use crate::history::ENTRY_MAX_BYTES;
use crate::origin::{OriginClass, OwnerKey};
use crate::settings::Origin;

/// Where the ring starts in the region: past the kernel's header page,
/// `syscall_abi::PSTORE_HEADER_BYTES`.
pub const RING_OFFSET: usize = 4096;

const _: () = assert!(RING_OFFSET as u64 == syscall_abi::PSTORE_HEADER_BYTES);

/// The ring header's magic: `SRPSRING` in little-endian byte order.
pub const RING_MAGIC: u64 = u64::from_le_bytes(*b"SRPSRING");

/// The ring layout this module writes, whose records carry their entry's
/// owner key ([`RECORD_HEADER_BYTES`]). It also reads a ring of
/// [`RING_VERSION_NO_ORIGIN`]; a ring of any other version is reported
/// invalid and opened afresh.
pub const RING_VERSION: u32 = 2;

/// The ring layout before records carried their owner key, whose records
/// have a header of [`RECORD_HEADER_BYTES_NO_ORIGIN`] bytes: read, each
/// entry of no origin ([`OwnerKey::NONE`]), and never written.
pub const RING_VERSION_NO_ORIGIN: u32 = 1;

/// Bytes of the ring header: the magic, the version and a reserved word,
/// the boot, `tail`, `head`, and three reserved words.
pub const RING_HEADER_BYTES: usize = 64;

/// The header's words: `magic`, `version` (and 32 reserved bits), `boot`,
/// `tail`, `head`; the rest are reserved.
const WORD_MAGIC: usize = 0;
const WORD_VERSION: usize = 1;
const WORD_BOOT: usize = 2;
const WORD_TAIL: usize = 3;
const WORD_HEAD: usize = 4;
const HEADER_WORDS: usize = RING_HEADER_BYTES / 8;

/// A record's tag: `PSRC` in little-endian byte order.
pub const RECORD_TAG: u32 = u32::from_le_bytes(*b"PSRC");

/// Bytes of a record's header, before its name and its bytes: the tag, the
/// length, the name's length and the level, the CRC-32C, the kind and the
/// origin, the position, `seq`, `us`, the badge, the instance number, then
/// the origin class (byte 56) and the owner's id (bytes 64 to 80).
pub const RECORD_HEADER_BYTES: usize = 80;

/// Bytes of a record's header in a ring of [`RING_VERSION_NO_ORIGIN`]: the
/// header up to the instance number and four reserved bytes.
pub const RECORD_HEADER_BYTES_NO_ORIGIN: usize = 56;

/// Where a record's origin class is, and its owner's id.
const AT_CLASS: usize = 56;
const AT_OWNER: usize = 64;

/// The longest record: its header, the longest name and the longest entry.
/// A multiple of 8, so it is also the most a record takes padded.
pub const RECORD_BYTES_MAX: usize = RECORD_HEADER_BYTES + MAX_NAME_LEN + ENTRY_MAX_BYTES;

const _: () = assert!(RECORD_BYTES_MAX.is_multiple_of(8));

/// The shortest ring: its header and a data area that holds the longest
/// record.
pub const RING_BYTES_MIN: usize = RING_HEADER_BYTES + RECORD_BYTES_MAX;

/// One entry as a record holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a>
{
    /// The entry's `seq` in the logd instance that wrote it.
    pub seq: u64,
    /// Its `us`: microseconds since the boot that wrote it.
    pub us: u64,
    /// The sender's badge in that boot.
    pub badge: u64,
    /// The instance number of the sender's name; 0 for none.
    pub instance: u32,
    /// The level, an `ipc::stream_labels::LEVEL_*` code, 0 to 7.
    pub level: u8,
    /// `ipc::log_query::ENTRY_TEXT` or `ENTRY_RECORD`.
    pub kind: u8,
    /// [`Origin::Live`] or [`Origin::Relayed`]; a `previous` entry is
    /// never written.
    pub origin: Origin,
    /// The entry's owner key; [`OwnerKey::NONE`] for every entry of a ring
    /// of [`RING_VERSION_NO_ORIGIN`].
    pub owner: OwnerKey,
    /// The sender's stored name, at most [`MAX_NAME_LEN`] bytes; empty for
    /// none.
    pub name: &'a [u8],
    /// A text line's bytes or a record's payload, at most
    /// `history::ENTRY_MAX_BYTES`.
    pub bytes: &'a [u8],
}

/// `n` rounded up to a multiple of 8.
const fn padded(n: usize) -> usize
{
    n.saturating_add(7) & !7
}

/// Write `entry` as the record at `position` into `out`, in the layout of
/// [`RING_VERSION`]; the record's length, or `None` for an entry no record
/// holds: a name or bytes past their bound, a level past debug, an unknown
/// kind, or a `previous` origin.
#[must_use]
pub fn encode(entry: &Entry<'_>, position: u64, out: &mut [u8; RECORD_BYTES_MAX]) -> Option<usize>
{
    encode_in(entry, position, RING_VERSION, out)
}

/// Bytes of a record's header in a ring of `version`, [`RING_VERSION`] or
/// [`RING_VERSION_NO_ORIGIN`].
const fn header_bytes(version: u32) -> usize
{
    if version == RING_VERSION_NO_ORIGIN
    {
        RECORD_HEADER_BYTES_NO_ORIGIN
    }
    else
    {
        RECORD_HEADER_BYTES
    }
}

/// [`encode`] in the layout of `version`: [`RING_VERSION`], or
/// [`RING_VERSION_NO_ORIGIN`], which holds only an entry of no origin. The
/// writer writes the first alone; the reader's property re-encodes a record
/// it read in its ring's layout.
pub(crate) fn encode_in(
    entry: &Entry<'_>,
    position: u64,
    version: u32,
    out: &mut [u8; RECORD_BYTES_MAX],
) -> Option<usize>
{
    if entry.name.len() > MAX_NAME_LEN
        || entry.bytes.len() > ENTRY_MAX_BYTES
        || u64::from(entry.level) > LEVEL_DEBUG
        || (entry.kind != ENTRY_TEXT && entry.kind != ENTRY_RECORD)
        || entry.origin == Origin::Previous
        || (version != RING_VERSION && version != RING_VERSION_NO_ORIGIN)
        || (version == RING_VERSION_NO_ORIGIN && entry.owner != OwnerKey::NONE)
        || !entry.owner.is_well_formed()
    {
        return None;
    }
    let header = header_bytes(version);
    // At most `RECORD_BYTES_MAX` by the checks above: no sum saturates.
    let len = header
        .saturating_add(entry.name.len())
        .saturating_add(entry.bytes.len());
    *out = [0; RECORD_BYTES_MAX];
    let name_len = u8::try_from(entry.name.len()).ok()?;
    let len16 = u16::try_from(len).ok()?;
    put(out, 0, &RECORD_TAG.to_le_bytes());
    put(out, 4, &len16.to_le_bytes());
    put(out, 6, &[name_len, entry.level]);
    put(out, 12, &[entry.kind, entry.origin.wire()]);
    put(out, 16, &position.to_le_bytes());
    put(out, 24, &entry.seq.to_le_bytes());
    put(out, 32, &entry.us.to_le_bytes());
    put(out, 40, &entry.badge.to_le_bytes());
    put(out, 48, &entry.instance.to_le_bytes());
    if version == RING_VERSION
    {
        put(out, AT_CLASS, &[entry.owner.class.wire()]);
        put(out, AT_OWNER, &entry.owner.owner);
    }
    put(out, header, entry.name);
    put(out, header.saturating_add(entry.name.len()), entry.bytes);
    let crc = record_crc(out.get(..len)?);
    put(out, 8, &crc.to_le_bytes());
    Some(len)
}

/// Copy `bytes` into `out` from `at`, as far as `out` reaches.
fn put(out: &mut [u8], at: usize, bytes: &[u8])
{
    let end = at.saturating_add(bytes.len());
    if let Some(dst) = out.get_mut(at..end)
    {
        dst.copy_from_slice(bytes);
    }
}

/// The little-endian integer of `N` bytes of `bytes` from `at`; 0 past its
/// end.
fn le<const N: usize>(bytes: &[u8], at: usize) -> [u8; N]
{
    bytes
        .get(at..at.saturating_add(N))
        .and_then(|b| b.try_into().ok())
        .unwrap_or([0; N])
}

/// A record's checksum: the CRC-32C of its bytes but the checksum's own four.
fn record_crc(record: &[u8]) -> u32
{
    let head = record.get(..8).unwrap_or(record);
    let rest = record.get(12..).unwrap_or_default();
    !crc32c_update(crc32c_update(!0, head), rest)
}

/// The running CRC-32C (Castagnoli, reflected polynomial `0x82F6_3B78`)
/// `crc` over `bytes` more, bit by bit; the pre- and post-inversion are the
/// caller's.
#[must_use]
pub fn crc32c_update(crc: u32, bytes: &[u8]) -> u32
{
    bytes.iter().fold(crc, |crc, &b| {
        let mut crc = crc ^ u32::from(b);
        for _ in 0..8
        {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
        crc
    })
}

/// The ring's state as its header holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header
{
    /// The ring's layout: [`RING_VERSION`] or [`RING_VERSION_NO_ORIGIN`].
    pub version: u32,
    /// The kernel's `boot_count` when the ring was opened.
    pub boot: u64,
    /// The position of the oldest record.
    pub tail: u64,
    /// The position after the newest record.
    pub head: u64,
}

/// Why a ring has no records to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderFault
{
    /// No ring: the region is shorter than [`RING_BYTES_MIN`] past its
    /// kernel page, or the header carries no [`RING_MAGIC`] (a region the
    /// kernel zeroed, or a ring being opened when the boot ended).
    Absent,
    /// A header with the magic whose version is neither [`RING_VERSION`]
    /// nor [`RING_VERSION_NO_ORIGIN`], or whose reserved bits, positions or
    /// their span are not this layout's.
    Invalid,
}

/// The data area's length for a ring of `ring_len` bytes: what follows the
/// header, to a multiple of 8.
#[must_use]
pub const fn data_len(ring_len: usize) -> usize
{
    ring_len.saturating_sub(RING_HEADER_BYTES) & !7
}

/// Read the header of `ring`, the ring's bytes from [`RING_OFFSET`].
///
/// # Errors
///
/// [`HeaderFault`] for a ring with no records to read.
pub fn read_header(ring: &[u8]) -> Result<Header, HeaderFault>
{
    if ring.len() < RING_BYTES_MIN
    {
        return Err(HeaderFault::Absent);
    }
    let word = |index: usize| u64::from_le_bytes(le::<8>(ring, index.saturating_mul(8)));
    if word(WORD_MAGIC) != RING_MAGIC
    {
        return Err(HeaderFault::Absent);
    }
    let version = word(WORD_VERSION);
    let header = Header {
        version: u32::try_from(version).unwrap_or(0),
        boot: word(WORD_BOOT),
        tail: word(WORD_TAIL),
        head: word(WORD_HEAD),
    };
    let reserved_clear = (HEADER_WORDS.saturating_sub(3)..HEADER_WORDS).all(|i| word(i) == 0);
    let span = header.head.checked_sub(header.tail);
    if (version != u64::from(RING_VERSION) && version != u64::from(RING_VERSION_NO_ORIGIN))
        || !reserved_clear
        || span.is_none_or(|span| span > data_len(ring.len()) as u64)
        || header.tail & 7 != 0
        || header.head & 7 != 0
    {
        return Err(HeaderFault::Invalid);
    }
    Ok(header)
}

/// What one step of a [`Walk`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// A valid record of this many bytes padded, now in the walk's buffer.
    Record(u64),
    /// No valid record at the position: the walk moved 8 bytes on.
    Skip,
    /// The walk is at `head`.
    End,
}

/// The walk of a ring's records from `tail` to `head`, over a copy of the
/// ring: each step reads the record at its position, or skips 8 bytes past
/// one that fails a check.
pub struct Walk<'a>
{
    /// The data area.
    data: &'a [u8],
    /// The ring's layout, as its header names it.
    version: u32,
    /// The position of the next step; at most [`Self::head`], a multiple
    /// of 8 from `tail`.
    pos: u64,
    /// The header's `head`.
    head: u64,
    /// The bytes skipped so far.
    skipped: u64,
    /// The last valid record.
    buf: [u8; RECORD_BYTES_MAX],
}

impl<'a> Walk<'a>
{
    /// The walk of `ring`, whose header [`read_header`] read as `header`.
    #[must_use]
    pub fn new(ring: &'a [u8], header: &Header) -> Self
    {
        let data = ring
            .get(RING_HEADER_BYTES..)
            .and_then(|rest| rest.get(..data_len(ring.len())))
            .unwrap_or_default();
        Self {
            data,
            version: header.version,
            pos: header.tail,
            head: header.head,
            skipped: 0,
            buf: [0; RECORD_BYTES_MAX],
        }
    }

    /// The position of the next step.
    #[must_use]
    pub const fn position(&self) -> u64
    {
        self.pos
    }

    /// The bytes the walk has skipped.
    #[must_use]
    pub const fn skipped(&self) -> u64
    {
        self.skipped
    }

    /// The header's `head`, where the walk ends.
    #[must_use]
    pub const fn head(&self) -> u64
    {
        self.head
    }

    /// The data area the walk reads, which position `pos` reaches at
    /// `pos` modulo its length.
    #[must_use]
    pub const fn data(&self) -> &[u8]
    {
        self.data
    }

    /// The entry of the record the last [`Step::Record`] read; meaningless
    /// after another step.
    #[must_use]
    pub fn entry(&self) -> Option<Entry<'_>>
    {
        entry_of(&self.buf, self.version)
    }

    /// The ring's layout, as its header names it.
    #[must_use]
    pub const fn version(&self) -> u32
    {
        self.version
    }

    /// One step: the record at the position, or 8 bytes skipped.
    pub fn step(&mut self) -> Step
    {
        let room = self.head.saturating_sub(self.pos);
        if room == 0
        {
            return Step::End;
        }
        if let Some(taken) = record_at(self.data, self.pos, room, self.version, &mut self.buf)
        {
            self.pos = self.pos.saturating_add(taken);
            Step::Record(taken)
        }
        else
        {
            // `room` is a positive multiple of 8, so the walk stays at or
            // before `head`.
            self.pos = self.pos.saturating_add(8);
            self.skipped = self.skipped.saturating_add(8);
            Step::Skip
        }
    }

    /// The next valid record, skipping what fails; `None` at `head`.
    pub fn next_entry(&mut self) -> Option<Entry<'_>>
    {
        loop
        {
            match self.step()
            {
                Step::End => return None,
                Step::Skip =>
                {}
                Step::Record(_) => return entry_of(&self.buf, self.version),
            }
        }
    }
}

/// Copy the record at `pos` of `data`, in the layout of `version`, into
/// `buf` and check it; its padded length, at most `room`, or `None` for a
/// record that fails a check.
fn record_at(
    data: &[u8],
    pos: u64,
    room: u64,
    version: u32,
    buf: &mut [u8; RECORD_BYTES_MAX],
) -> Option<u64>
{
    let header = header_bytes(version);
    let data_len = data.len() as u64;
    let start = usize::try_from(pos.checked_rem(data_len)?).ok()?;
    let copy = |buf: &mut [u8; RECORD_BYTES_MAX], from: usize, to: usize| {
        for i in from..to
        {
            let at = start.saturating_add(i).checked_rem(data.len()).unwrap_or(0);
            if let (Some(dst), Some(&src)) = (buf.get_mut(i), data.get(at))
            {
                *dst = src;
            }
        }
    };
    copy(buf, 0, header.min(data.len()));
    let len = usize::from(u16::from_le_bytes(le::<2>(buf, 4)));
    let name_len = usize::from(*buf.get(6)?);
    if u32::from_le_bytes(le::<4>(buf, 0)) != RECORD_TAG
        || name_len > MAX_NAME_LEN
        || len < header.saturating_add(name_len)
        || len.saturating_sub(header.saturating_add(name_len)) > ENTRY_MAX_BYTES
        || padded(len) as u64 > room
        || padded(len) > data.len()
        || u64::from_le_bytes(le::<8>(buf, 16)) != pos
    {
        return None;
    }
    copy(buf, header, len);
    let crc = u32::from_le_bytes(le::<4>(buf, 8));
    if record_crc(buf.get(..len)?) != crc
        || buf.get(14..16)? != [0, 0]
        || le::<4>(buf, 52) != [0; 4]
        || (version == RING_VERSION && buf.get(AT_CLASS.saturating_add(1)..AT_OWNER)? != [0; 7])
    {
        return None;
    }
    let entry = entry_of(buf, version)?;
    // The bytes after the record, to its padded end, are zero.
    let pad_clear = (len..padded(len)).all(|i| {
        let at = start.saturating_add(i).checked_rem(data.len()).unwrap_or(0);
        data.get(at) == Some(&0)
    });
    (u64::from(entry.level) <= LEVEL_DEBUG && pad_clear).then_some(padded(len) as u64)
}

/// The entry of the record `buf` holds in the layout of `version`, whose
/// length and name length [`record_at`] checked; `None` for a level, kind,
/// origin or origin class no entry has, or an owner id beside the system's
/// class or no origin, whose id is zero ([`OwnerKey::is_well_formed`]).
fn entry_of(buf: &[u8; RECORD_BYTES_MAX], version: u32) -> Option<Entry<'_>>
{
    let header = header_bytes(version);
    let owner = if version == RING_VERSION
    {
        OwnerKey {
            class: OriginClass::of_wire(*buf.get(AT_CLASS)?)?,
            owner: le::<16>(buf, AT_OWNER),
        }
    }
    else
    {
        OwnerKey::NONE
    };
    if !owner.is_well_formed()
    {
        return None;
    }
    let len = usize::from(u16::from_le_bytes(le::<2>(buf, 4)));
    let name_len = usize::from(*buf.get(6)?);
    let level = *buf.get(7)?;
    let kind = *buf.get(12)?;
    let origin = match Origin::of_wire(*buf.get(13)?)?
    {
        Origin::Previous => return None,
        origin @ (Origin::Live | Origin::Relayed) => origin,
    };
    if u64::from(level) > LEVEL_DEBUG || (kind != ENTRY_TEXT && kind != ENTRY_RECORD)
    {
        return None;
    }
    let name_end = header.saturating_add(name_len);
    Some(Entry {
        seq: u64::from_le_bytes(le::<8>(buf, 24)),
        us: u64::from_le_bytes(le::<8>(buf, 32)),
        badge: u64::from_le_bytes(le::<8>(buf, 40)),
        instance: u32::from_le_bytes(le::<4>(buf, 48)),
        level,
        kind,
        origin,
        owner,
        name: buf.get(header..name_end)?,
        bytes: buf.get(name_end..len)?,
    })
}

/// The ring's memory, as 64-bit words from [`RING_OFFSET`].
pub trait Words
{
    /// The ring's length in words.
    fn len(&self) -> usize;
    /// Whether the ring has no word.
    fn is_empty(&self) -> bool
    {
        self.len() == 0
    }
    /// Word `index`, loaded once; 0 past the ring. Another process may write
    /// the ring, so two loads of a word can give two values.
    fn load(&self, index: usize) -> u64;
    /// Store `word` at `index`, as one 64-bit store; nothing past the ring.
    fn store(&mut self, index: usize, word: u64);
    /// Order every store before the fence ahead of every store after it, as
    /// memory sees them.
    fn fence(&mut self);
}

/// logd's writer of the ring: where the records are, in logd's memory, so
/// an append reads no more of the ring than the record length at `tail`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writer
{
    /// The ring's header, as the writer last stored it.
    header: Header,
    /// The data area's length in bytes.
    data_len: u64,
}

impl Writer
{
    /// Open `ring` afresh under `boot`: clear the magic, zero the data
    /// area, write an empty header, then the magic, each step fenced, so a
    /// reset at any store leaves an absent ring or an empty one. `None` for
    /// a ring shorter than [`RING_BYTES_MIN`].
    pub fn open(ring: &mut impl Words, boot: u64) -> Option<Self>
    {
        let data_len = data_len(ring.len().saturating_mul(8));
        if data_len < RECORD_BYTES_MAX
        {
            return None;
        }
        ring.store(WORD_MAGIC, 0);
        ring.fence();
        for index in HEADER_WORDS..HEADER_WORDS.saturating_add(data_len / 8)
        {
            ring.store(index, 0);
        }
        ring.store(WORD_VERSION, u64::from(RING_VERSION));
        ring.store(WORD_BOOT, boot);
        for index in WORD_TAIL..HEADER_WORDS
        {
            ring.store(index, 0);
        }
        ring.fence();
        ring.store(WORD_MAGIC, RING_MAGIC);
        ring.fence();
        Some(Self {
            header: Header {
                version: RING_VERSION,
                boot,
                tail: 0,
                head: 0,
            },
            data_len: data_len as u64,
        })
    }

    /// The writer that appends to a ring of `ring_words` words whose header
    /// [`read_header`] read as `header` and whose every record a [`Walk`]
    /// read whole: a logd restarted within the boot that opened the ring.
    /// `None` for a ring shorter than [`RING_BYTES_MIN`] or of a layout
    /// other than [`RING_VERSION`].
    #[must_use]
    pub fn resume(ring_words: usize, header: Header) -> Option<Self>
    {
        let data_len = data_len(ring_words.saturating_mul(8));
        (data_len >= RECORD_BYTES_MAX && header.version == RING_VERSION).then_some(Self {
            header,
            data_len: data_len as u64,
        })
    }

    /// The header as the writer last stored it.
    #[must_use]
    pub const fn header(&self) -> Header
    {
        self.header
    }

    /// The word of the data area at position `pos`.
    fn index(&self, pos: u64) -> usize
    {
        let offset = pos.checked_rem(self.data_len).unwrap_or(0) / 8;
        HEADER_WORDS.saturating_add(usize::try_from(offset).unwrap_or(0))
    }

    /// Append `entry` as the newest record: move `tail` past the oldest
    /// records until the new one fits and store it, write the record, then
    /// store `head` past it, each step fenced. `false`, writing nothing,
    /// for an entry no record holds ([`encode`]) or a position past
    /// `u64`. A record at `tail` whose tag or length this writer did not
    /// write empties the ring first.
    pub fn append(&mut self, ring: &mut impl Words, entry: &Entry<'_>) -> bool
    {
        let mut record = [0u8; RECORD_BYTES_MAX];
        let Some(len) = encode(entry, self.header.head, &mut record)
        else
        {
            return false;
        };
        let taken = padded(len) as u64;
        let Some(end) = self.header.head.checked_add(taken)
        else
        {
            return false;
        };
        let tail = self.header.tail;
        while end.saturating_sub(self.header.tail) > self.data_len
        {
            let first = ring.load(self.index(self.header.tail));
            let tag = u32::try_from(first & 0xFFFF_FFFF).unwrap_or(0);
            let oldest = usize::try_from((first >> 32) & 0xFFFF).unwrap_or(0);
            let oldest_taken = padded(oldest) as u64;
            if tag != RECORD_TAG
                || !(RECORD_HEADER_BYTES..=RECORD_BYTES_MAX).contains(&oldest)
                || oldest_taken > self.header.head.saturating_sub(self.header.tail)
            {
                self.header.tail = self.header.head;
                break;
            }
            self.header.tail = self.header.tail.saturating_add(oldest_taken);
        }
        if self.header.tail != tail
        {
            ring.store(WORD_TAIL, self.header.tail);
            ring.fence();
        }
        let (words, _) = record.as_chunks::<8>();
        for (i, word) in words.iter().take(padded(len) / 8).enumerate()
        {
            let pos = self
                .header
                .head
                .saturating_add((i as u64).saturating_mul(8));
            ring.store(self.index(pos), u64::from_le_bytes(*word));
        }
        ring.fence();
        self.header.head = end;
        ring.store(WORD_HEAD, end);
        ring.fence();
        true
    }

    /// Clear the ring for an orderly end of the boot: open it afresh under
    /// the same boot, so no record of it reaches the next boot.
    pub fn clear(&mut self, ring: &mut impl Words)
    {
        if let Some(open) = Self::open(ring, self.header.boot)
        {
            *self = open;
        }
    }
}

/// What logd finds in the ring at its start, read against the kernel's
/// `boot_count` of this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found
{
    /// No ring ([`HeaderFault::Absent`]): opened afresh, nothing shown.
    Absent,
    /// A ring header with the magic that is not a layout this module reads
    /// ([`HeaderFault::Invalid`]), or a ring of [`RING_VERSION_NO_ORIGIN`]
    /// that names this boot, which no logd of this layout opened: opened
    /// afresh, said in [`HEADER_INVALID_TEXT`].
    Invalid,
    /// A ring of [`RING_VERSION`] this boot opened: an earlier logd instance
    /// of the boot wrote it, and this one appends to it.
    ThisBoot(Header),
    /// A ring an earlier boot opened: its records are shown, then the ring
    /// is opened afresh. `boots_ago` is how many boots before this one it
    /// was, `None` when the ring names a boot after this one's count.
    Earlier
    {
        header: Header,
        boots_ago: Option<u64>,
    },
}

/// Read the header of `ring`, the ring's bytes, against `boot_count`, the
/// kernel's count of this boot (`syscall_abi::PstoreHeader::boot_count`).
#[must_use]
pub fn found(ring: &[u8], boot_count: u64) -> Found
{
    match read_header(ring)
    {
        Err(HeaderFault::Absent) => Found::Absent,
        Err(HeaderFault::Invalid) => Found::Invalid,
        Ok(header) if header.boot == boot_count && header.version == RING_VERSION =>
        {
            Found::ThisBoot(header)
        }
        Ok(header) if header.boot == boot_count => Found::Invalid,
        Ok(header) => Found::Earlier {
            header,
            boots_ago: boot_count.checked_sub(header.boot),
        },
    }
}

/// The notice logd retains before the previous boot's entries
/// (`services/logd/docs/sinks.md` § Persistent store): their count, and
/// `boots_ago` unless the ring is the last boot's.
#[must_use]
pub fn follow_text(lines: u64, boots_ago: Option<u64>) -> crate::BoundedStr<64>
{
    use core::fmt::Write;
    let mut text = crate::BoundedStr::new();
    let _ = match boots_ago
    {
        Some(1) => write!(text, "previous boot: {lines} lines follow"),
        Some(k) => write!(text, "previous boot: {lines} lines follow, boots_ago={k}"),
        None => write!(
            text,
            "previous boot: {lines} lines follow, boots_ago=unknown"
        ),
    };
    text
}

/// The notice logd retains after the previous boot's entries.
pub const END_TEXT: &str = "previous boot: end";

/// The notice of a ring header logd could not read
/// ([`Found::Invalid`]).
pub const HEADER_INVALID_TEXT: &str = "previous boot: ring header invalid";

/// The notice of the bytes of the previous boot's ring that held no
/// readable record, which logd retains before [`follow_text`].
#[must_use]
pub fn unreadable_text(bytes: u64) -> crate::BoundedStr<64>
{
    use core::fmt::Write;
    let mut text = crate::BoundedStr::new();
    let _ = write!(text, "previous boot: {bytes} bytes unreadable");
    text
}

#[cfg(kani)]
mod proofs
{
    //! The proofs of the reader (`crate::property`), in the induction form
    //! of docs/testing.md § Bounded verification, Parser proofs: the walk
    //! of a ring is a loop of [`Walk::step`], each step over a small state
    //! (the position, `head` and the bytes skipped). The header check is
    //! proved on any header; the base, that the walk starts at `tail` with
    //! nothing skipped, on any header the check accepts; and the step from
    //! any position the walk can stand at, over a data area of
    //! [`STEP_DATA`] bytes, so every check a step makes is reached with a
    //! record that wraps the area's end. The loops outside the harnesses are
    //! [`Walk::next_entry`]'s over the steps and `pstore_holds`'s over the
    //! records, which the replay test and the fuzz target drive.
    //!
    //! The step harness proves that a step moves within the walk
    //! (`property::step_moves_within`), not that a record it reads
    //! re-encodes to its bytes (`property::step_holds`), which the replay
    //! test and the fuzz target check: the re-encode computes the record's
    //! CRC-32C a second time, over the bytes `encode` placed, and proving
    //! the two checksums equal ran out of the 12 GiB a harness may use at
    //! every data area that holds a record, a record header alone included.

    use super::{
        RECORD_BYTES_MAX, RING_BYTES_MIN, RING_VERSION, RING_VERSION_NO_ORIGIN, Walk, read_header,
    };
    use crate::property;

    /// The data area of the step harness: a record header of the longer
    /// layout and 24 bytes of name and entry, so a record shorter and one
    /// longer than the area, and one that wraps it, are all among its inputs
    /// in either layout.
    const STEP_DATA: usize = 104;

    /// Every header is read exactly: `property::header_holds` on any
    /// `RING_BYTES_MIN` bytes, the shortest ring, of which the header reads
    /// only its first 64. The longest loop is the check of the three reserved
    /// words.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_ring_header_is_read_exactly()
    {
        let ring: [u8; RING_BYTES_MIN] = kani::any();
        property::header_holds(&ring);
    }

    /// Base of the walk: a header the check accepts starts the walk at its
    /// `tail`, with nothing skipped, and ends it at its `head`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn the_walk_starts_at_tail()
    {
        let ring: [u8; RING_BYTES_MIN] = kani::any();
        if let Ok(header) = read_header(&ring)
        {
            let walk = Walk::new(&ring, &header);
            assert_eq!(
                (walk.position(), walk.skipped(), walk.head()),
                (header.tail, 0, header.head)
            );
        }
    }

    /// Step of the walk: from any position a walk can stand at, a multiple
    /// of 8 from `tail` and at most `head`, with `head - tail` at most the
    /// data area, in a ring of either layout, one step stays at or before
    /// `head` and moves on by 8 or by the record it read
    /// (`property::step_moves_within`). The longest loops are a record's copy
    /// and checksum over at most `STEP_DATA` bytes.
    #[kani::proof]
    #[kani::unwind(106)]
    fn each_step_of_the_walk_keeps_it_within_the_ring()
    {
        let data: [u8; STEP_DATA] = kani::any();
        let tail: u64 = kani::any();
        let span: u64 = kani::any();
        let advanced: u64 = kani::any();
        kani::assume(tail % 8 == 0 && span % 8 == 0 && advanced % 8 == 0);
        kani::assume(span <= STEP_DATA as u64 && advanced <= span);
        kani::assume(tail <= u64::MAX - span);
        let version: u32 = kani::any();
        kani::assume(version == RING_VERSION || version == RING_VERSION_NO_ORIGIN);
        let mut walk = Walk {
            data: &data,
            version,
            pos: tail + advanced,
            head: tail + span,
            skipped: kani::any(),
            buf: [0; RECORD_BYTES_MAX],
        };
        property::step_moves_within(&mut walk);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A ring in memory, which can log its stores for the torn-write tests.
    struct Mem
    {
        words: Vec<u64>,
        log: Vec<(usize, u64)>,
    }

    impl Mem
    {
        fn new(bytes: usize) -> Self
        {
            Self {
                words: vec![0; bytes / 8],
                log: Vec::new(),
            }
        }

        fn bytes(&self) -> Vec<u8>
        {
            self.words.iter().flat_map(|w| w.to_le_bytes()).collect()
        }
    }

    impl Words for Mem
    {
        fn len(&self) -> usize
        {
            self.words.len()
        }

        fn load(&self, index: usize) -> u64
        {
            self.words.get(index).copied().unwrap_or(0)
        }

        fn store(&mut self, index: usize, word: u64)
        {
            if let Some(slot) = self.words.get_mut(index)
            {
                *slot = word;
                self.log.push((index, word));
            }
        }

        fn fence(&mut self) {}
    }

    fn text(seq: u64, name: &'static [u8], bytes: &'static [u8]) -> Entry<'static>
    {
        Entry {
            seq,
            us: seq * 1000,
            badge: 0x40 + seq % 3,
            instance: 1,
            level: 6,
            kind: ENTRY_TEXT,
            origin: Origin::Live,
            owner: OwnerKey::SYSTEM,
            name,
            bytes,
        }
    }

    /// A ring of layout `version` opened under `boot` that holds `entries`,
    /// each encoded in that layout from position 0 on.
    fn ring_of_layout(version: u32, boot: u64, entries: &[Entry<'_>]) -> Vec<u8>
    {
        let mut mem = Mem::new(RING);
        Writer::open(&mut mem, boot).unwrap();
        mem.words[WORD_VERSION] = u64::from(version);
        let mut head = 0usize;
        for entry in entries
        {
            let mut out = [0u8; RECORD_BYTES_MAX];
            let len = encode_in(entry, head as u64, version, &mut out).unwrap();
            for (i, word) in out[..padded(len)].as_chunks::<8>().0.iter().enumerate()
            {
                mem.words[HEADER_WORDS + head / 8 + i] = u64::from_le_bytes(*word);
            }
            head += padded(len);
        }
        mem.words[WORD_HEAD] = head as u64;
        mem.bytes()
    }

    /// A session's owner key: the server class and an owner of `byte`.
    fn session_owner(byte: u8) -> OwnerKey
    {
        OwnerKey {
            class: OriginClass::Server,
            owner: [byte; 16],
        }
    }

    /// Every entry of the ring `bytes`, by `seq`, and the bytes skipped.
    fn read(bytes: &[u8]) -> Result<(Vec<u64>, u64), HeaderFault>
    {
        let header = read_header(bytes)?;
        let mut walk = Walk::new(bytes, &header);
        let mut seqs = Vec::new();
        while let Some(entry) = walk.next_entry()
        {
            seqs.push(entry.seq);
        }
        Ok((seqs, walk.skipped()))
    }

    const RING: usize = 61_440;

    // Defect caught: a field written in one place and read from another, or
    // a record's name or bytes cut, so the next boot shows another line.
    #[test]
    fn entries_read_back_as_written()
    {
        let mut mem = Mem::new(RING);
        let mut writer = Writer::open(&mut mem, 7).unwrap();
        let record = Entry {
            kind: ENTRY_RECORD,
            origin: Origin::Relayed,
            level: 3,
            instance: 0,
            ..text(2, b"", &[0xAB; ENTRY_MAX_BYTES])
        };
        let first = text(1, b"vfsd", b"mounted / on virtio-blk0");
        let longest = Entry {
            owner: session_owner(0xC4),
            ..text(3, &[b'n'; MAX_NAME_LEN], &[b'x'; ENTRY_MAX_BYTES])
        };
        let interactive = Entry {
            owner: OwnerKey {
                class: OriginClass::Interactive,
                owner: [0x5A; 16],
            },
            ..text(4, b"sh", b"a session's line")
        };
        let unowned = Entry {
            owner: OwnerKey::NONE,
            ..text(5, b"x", b"no origin")
        };
        let entries = [first, record, longest, interactive, unowned];
        for entry in entries
        {
            assert!(writer.append(&mut mem, &entry));
        }
        let bytes = mem.bytes();
        let header = read_header(&bytes).unwrap();
        assert_eq!((header.version, header.boot), (RING_VERSION, 7));
        let mut walk = Walk::new(&bytes, &header);
        for entry in entries
        {
            assert_eq!(walk.next_entry(), Some(entry));
        }
        assert_eq!(walk.next_entry(), None);
        assert_eq!(walk.skipped(), 0);
    }

    // Defect caught: a ring that stops at its end, or whose tail keeps a
    // record the new one overwrote, so a long boot leaves nothing readable.
    #[test]
    fn a_full_ring_keeps_the_newest_records_across_its_end()
    {
        let mut mem = Mem::new(RING_BYTES_MIN + 200);
        let mut writer = Writer::open(&mut mem, 1).unwrap();
        for seq in 0..500
        {
            assert!(writer.append(&mut mem, &text(seq, b"svc", b"a line of some length")));
        }
        let (seqs, skipped) = read(&mem.bytes()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(*seqs.last().unwrap(), 499);
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1));
        let header = writer.header();
        assert!(header.head - header.tail <= data_len(RING_BYTES_MIN + 200) as u64);
        // One record more, 80 + 3 + 21 bytes padded to 104, would not have
        // fitted.
        assert!(header.head - header.tail + 104 > data_len(RING_BYTES_MIN + 200) as u64);
    }

    // Defect caught: a store order that leaves a torn record between tail
    // and head, or a head over a record not yet written, so a reset during
    // a write shows garbage or loses whole records it should keep. Each
    // prefix of an append's stores is what memory holds when the reset
    // takes the machine at that store.
    #[test]
    fn a_reset_at_any_store_of_an_append_leaves_only_whole_records()
    {
        let mut mem = Mem::new(RING_BYTES_MIN + 104);
        let mut writer = Writer::open(&mut mem, 3).unwrap();
        for seq in 0..6
        {
            writer.append(&mut mem, &text(seq, b"init", b"twenty bytes of line"));
        }
        for seq in 6..14
        {
            let before = mem.words.clone();
            let (old, _) = read(&mem.bytes()).unwrap();
            mem.log.clear();
            writer.append(&mut mem, &text(seq, b"init", b"twenty bytes of line"));
            let (new, _) = read(&mem.bytes()).unwrap();
            let stores = mem.log.clone();
            for cut in 0..=stores.len()
            {
                let mut torn = Mem {
                    words: before.clone(),
                    log: Vec::new(),
                };
                for &(index, word) in &stores[..cut]
                {
                    torn.words[index] = word;
                }
                let (seqs, skipped) = read(&torn.bytes()).unwrap();
                assert_eq!(skipped, 0, "torn at store {cut} of seq {seq}");
                assert!(
                    seqs == new || seqs == old || (old.ends_with(&seqs) && new.starts_with(&seqs)),
                    "torn at store {cut} of seq {seq}: {seqs:?}"
                );
            }
        }
    }

    // Defect caught: an open or a clear that a reset can leave with a
    // header the next boot reports invalid, or with records of before.
    #[test]
    fn a_reset_at_any_store_of_an_open_leaves_no_record()
    {
        let mut mem = Mem::new(RING_BYTES_MIN + 104);
        let mut writer = Writer::open(&mut mem, 4).unwrap();
        for seq in 0..5
        {
            writer.append(&mut mem, &text(seq, b"a", b"line"));
        }
        let before = mem.words.clone();
        mem.log.clear();
        writer.clear(&mut mem);
        let stores = mem.log.clone();
        for cut in 0..stores.len()
        {
            let mut torn = Mem {
                words: before.clone(),
                log: Vec::new(),
            };
            for &(index, word) in &stores[..cut]
            {
                torn.words[index] = word;
            }
            match read(&torn.bytes())
            {
                Ok((seqs, skipped)) =>
                {
                    assert!((cut == 0 && seqs.len() == 5) || (seqs.is_empty() && skipped == 0));
                }
                Err(fault) => assert_eq!(fault, HeaderFault::Absent, "torn at {cut}"),
            }
        }
        let bytes = mem.bytes();
        assert_eq!(read(&bytes), Ok((Vec::new(), 0)));
        assert_eq!(read_header(&bytes).unwrap().boot, 4);
        assert!(bytes[RING_HEADER_BYTES..].iter().all(|&b| b == 0));
    }

    // Defect caught: one damaged record that loses every record after it,
    // or a damaged one shown, or the damage not counted.
    #[test]
    fn a_damaged_record_is_skipped_and_counted()
    {
        let mut mem = Mem::new(RING);
        let mut writer = Writer::open(&mut mem, 1).unwrap();
        for seq in 0..4
        {
            writer.append(&mut mem, &text(seq, b"x", b"eight by"));
        }
        let mut bytes = mem.bytes();
        // The second record: 80 + 1 + 8 bytes, padded to 96, from 96; its
        // text from its byte 81.
        bytes[RING_HEADER_BYTES + 96 + 84] ^= 1;
        assert_eq!(read(&bytes), Ok((vec![0, 2, 3], 96)));
    }

    // Defect caught: a stale record of an earlier lap, still whole in the
    // data area, read as one of this lap's because its tag and checksum
    // hold.
    #[test]
    fn a_record_at_another_position_is_not_read()
    {
        let mut mem = Mem::new(RING);
        let mut writer = Writer::open(&mut mem, 1).unwrap();
        writer.append(&mut mem, &text(0, b"x", b"line"));
        let mut bytes = mem.bytes();
        // Claim the record sits 8 bytes later: the walk must not resync onto
        // a copy of it there.
        // The record: 80 + 1 + 4 bytes, padded to 88.
        let (copy, _) = bytes.split_at(RING_HEADER_BYTES + 88);
        let record = copy[RING_HEADER_BYTES..].to_vec();
        bytes[RING_HEADER_BYTES + 8..RING_HEADER_BYTES + 8 + 88].copy_from_slice(&record);
        bytes[RING_HEADER_BYTES..RING_HEADER_BYTES + 8].fill(0);
        bytes[4 * 8..5 * 8].copy_from_slice(&96u64.to_le_bytes());
        assert_eq!(read(&bytes), Ok((Vec::new(), 96)));
    }

    // Defect caught: a zeroed region, or RAM the firmware filled, reported
    // as a damaged ring; or a ring of another layout read as this one.
    #[test]
    fn only_a_ring_with_the_magic_is_read()
    {
        assert_eq!(read_header(&vec![0; RING]), Err(HeaderFault::Absent));
        assert_eq!(read_header(&vec![0xA5; RING]), Err(HeaderFault::Absent));
        assert_eq!(read_header(&[0; 64]), Err(HeaderFault::Absent));
        let mut mem = Mem::new(RING);
        Writer::open(&mut mem, 1).unwrap();
        let good = mem.bytes();
        for (word, value) in [(1, 0u64), (1, 3), (3, 8), (4, 4), (4, 70_000), (6, 1)]
        {
            let mut bytes = good.clone();
            bytes[word * 8..word * 8 + 8].copy_from_slice(&value.to_le_bytes());
            assert_eq!(
                read_header(&bytes),
                Err(HeaderFault::Invalid),
                "{word}={value}"
            );
        }
    }

    // Defect caught: a ring of this boot shown as the previous boot's on a
    // logd restart, a previous boot's ring appended to, or a ring of an
    // earlier boot shown without how far back it is.
    #[test]
    fn the_ring_is_read_against_the_boot_count()
    {
        assert_eq!(found(&vec![0; RING], 4), Found::Absent);
        let mut mem = Mem::new(RING);
        Writer::open(&mut mem, 3).unwrap();
        let bytes = mem.bytes();
        let header = read_header(&bytes).unwrap();
        assert_eq!(found(&bytes, 3), Found::ThisBoot(header));
        assert_eq!(
            found(&bytes, 4),
            Found::Earlier {
                header,
                boots_ago: Some(1)
            }
        );
        assert_eq!(
            found(&bytes, 6),
            Found::Earlier {
                header,
                boots_ago: Some(3)
            }
        );
        assert_eq!(
            found(&bytes, 2),
            Found::Earlier {
                header,
                boots_ago: None
            }
        );
        let mut other = bytes.clone();
        other[8] = 3;
        assert_eq!(found(&other, 3), Found::Invalid);
        // A ring of the layout before owner keys is read when an earlier
        // boot left it; one naming this boot no logd of this layout opened,
        // so it is not appended to.
        let older = ring_of_layout(RING_VERSION_NO_ORIGIN, 3, &[]);
        let header = read_header(&older).unwrap();
        assert_eq!(header.version, RING_VERSION_NO_ORIGIN);
        assert_eq!(
            found(&older, 4),
            Found::Earlier {
                header,
                boots_ago: Some(1)
            }
        );
        assert_eq!(found(&older, 3), Found::Invalid);
        assert_eq!(Writer::resume(RING / 8, header), None);
    }

    // Defect caught: the ring the boot before an upgrade left read as
    // damaged, so the crash it recorded is lost, or its entries given an
    // origin the store never kept.
    #[test]
    fn a_ring_of_the_layout_before_owner_keys_reads_with_no_origin()
    {
        let unowned = |seq| Entry {
            owner: OwnerKey::NONE,
            ..text(seq, b"vfsd", b"a line of the boot before")
        };
        let entries = [
            unowned(0),
            unowned(1),
            Entry {
                kind: ENTRY_RECORD,
                ..unowned(2)
            },
        ];
        let bytes = ring_of_layout(RING_VERSION_NO_ORIGIN, 2, &entries);
        let header = read_header(&bytes).unwrap();
        let mut walk = Walk::new(&bytes, &header);
        for entry in entries
        {
            assert_eq!(walk.next_entry(), Some(entry));
        }
        assert_eq!(walk.next_entry(), None);
        assert_eq!(walk.skipped(), 0);
        // Its records are 24 bytes shorter: 56 + 4 + 25, padded to 88.
        assert_eq!(header.head, 3 * 88);
        crate::property::pstore_holds(&bytes[..crate::property::RING_BYTES_MAX]);
    }

    // Defect caught: an origin class the reader does not know read as one
    // it does, a byte between the class and the owner taken, or an owner id
    // beside the system's class (the record `text` writes) taken as a key no
    // writer makes.
    #[test]
    fn a_record_of_an_unknown_class_is_skipped()
    {
        for (at, value) in [
            (AT_CLASS, 4u8),
            (AT_CLASS + 1, 1),
            (AT_OWNER - 1, 1),
            (AT_OWNER, 1),
            (AT_OWNER + 15, 1),
        ]
        {
            let mut mem = Mem::new(RING);
            let mut writer = Writer::open(&mut mem, 1).unwrap();
            writer.append(&mut mem, &text(0, b"x", b"line"));
            let mut bytes = mem.bytes();
            bytes[RING_HEADER_BYTES + at] = value;
            // The checksum over the changed record, so only the field check
            // refuses it.
            let len = RECORD_HEADER_BYTES + 1 + 4;
            let crc = record_crc(&bytes[RING_HEADER_BYTES..RING_HEADER_BYTES + len]);
            bytes[RING_HEADER_BYTES + 8..RING_HEADER_BYTES + 12]
                .copy_from_slice(&crc.to_le_bytes());
            assert_eq!(read(&bytes), Ok((Vec::new(), 88)), "byte {at} = {value}");
        }
    }

    // Defect caught: a notice that reads as another field or count, or one
    // that names how far back the ring is for the last boot's.
    #[test]
    fn the_previous_boot_notices_name_their_counts()
    {
        assert_eq!(
            follow_text(12, Some(1)).as_str(),
            "previous boot: 12 lines follow"
        );
        assert_eq!(
            follow_text(5, Some(4)).as_str(),
            "previous boot: 5 lines follow, boots_ago=4"
        );
        assert_eq!(
            follow_text(5, None).as_str(),
            "previous boot: 5 lines follow, boots_ago=unknown"
        );
        assert_eq!(
            unreadable_text(96).as_str(),
            "previous boot: 96 bytes unreadable"
        );
    }

    // Defect caught: a logd restarted within the boot that wiped the
    // records its earlier instance wrote, or wrote over them.
    #[test]
    fn a_resumed_writer_appends_after_the_records()
    {
        let mut mem = Mem::new(RING);
        let mut writer = Writer::open(&mut mem, 9).unwrap();
        writer.append(&mut mem, &text(0, b"a", b"before"));
        let header = read_header(&mem.bytes()).unwrap();
        let mut resumed = Writer::resume(mem.len(), header).unwrap();
        resumed.append(&mut mem, &text(0, b"a", b"after"));
        let bytes = mem.bytes();
        let header = read_header(&bytes).unwrap();
        let mut walk = Walk::new(&bytes, &header);
        assert_eq!(walk.next_entry().unwrap().bytes, b"before");
        assert_eq!(walk.next_entry().unwrap().bytes, b"after");
    }

    /// A ring another process writes: every load gives `word` in place of what
    /// the writer stored, and each store is checked to lie in the ring.
    struct Rewritten
    {
        mem: Mem,
        word: u64,
        loads: core::cell::Cell<usize>,
    }

    impl Words for Rewritten
    {
        fn len(&self) -> usize
        {
            self.mem.len()
        }

        fn load(&self, index: usize) -> u64
        {
            assert!(index < self.len(), "word {index} is past the ring");
            self.loads.set(self.loads.get() + 1);
            self.word
        }

        fn store(&mut self, index: usize, word: u64)
        {
            assert!(index < self.len(), "word {index} is past the ring");
            self.mem.store(index, word);
        }

        fn fence(&mut self) {}
    }

    // Defect caught: a record length another process rewrote in the ring
    // taken as the writer's own, so `tail` passes `head`, moves by no record,
    // or places a load or a store outside the ring.
    #[test]
    fn a_length_another_process_rewrote_moves_tail_within_the_writers_records()
    {
        let lengths = [
            0,
            1,
            RECORD_HEADER_BYTES - 1,
            RECORD_HEADER_BYTES,
            RECORD_HEADER_BYTES + 1,
            RECORD_BYTES_MAX,
            RECORD_BYTES_MAX + 1,
            0xFFFF,
        ];
        for (tag, oldest) in [RECORD_TAG, 0, u32::MAX]
            .into_iter()
            .flat_map(|tag| lengths.map(|oldest| (tag, oldest)))
        {
            let mut ring = Rewritten {
                mem: Mem::new(RING),
                word: u64::from(tag) | ((oldest as u64) << 32),
                loads: core::cell::Cell::new(0),
            };
            let mut writer = Writer::open(&mut ring, 1).unwrap();
            let mut last = writer.header();
            for seq in 0..4000
            {
                assert!(writer.append(&mut ring, &text(seq, b"svc", b"a line of the journal")));
                let now = writer.header();
                assert!(last.tail <= now.tail && now.tail <= last.head);
                assert!(last.head < now.head && now.head - now.tail <= writer.data_len);
                last = now;
            }
            assert!(ring.loads.get() > 0, "the ring never filled");
        }
    }

    // Defect caught: an entry no record holds written anyway, or a previous
    // boot's entry written back, which would carry it into every boot.
    #[test]
    fn an_entry_no_record_holds_is_refused()
    {
        let mut out = [0; RECORD_BYTES_MAX];
        let ok = text(0, b"n", b"b");
        assert!(encode(&ok, 0, &mut out).is_some());
        for bad in [
            Entry {
                origin: Origin::Previous,
                ..ok
            },
            Entry { level: 8, ..ok },
            Entry { kind: 2, ..ok },
            Entry {
                name: &[b'n'; MAX_NAME_LEN + 1],
                ..ok
            },
            Entry {
                bytes: &[0; ENTRY_MAX_BYTES + 1],
                ..ok
            },
            Entry {
                owner: OwnerKey {
                    class: crate::origin::OriginClass::System,
                    owner: [1; 16],
                },
                ..ok
            },
        ]
        {
            assert_eq!(encode(&bad, 0, &mut out), None, "{bad:?}");
        }
        // The layout before owner keys holds only an entry of no origin; no
        // other layout is written.
        assert_eq!(encode_in(&ok, 0, RING_VERSION_NO_ORIGIN, &mut out), None);
        let unowned = Entry {
            owner: OwnerKey::NONE,
            ..ok
        };
        assert!(encode_in(&unowned, 0, RING_VERSION_NO_ORIGIN, &mut out).is_some());
        assert_eq!(encode_in(&unowned, 0, 3, &mut out), None);
    }

    #[test]
    fn the_checksum_is_crc32c()
    {
        // RFC 3720 B.4's check value of "123456789".
        assert_eq!(!crc32c_update(!0, b"123456789"), 0xE306_9283);
    }

    /// The checked-in inputs of the fuzz target, of the kinds given.
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/pstore");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries.flatten()
            {
                inputs.push(std::fs::read(entry.path()).unwrap());
            }
        }
        inputs
    }

    // The fuzz target's checked-in inputs replay on every test run
    // (docs/testing.md § Fuzzing).
    #[test]
    fn the_property_holds_on_every_checked_in_input()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in input under fuzz/pstore");
        for input in &inputs
        {
            crate::property::pstore_holds(input);
        }
    }

    // Defect caught: seeds that no longer reach a valid record or a damaged
    // one, so the fuzz target starts from absent rings alone.
    #[test]
    fn the_seeds_reach_records_and_skips()
    {
        let reads: Vec<_> = fuzz_inputs(&["seeds"])
            .iter()
            .filter_map(|input| {
                let ring = input
                    .get(..crate::property::RING_BYTES_MAX)
                    .unwrap_or(input);
                read(ring).ok()
            })
            .collect();
        assert!(
            reads
                .iter()
                .any(|(seqs, skipped)| seqs.len() > 1 && *skipped == 0)
        );
        assert!(
            reads
                .iter()
                .any(|(seqs, skipped)| !seqs.is_empty() && *skipped > 0)
        );
    }

    // The property holds on rings the writer made, wrapped and damaged.
    #[test]
    fn the_property_holds_on_written_rings()
    {
        for appends in [0u64, 1, 5, 40]
        {
            let mut mem = Mem::new(crate::property::RING_BYTES_MAX);
            let mut writer = Writer::open(&mut mem, appends).unwrap();
            for seq in 0..appends
            {
                writer.append(&mut mem, &text(seq, b"svc", b"some line"));
            }
            let mut bytes = mem.bytes();
            crate::property::pstore_holds(&bytes);
            for at in (RING_HEADER_BYTES..bytes.len()).step_by(97)
            {
                bytes[at] ^= 0x10;
                crate::property::pstore_holds(&bytes);
            }
        }
    }
}
