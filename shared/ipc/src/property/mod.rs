// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/mod.rs

//! The contract of this crate's parsers of hostile input as one property over
//! any input, [`ipc_holds`], which the fuzz target `ipc` (`xtask/fuzz/targets`)
//! drives, the replay test of the checked-in inputs under `fuzz/ipc/` runs on
//! every `cargo xtask test`, and the `proofs` module of each decoder's file
//! checks on every input up to its bounds (docs/testing.md § Fuzzing, § Bounded
//! verification).
//!
//! The decoders read what another process sent across an IPC boundary, and the
//! syscall wrappers take their verdicts from pure decoders this property checks
//! too. Each module below holds one server's protocols: its `holds`, which
//! checks an [`Input`] against everything the server and its clients read or
//! gate, the checks it runs, which the proofs call too, and the tests that the
//! checked-in seeds reach its decoders. This file holds the read of an input and
//! what the protocols share. Each check states the contract from the module's
//! documentation and the protocol document it names, by its own reading of the
//! bits and bytes, never through the code it checks, save that a check of a
//! walk runs the walk's step, which a check of its own holds to its contract,
//! and that a round trip runs the encoder of the same format.
//!
//! The protocols share the kind and rights badge layout
//! (docs/capability-model.md § Kind and rights pattern), which reads any badge
//! as a kind, rights and an identity ([`Badge::from_raw`], [`badge_holds`]) and
//! encodes them ([`Badge::new`], [`badge_round_trip_holds`]), over a whole
//! word's identity bits too ([`Badge::with_identity_bits`],
//! [`badge_identity_bits_hold`]); the request gate, which decides a request on
//! its table as the rows say ([`gate::gate`], [`request_gate_holds`]), its
//! any-of rights through [`Rights::intersects`] ([`rights_intersect_holds`]);
//! the reply gate, which takes a reply of a stated shape whole or not at all
//! ([`reply::take`], [`reply_is_taken_whole`]), one of counted items the
//! same ([`reply::take_items`], [`items_are_taken_whole`]), and passes one to
//! a decoder of its own only without a capability ([`reply::capless`],
//! [`capless_reply_holds`]); and the name block of a request
//! ([`name_block`], [`name_block_holds`]).

use syscall_abi::{FAULT_LABEL, FAULT_REPLY_KILL, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{self, BadgeLayout, Need, REQUEST_REFUSED, Refusal, Row, Table};
use crate::reply::{self, Fault};
use crate::svcmgr_labels::{NAME_MAX, NAME_WORDS};
use crate::{IpcMessage, blk_labels, fs_errors, iommu_errors, name_block};

pub(crate) mod acpid;
pub(crate) mod blk;
pub(crate) mod blockd;
pub(crate) mod bootstrap;
pub(crate) mod crashd;
pub(crate) mod devmgr;
pub(crate) mod drivers;
pub(crate) mod fs;
pub(crate) mod init_log;
pub(crate) mod iommu;
pub(crate) mod log;
pub(crate) mod memmgr;
pub(crate) mod procmgr;
pub(crate) mod pwrmgr;
pub(crate) mod sessiond;
pub(crate) mod snapshot;
pub(crate) mod svcmgr;
pub(crate) mod swapd;
pub(crate) mod timed;
pub(crate) mod vfsd;
pub(crate) mod viewd;

/// Words of an input before a message's data words: its label, its shape
/// (the count of its capabilities, and the indices and offsets the checks
/// read it at), and its [`MSG_CAP_SLOTS_MAX`] capabilities.
pub(crate) const META_WORDS: usize = 2 + MSG_CAP_SLOTS_MAX;

/// The input's words: the meta words and a whole message's data words.
const MAX_WORDS: usize = META_WORDS + MSG_DATA_WORDS_MAX;

/// Bytes of one word.
const WORD: usize = 8;

/// The longest input the property reads: [`MAX_WORDS`] words. A longer one
/// is read to this length.
pub const MAX_INPUT: usize = MAX_WORDS * WORD;

/// An input as the checks read it: its bytes, and up to [`MAX_WORDS`]
/// little-endian words, a last partial word zero-padded: the meta words of a
/// message, then its data words.
pub(crate) struct Input<'a>
{
    /// The input, to [`MAX_INPUT`] bytes.
    bytes: &'a [u8],
    /// The input's words.
    words: &'a [u64],
    /// The message the words make.
    message: IpcMessage,
}

impl<'a> Input<'a>
{
    /// Read `bytes`, to [`MAX_INPUT`] of them, their words into `words`,
    /// which the caller zeroed.
    fn read(bytes: &'a [u8], words: &'a mut [u64; MAX_WORDS]) -> Self
    {
        let bytes = bytes.get(..MAX_INPUT).unwrap_or(bytes);
        for (word, chunk) in words.iter_mut().zip(bytes.chunks(WORD))
        {
            *word = u64::from_le_bytes(padded(chunk));
        }
        let words = words.get(..bytes.len().div_ceil(WORD)).unwrap_or_default();
        Self {
            bytes,
            words,
            message: message(
                words.first().copied().unwrap_or(0),
                caps_in(words),
                words.get(META_WORDS..).unwrap_or_default(),
            ),
        }
    }

    /// The input's bytes.
    fn bytes(&self) -> &'a [u8]
    {
        self.bytes
    }

    /// The bytes of the input's data words.
    fn body(&self) -> &'a [u8]
    {
        self.bytes.get(META_WORDS * WORD..).unwrap_or_default()
    }

    /// The message the meta words and the data words make.
    fn message(&self) -> &IpcMessage
    {
        &self.message
    }

    /// The message's label.
    fn label(&self) -> u64
    {
        self.message.label
    }

    /// The shape word: the count of the message's capabilities, and the
    /// indices and offsets the checks read it at.
    fn shape(&self) -> u64
    {
        self.words.get(1).copied().unwrap_or(0)
    }

    /// Byte `i` of the shape word.
    fn shape_byte(&self, i: usize) -> u8
    {
        byte(self.shape(), i)
    }

    /// Bytes `i` and `i + 1` of the shape word, little-endian.
    fn shape_pair(&self, i: usize) -> u16
    {
        u16::from_le_bytes([self.shape_byte(i), self.shape_byte(i.saturating_add(1))])
    }

    /// The count of capabilities the shape word names.
    fn cap_count(&self) -> usize
    {
        cap_count_in(self.shape())
    }

    /// The message's capabilities.
    fn caps(&self) -> &'a [u64]
    {
        caps_in(self.words)
    }

    /// The message's data words.
    fn data(&self) -> &'a [u64]
    {
        self.words.get(META_WORDS..).unwrap_or_default()
    }

    /// Data word `i`, or 0 past their count.
    fn datum(&self, i: usize) -> u64
    {
        self.data().get(i).copied().unwrap_or(0)
    }

    /// The badge the gates' checks read the message on: its first data word,
    /// or, for a message with none, the last word before its data words, so a
    /// row that asks a right and admits no data word is reached too.
    fn badge(&self) -> u64
    {
        self.data()
            .first()
            .or_else(|| self.words.get(META_WORDS - 1))
            .copied()
            .unwrap_or(0)
    }

    /// [`request_gate_holds`] of `table` on the message, badged
    /// [`Input::badge`], with the further rights the shape's bytes 6 and 7
    /// name.
    fn gate_holds<Op: Copy + PartialEq>(&self, table: &Table<Op, BadgeLayout>)
    {
        request_gate_holds(table, &self.message, self.badge(), self.shape_pair(6));
    }
}

/// The count of capabilities a message's shape word `shape` names.
fn cap_count_in(shape: u64) -> usize
{
    usize::from(byte(shape, 0)) % (MSG_CAP_SLOTS_MAX + 1)
}

/// The capabilities of the message an input's `words` make.
fn caps_in(words: &[u64]) -> &[u64]
{
    let caps = words.get(2..).unwrap_or_default();
    let count = cap_count_in(words.get(1).copied().unwrap_or(0));
    caps.get(..count).unwrap_or(caps)
}

/// Check the parsers' contract on `input`, read to [`MAX_INPUT`] bytes as
/// [`Input`] says: each protocol's checks, and those of what they share.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn ipc_holds(input: &[u8])
{
    let mut words = [0; MAX_WORDS];
    let input = Input::read(input, &mut words);
    shared_holds(&input);
    acpid::holds(&input);
    blk::holds(&input);
    blockd::holds(&input);
    bootstrap::holds(&input);
    crashd::holds(&input);
    devmgr::holds(&input);
    drivers::holds(&input);
    fs::holds(&input);
    init_log::holds(&input);
    iommu::holds(&input);
    log::holds(&input);
    memmgr::holds(&input);
    procmgr::holds(&input);
    pwrmgr::holds(&input);
    sessiond::holds(&input);
    snapshot::holds(&input);
    svcmgr::holds(&input);
    swapd::holds(&input);
    timed::holds(&input);
    vfsd::holds(&input);
    viewd::holds(&input);
}

/// The checks of what the protocols share: a request's name block, the badge
/// layout on each data word, its top byte, next two bytes and whole value as a
/// kind code, a rights value and an identity to encode as a badge, and, cut to
/// the kind and rights fields, as the badge over the word's identity bits, two
/// rights sets of the shape's bytes 2 to 5, and the reply gate on a reply that
/// carries no capability and on each shape a block driver's replies have.
fn shared_holds(input: &Input<'_>)
{
    name_block_holds(
        input.message(),
        usize::from(input.shape_byte(6)),
        usize::from(input.shape_byte(7)) * 2,
    );
    for &word in input.data()
    {
        badge_holds(word);
        badge_round_trip_holds(
            byte(word, 7),
            u16::from_le_bytes([byte(word, 5), byte(word, 6)]),
            word,
        );
        badge_identity_bits_hold(
            byte(word, 7) & 0xF,
            u16::from_le_bytes([byte(word, 5), byte(word, 6)]) & 0xFFF,
            word,
        );
    }
    rights_intersect_holds(input.shape_pair(2), input.shape_pair(4));
    let (msg, refusals) = (input.message(), &iommu_errors::REFUSALS);
    capless_reply_holds(msg);
    reply_is_taken_whole::<1, 0>(msg, refusals);
    items_are_taken_whole::<2>(msg, refusals);
    let refusals = &blk_labels::REFUSALS;
    reply_is_taken_whole::<0, 0>(msg, refusals);
    reply_is_taken_whole::<0, 1>(msg, refusals);
    reply_is_taken_whole::<0, 2>(msg, refusals);
    reply_is_taken_whole::<2, 0>(msg, refusals);
    let refusals = &[fs_errors::LIMIT, fs_errors::OUT_OF_MEMORY];
    reply_is_taken_whole::<1, 1>(msg, refusals);
    reply_is_taken_whole::<3, 1>(msg, refusals);
}

/// Up to eight bytes of `chunk`, zero-padded to eight.
fn padded(chunk: &[u8]) -> [u8; WORD]
{
    let mut le = [0u8; WORD];
    le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
    le
}

/// Byte `i` of `word`, little-endian.
fn byte(word: u64, i: usize) -> u8
{
    word.to_le_bytes().get(i).copied().unwrap_or(0)
}

/// A received message: `label`, `data` (to [`MSG_DATA_WORDS_MAX`] words) and
/// `caps` (to [`MSG_CAP_SLOTS_MAX`]).
pub(crate) fn message(label: u64, caps: &[u64], data: &[u64]) -> IpcMessage
{
    let data = data.get(..MSG_DATA_WORDS_MAX).unwrap_or(data);
    let caps = caps.get(..MSG_CAP_SLOTS_MAX).unwrap_or(caps);
    caps.iter()
        .fold(IpcMessage::builder(label).words(0, data), |b, &cap| {
            b.cap(cap)
        })
        .build()
}

/// A message of any label, up to `N` data words of any value and up to
/// [`MSG_CAP_SLOTS_MAX`] capabilities, for the proofs of the decoders of
/// received messages.
#[cfg(kani)]
pub(crate) fn any_message<const N: usize>() -> IpcMessage
{
    let data: [u64; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let caps: [u64; MSG_CAP_SLOTS_MAX] = kani::any();
    let count: usize = kani::any();
    kani::assume(count <= MSG_CAP_SLOTS_MAX);
    message(kani::any(), &caps[..count], &data[..len])
}

/// Any name of 1 to `N` bytes of any value, for the proofs of the app
/// blocks' encoders: `N` past a word reaches a block of two words.
#[cfg(kani)]
pub(crate) fn any_name<const N: usize>(bytes: &[u8; N]) -> &[u8]
{
    let len: usize = kani::any();
    kani::assume(len >= 1 && len <= N);
    &bytes[..len]
}

/// Data word `i` of `msg`, or 0 past its count (`IpcMessage::word`'s
/// contract).
fn word_of(msg: &IpcMessage, i: usize) -> u64
{
    msg.words().get(i).copied().unwrap_or(0)
}

/// The little-endian value of the `width` bytes (at most 8) at `at`, if they
/// are all in `bytes`.
fn le(bytes: &[u8], at: usize, width: usize) -> Option<u64>
{
    let raw = bytes.get(at..)?.get(..width.min(WORD))?;
    Some(u64::from_le_bytes(padded(raw)))
}

/// The little-endian word at byte `at`, if it is all in `bytes`.
fn le64(bytes: &[u8], at: usize) -> Option<u64>
{
    le(bytes, at, WORD)
}

/// Whether `a` and `b` hold the same bytes, compared a word at a time, so a
/// bounded proof unwinds a loop of a word's 8 bytes rather than one of the
/// whole length.
fn same_bytes(a: &[u8], b: &[u8]) -> bool
{
    a.len() == b.len()
        && a.chunks(WORD)
            .zip(b.chunks(WORD))
            .all(|(x, y)| padded(x) == padded(y))
}

/// Whether `a` and `b` are the same bytes of one buffer: the same start and
/// length.
fn same(a: &[u8], b: &[u8]) -> bool
{
    core::ptr::eq(a, b)
}

/// The name of the block at word `at` of `req`: the length in word `at`,
/// which must be delivered, from 1 to `max`, and as many bytes from word
/// `at + 1`, which the delivered words must cover; and else `None`.
fn block_at(req: &IpcMessage, at: usize, max: usize) -> Option<&[u8]>
{
    if at >= req.words().len()
    {
        return None;
    }
    let start = at.saturating_add(1).saturating_mul(WORD);
    usize::try_from(word_of(req, at))
        .ok()
        .filter(|&len| len != 0 && len <= max)
        .and_then(|len| {
            req.data_bytes()
                .get(start..)
                .and_then(|rest| rest.get(..len))
        })
}

/// [`name_block`] reads the name of the block at word `at` of `req` as
/// [`block_at`] states it.
pub(crate) fn name_block_holds(req: &IpcMessage, at: usize, max: usize)
{
    let expected = block_at(req, at, max);
    let got = name_block(req, at, max);
    assert_eq!(
        got.map(<[u8]>::len),
        expected.map(<[u8]>::len),
        "a name block's length was misread"
    );
    if let (Some(got), Some(expected)) = (got, expected)
    {
        assert!(
            core::ptr::eq(got, expected),
            "a name block's bytes were misplaced"
        );
    }
}

/// The request gate ([`crate::gate`], docs/ipc-design.md § Admission) decides
/// `msg`, badged `badge`, on `table` as the table's rows say, by its own
/// reading of the badge's bits: refused for the first check that fails, with
/// every capability deleted and the refusal's reply, or admitted by the first
/// row of its label and kind with the request's fields; and a badge of the
/// same kind and identity holding the rights `more` too is admitted as the
/// one without them.
pub(crate) fn request_gate_holds<Op>(
    table: &Table<Op, BadgeLayout>,
    msg: &IpcMessage,
    badge: u64,
    more: u16,
) where
    Op: Copy + PartialEq,
{
    let msg = IpcMessage { badge, ..*msg };
    let kind = badge >> 60;
    let rights = (badge >> 48) & 0xFFF;
    let expected = expected_admission(table.rows(), &msg, kind, rights);
    let mut deleted = [0u64; MSG_CAP_SLOTS_MAX];
    let mut count = 0usize;
    let decided = gate::gate_with(table, &msg, |cap| {
        if let Some(slot) = deleted.get_mut(count)
        {
            *slot = cap;
        }
        count = count.saturating_add(1);
    });
    assert!(
        decided.is_ok() == expected.is_ok(),
        "the gate's decision was not its table's"
    );
    match (decided, expected)
    {
        (Ok(admitted), Ok(op)) =>
        {
            assert!(
                admitted.op() == op && count == 0,
                "a request was admitted by another row, or its capabilities deleted"
            );
            assert!(
                admitted.label() == msg.label
                    && admitted.identity() == badge & BADGE_IDENTITY
                    && u64::from(admitted.kind().code()) == kind
                    && u64::from(admitted.rights().raw()) == rights
                    && admitted.words() == msg.words()
                    && admitted.caps() == msg.caps(),
                "an admitted request's fields were not the message's"
            );
        }
        (Err(refused), Err(refusal)) =>
        {
            assert!(
                refused.refusal() == refusal,
                "a request was refused for another check than the first that fails"
            );
            assert!(
                deleted.get(..count) == Some(msg.caps()),
                "a refused request's capabilities were not each deleted"
            );
            let reply = refused.reply();
            let reply_holds = if msg.label == FAULT_LABEL
            {
                reply.label == FAULT_REPLY_KILL && reply.word_count() == 0
            }
            else
            {
                reply.label == REQUEST_REFUSED && reply.words() == [refusal.code()]
            };
            assert!(
                reply_holds && reply.caps().is_empty(),
                "a refusal's reply was not the refusal's"
            );
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) =>
        {}
    }
    if let Ok(op) = expected
    {
        let wider = badge | (u64::from(more & 0xFFF) << 48);
        assert!(
            expected_admission(table.rows(), &msg, kind, (wider >> 48) & 0xFFF) == Ok(op)
                && table
                    .admit(msg.label, wider, msg.word_count(), msg.caps().len())
                    .map(|admission| admission.op)
                    == Ok(op),
            "adding a right refused a request"
        );
    }
}

/// The decision docs/ipc-design.md § Admission orders over `rows` for `msg`
/// from a badge of kind code `kind` and rights bits `rights`.
///
/// The rows are searched in one plain loop that visits each once: the same
/// search written with `filter` and `find` is unwound by Kani once for
/// each row it filters, which puts procmgr's handle-table proof past the
/// time limit of docs/testing.md § Bounded verification.
fn expected_admission<Op: Copy>(
    rows: &[Row<Op>],
    msg: &IpcMessage,
    kind: u64,
    rights: u64,
) -> Result<Op, Refusal>
{
    let mut labelled = false;
    let mut first = None;
    for row in rows
    {
        if msg.label & row.mask == row.opcode
        {
            labelled = true;
            if first.is_none() && u64::from(row.kind.code()) == kind
            {
                first = Some(row);
            }
        }
    }
    let row = match first
    {
        Some(row) => row,
        None if labelled => return Err(Refusal::WrongKind),
        None => return Err(Refusal::UnknownLabel),
    };
    let met = match row.rights
    {
        Need::Every(needed) => rights & u64::from(needed.raw()) == u64::from(needed.raw()),
        Need::Any(needed) => rights & u64::from(needed.raw()) != 0,
        Need::Nothing => true,
    };
    let within = |count: usize, bounds: gate::Count| {
        usize::from(bounds.least()) <= count && count <= usize::from(bounds.most())
    };
    if !met
    {
        Err(Refusal::MissingRight)
    }
    else if !within(msg.word_count(), row.words)
    {
        Err(Refusal::WordCount)
    }
    else if !within(msg.caps().len(), row.caps)
    {
        Err(Refusal::CapCount)
    }
    else
    {
        Ok(row.op)
    }
}

/// [`Rights::intersects`] holds exactly when two sets share a right, either
/// way round, and a set that holds every right of a non-empty set shares one
/// with it.
pub(crate) fn rights_intersect_holds(a: u16, b: u16)
{
    let (Some(left), Some(right)) = (Rights::from_raw(a & 0xFFF), Rights::from_raw(b & 0xFFF))
    else
    {
        return;
    };
    assert!(
        left.intersects(right) == (a & b & 0xFFF != 0)
            && left.intersects(right) == right.intersects(left),
        "two rights sets were misjudged as sharing a right"
    );
    assert!(
        !left.contains(right) || right == Rights::NONE || left.intersects(right),
        "a set holding a non-empty set's rights shared none with it"
    );
}

/// Whether `a` and `b` are the same words, compared one at a time, so a
/// bounded proof unwinds a loop of their length rather than a byte
/// comparison of the whole.
fn same_words(a: &[u64], b: &[u64]) -> bool
{
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y)
}

/// Whether `words` are the [`NAME_WORDS`] words a name zero-padded to
/// [`NAME_MAX`] bytes packs to, little-endian, compared a word at a time.
fn packs_name(words: &[u64], name: &[u8; NAME_MAX]) -> bool
{
    words.len() == NAME_WORDS
        && name
            .chunks(WORD)
            .zip(words)
            .all(|(chunk, &word)| word == u64::from_le_bytes(padded(chunk)))
}

/// [`reply::take`] takes `msg`, for a request whose success reply carries
/// `WORDS` data words and `CAPS` capabilities and which is refused with the
/// codes `refusals`, exactly when it is a success of those counts, with every
/// word and capability as delivered; any other reply carries no result
/// ([`carries_no_result`]).
pub(crate) fn reply_is_taken_whole<const WORDS: usize, const CAPS: usize>(
    msg: &IpcMessage,
    refusals: &[u64],
)
{
    let mut deleted = Deleted::default();
    let got = reply::take_with::<WORDS, CAPS>(msg, refusals, |cap| deleted.note(cap));
    let shaped = msg.label == 0 && msg.word_count() == WORDS && msg.caps().len() == CAPS;
    match got
    {
        Ok((words, caps)) => assert!(
            shaped
                && deleted.count == 0
                && same_words(&words, msg.words())
                && same_words(&caps, msg.caps()),
            "a reply was taken that has another shape, or not as delivered"
        ),
        Err(fault) =>
        {
            assert!(!shaped, "a reply of the stated shape was not taken");
            carries_no_result(msg, refusals, fault, &deleted);
        }
    }
}

/// [`reply::take_items`] takes `msg`, for a request whose success reply
/// carries a count and that many items of `ITEM` words and which is refused
/// with the codes `refusals`, exactly when it is a success of one count word,
/// that many whole items and no capability, with every item as delivered; any
/// other reply carries no result ([`carries_no_result`]).
pub(crate) fn items_are_taken_whole<const ITEM: usize>(msg: &IpcMessage, refusals: &[u64])
{
    let mut deleted = Deleted::default();
    let got = reply::take_items_with::<ITEM>(msg, refusals, |cap| deleted.note(cap));
    let words = msg.words();
    let shaped = msg.label == 0
        && msg.caps().is_empty()
        && words.first().is_some_and(|&count| {
            count
                .checked_mul(ITEM as u64)
                .and_then(|n| n.checked_add(1))
                == Some(words.len() as u64)
        });
    match got
    {
        Ok(items) => assert!(
            shaped
                && deleted.count == 0
                && same_words(items.as_flattened(), words.get(1..).unwrap_or_default()),
            "a reply was taken that has another count of items, or not as delivered"
        ),
        Err(fault) =>
        {
            assert!(!shaped, "a reply of the items it counts was not taken");
            carries_no_result(msg, refusals, fault, &deleted);
        }
    }
}

/// [`reply::capless`] passes `msg` as delivered exactly when it carries no
/// capability; any other is malformed, each of its capabilities deleted
/// ([`carries_no_result`]).
pub(crate) fn capless_reply_holds(msg: &IpcMessage)
{
    let mut deleted = Deleted::default();
    match reply::capless_with(msg, |cap| deleted.note(cap))
    {
        Ok(read) => assert!(
            core::ptr::eq(read, msg) && msg.caps().is_empty() && deleted.count == 0,
            "a reply that carries a capability was read as one that carries none"
        ),
        Err(fault) =>
        {
            assert!(
                !msg.caps().is_empty(),
                "a reply that carries no capability was refused for one"
            );
            carries_no_result(msg, &[], fault, &deleted);
        }
    }
}

/// The capabilities a decoder deleted, in order: the first
/// [`MSG_CAP_SLOTS_MAX`], and how many.
#[derive(Default)]
struct Deleted
{
    caps: [u64; MSG_CAP_SLOTS_MAX],
    count: usize,
}

impl Deleted
{
    /// Note that `cap` was deleted.
    fn note(&mut self, cap: u64)
    {
        if let Some(slot) = self.caps.get_mut(self.count)
        {
            *slot = cap;
        }
        self.count = self.count.saturating_add(1);
    }

    /// Whether exactly `caps` were deleted, once each, in order.
    fn are(&self, caps: &[u64]) -> bool
    {
        self.caps
            .get(..self.count)
            .is_some_and(|deleted| same_words(deleted, caps))
    }
}

/// The reply gate read `msg`, which it took no result from, as refused
/// exactly when it carries no capability, its label is a nonzero one of
/// `refusals`, and it carries no data word, or, for the request gate's
/// refusal, one that is a reason from 1 to 5; and deleted each capability it
/// delivered once, in order.
fn carries_no_result(msg: &IpcMessage, refusals: &[u64], fault: Fault, deleted: &Deleted)
{
    let shaped = if msg.label == REQUEST_REFUSED
    {
        msg.word_count() == 1 && (1..=5).contains(&word_of(msg, 0))
    }
    else
    {
        msg.word_count() == 0
    };
    let expected =
        if shaped && msg.caps().is_empty() && msg.label != 0 && refusals.contains(&msg.label)
        {
            Fault::Refused(msg.label)
        }
        else
        {
            Fault::Malformed
        };
    assert!(
        fault == expected,
        "a reply was refused for another reason than its own"
    );
    assert!(
        deleted.are(msg.caps()),
        "a reply that carries no result kept a capability"
    );
}

/// The width of the identity field, by the layout's own statement
/// (docs/capability-model.md § Kind and rights pattern): bits 0 to 47.
const BADGE_IDENTITY: u64 = (1 << 48) - 1;

/// [`Badge::from_raw`] reads any word as a kind in bits 60 to 63, rights in
/// bits 48 to 59 and an identity in bits 0 to 47, each within its width, and
/// the three fields encode back to the word.
pub(crate) fn badge_holds(raw: u64)
{
    let badge = Badge::from_raw(raw);
    let (kind, rights, identity) = (badge.kind(), badge.rights(), badge.identity());
    assert!(
        kind.code() < 16 && rights.raw() < 1 << 12 && identity <= BADGE_IDENTITY,
        "a badge's field was read past its width"
    );
    assert!(
        u64::from(kind.code()) == raw >> 60
            && u64::from(rights.raw()) == (raw >> 48) & 0xFFF
            && identity == raw & BADGE_IDENTITY,
        "a badge's field was read off its bits"
    );
    assert!(
        Badge::new(kind, rights, identity).map(Badge::raw) == Some(raw),
        "a badge's fields did not encode back to it"
    );
}

/// [`Kind::from_code`] takes exactly the codes below 16, [`Rights::from_raw`]
/// exactly the values below 2^12, and [`Badge::new`] exactly the identities
/// of 48 bits; a badge built of fields it takes holds each at its bits and
/// decodes to them.
pub(crate) fn badge_round_trip_holds(code: u8, raw_rights: u16, identity: u64)
{
    let kind = Kind::from_code(code);
    let rights = Rights::from_raw(raw_rights);
    assert!(
        kind.is_some() == (code < 16) && rights.is_some() == (raw_rights < 1 << 12),
        "a kind code or a rights value was misjudged"
    );
    let (Some(kind), Some(rights)) = (kind, rights)
    else
    {
        return;
    };
    match Badge::new(kind, rights, identity)
    {
        None => assert!(identity > BADGE_IDENTITY, "a 48-bit identity was refused"),
        Some(badge) =>
        {
            assert!(
                identity <= BADGE_IDENTITY
                    && badge.raw()
                        == (u64::from(code) << 60) | (u64::from(raw_rights) << 48) | identity,
                "a badge was encoded off its fields' bits"
            );
            assert!(
                badge.kind() == kind && badge.rights() == rights && badge.identity() == identity,
                "a badge did not decode to the fields it was built of"
            );
        }
    }
}

/// [`Badge::with_identity_bits`] over any word is the badge [`Badge::new`]
/// builds over the word's low 48 bits, with the same kind and rights.
pub(crate) fn badge_identity_bits_hold(code: u8, raw_rights: u16, word: u64)
{
    let (Some(kind), Some(rights)) = (Kind::from_code(code), Rights::from_raw(raw_rights))
    else
    {
        return;
    };
    assert!(
        Some(Badge::with_identity_bits(kind, rights, word))
            == Badge::new(kind, rights, word & BADGE_IDENTITY),
        "a word's bits past the identity field reached the badge"
    );
}

#[cfg(test)]
mod seeds
{
    //! The checked-in inputs of the fuzz target `ipc`, as the tests of each
    //! protocol's module read them.

    extern crate std;

    use std::string::String;
    use std::vec::Vec;

    use super::{Input, MAX_WORDS};
    use crate::IpcMessage;
    use crate::gate::{Layout, Table, gate_with};

    /// The checked-in inputs of the fuzz target `ipc` of the `kinds` given
    /// (`seeds`, `regressions`).
    pub(super) fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    /// Each seed as the fuzz target reads it: its message and its data words.
    pub(super) fn seed_messages() -> Vec<(IpcMessage, Vec<u64>)>
    {
        fuzz_inputs(&["seeds"])
            .iter()
            .map(|bytes| {
                let mut words = [0; MAX_WORDS];
                let input = Input::read(bytes, &mut words);
                (*input.message(), input.data().to_vec())
            })
            .collect()
    }

    /// The seeds of the fuzz target `ipc`, each with its file name.
    pub(super) fn named_seeds() -> Vec<(String, Vec<u8>)>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc/seeds");
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read(&path).unwrap())
            })
            .collect()
    }

    /// The message the fuzz target reads `input` as ([`Input`]).
    pub(super) fn input_message(input: &[u8]) -> IpcMessage
    {
        *Input::read(input, &mut [0; MAX_WORDS]).message()
    }

    /// Each seed's message on the badge the gate's checks read it on
    /// ([`Input::badge`]).
    pub(super) fn badged_seeds() -> Vec<IpcMessage>
    {
        named_seeds()
            .iter()
            .map(|(_, bytes)| {
                let mut words = [0; MAX_WORDS];
                let input = Input::read(bytes, &mut words);
                IpcMessage {
                    badge: input.badge(),
                    ..*input.message()
                }
            })
            .collect()
    }

    /// Whether `table` admits a seed, so the search starts past its
    /// refusals.
    pub(super) fn reach<Op: Copy, L: Layout>(table: &Table<Op, L>) -> bool
    {
        badged_seeds()
            .iter()
            .any(|msg| gate_with(table, msg, |_| {}).is_ok())
    }
}

#[cfg(test)]
mod tests
{
    use super::ipc_holds;
    use super::seeds::{fuzz_inputs, seed_messages};
    use crate::reply::{Fault, take_items_with, take_with};

    // Defect caught: a decoder change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/ipc/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in input under fuzz/ipc");
        for bytes in &inputs
        {
            ipc_holds(bytes);
        }
    }

    // Defect caught: no seed that a shape of an IOMMU driver's reply takes, one
    // that carries faults included, so the search starts from none.
    #[test]
    fn the_seeds_reach_each_iommu_reply()
    {
        let refusals = &crate::iommu_errors::REFUSALS;
        let seeds = seed_messages();
        let any =
            |taken: &dyn Fn(&crate::IpcMessage) -> bool| seeds.iter().any(|(msg, _)| taken(msg));
        assert!(any(&|m| take_with::<1, 0>(m, refusals, |_| {}).is_ok()));
        assert!(any(&|m| take_with::<2, 0>(m, refusals, |_| {}).is_ok()));
        assert!(any(
            &|m| take_items_with::<2>(m, refusals, |_| {}).is_ok_and(|items| !items.is_empty())
        ));
    }

    // Defect caught: no seed that a shape of a block driver's reply takes, or
    // that its refusals name, so the search starts from malformed replies only.
    #[test]
    fn the_seeds_reach_each_block_reply()
    {
        let refusals = &crate::blk_labels::REFUSALS;
        let seeds = seed_messages();
        let any =
            |taken: &dyn Fn(&crate::IpcMessage) -> bool| seeds.iter().any(|(msg, _)| taken(msg));
        assert!(any(&|m| take_with::<2, 0>(m, refusals, |_| {}).is_ok()));
        assert!(any(&|m| take_with::<0, 1>(m, refusals, |_| {}).is_ok()));
        assert!(any(&|m| take_with::<0, 2>(m, refusals, |_| {}).is_ok()));
        assert!(any(&|m| matches!(
            take_with::<0, 0>(m, refusals, |_| {}),
            Err(Fault::Refused(_))
        )));
    }
}
