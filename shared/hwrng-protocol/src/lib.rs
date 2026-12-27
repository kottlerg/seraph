// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/hwrng-protocol/src/lib.rs

//! The `hwrng` device class protocol.
//!
//! A hardware-RNG driver declares the `hwrng` class and serves this protocol
//! on its service endpoint; a consumer reaches each driver of the class
//! through `devmgr_labels::QUERY_DEVICE` on its `devmgr.class.hwrng` class
//! SEND, which devmgr answers with a SEND badged with the rights the class file
//! grants (docs/driver-binding.md § Device Classes). The protocol is one label,
//! [`READ`]: the consumer asks for up to `n` bytes, and the driver answers
//! with at most `n` bytes the device produced, never more than
//! [`MAX_READ_BYTES`], the bytes one reply's data words carry beside the count.
//! A driver's request gate admits a request by [`TABLE`] and refuses any other
//! with `ipc::gate::REQUEST_REFUSED`, deleting its capabilities.
//!
//! The protocol says nothing of the quality of the bytes. A consumer mixes
//! them into a pool that credits them with no entropy, as the kernel's
//! contribution path does (`core/kernel/docs/entropy.md`).

#![cfg_attr(not(test), no_std)]

use ipc::IpcMessage;
use ipc::badge::{Kind, KindRights, Rights, kinds_hold};
use ipc::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use ipc::reply::{self, Fault};
use syscall_abi::MSG_DATA_WORDS_MAX;

#[cfg(any(test, kani, fuzzing))]
pub mod property;

/// Read random bytes from the device.
///
/// Request: `data[0]` is `n`, the most bytes the caller takes, its one data
/// word, which [`requested_len`] reads; no capability. The caller's badge must
/// carry [`READ_AUTHORITY`].
///
/// Reply [`errors::SUCCESS`]: `data[0]` is the byte count `k`, at most
/// `min(n, MAX_READ_BYTES)`, and the `k` bytes follow from `data[1]`, packed
/// little-endian, as [`encode_reply`] writes them and [`read_reply`]
/// reads them. `k` is 0 for `n` = 0, and may be below `n` when the device
/// produced fewer bytes. Reply [`errors::NOT_READY`], with no data, when the
/// device produced no bytes within the driver's wait bound; the caller asks
/// again later. No reply carries a capability.
pub const READ: u64 = 1;

/// Right of a client badge on a driver of the class, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern), gating [`READ`]:
/// devmgr mints it on the SEND a `QUERY_DEVICE` through the `hwrng` class
/// SEND returns, as the class file grants.
pub const READ_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on a driver of the class may carry:
/// [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = READ_AUTHORITY;

// The class's endpoint defines the client kind alone, with its rights.
const _: () = assert!(kinds_hold(&[KindRights {
    kind: Kind::CLIENT,
    rights: CLIENT_RIGHTS,
}]));

/// The operations of the class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`READ`].
    Read,
}

/// The endpoint's gate row.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::Read,
    opcode: READ,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Every(READ_AUTHORITY),
    words: Count::exactly(1),
    caps: Count::exactly(0),
}];

/// The table a driver of the class checks every request on its service
/// endpoint against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a driver of the class serves on its service endpoint.
pub const LABELS: [u64; 1] = [READ];

const _: () = assert!(
    TABLE.serves_labels(&LABELS),
    "an hwrng label has no row, or a row no label"
);

/// Most bytes one [`READ`] reply carries: every data word of a message but
/// the count word, eight bytes each.
pub const MAX_READ_BYTES: usize = (MSG_DATA_WORDS_MAX - 1) * 8;

/// Error replies of a driver of the class, in the reply label.
pub mod errors
{
    /// The request was served.
    pub const SUCCESS: u64 = 0;
    /// The device produced no bytes within the driver's wait bound.
    pub const NOT_READY: u64 = 3;
}

/// The byte count `admitted`, an [`Op::Read`], asks for: its data word, capped
/// at [`MAX_READ_BYTES`].
#[must_use]
pub fn requested_len(admitted: &Admitted<'_, Op>) -> usize
{
    capped_len(admitted.word(0))
}

/// The byte count a [`READ`] request's data word `asked` asks for.
/// [`requested_len`] reads a request with it.
fn capped_len(asked: u64) -> usize
{
    usize::try_from(asked)
        .unwrap_or(usize::MAX)
        .min(MAX_READ_BYTES)
}

/// The data words of a [`READ`] reply carrying `bytes`: the count in word 0,
/// the bytes packed little-endian from word 1, the last word zero-padded.
/// Returns the number of words written into `words`, or `None` when `bytes`
/// is longer than [`MAX_READ_BYTES`].
#[must_use]
pub fn encode_reply(bytes: &[u8], words: &mut [u64; MSG_DATA_WORDS_MAX]) -> Option<usize>
{
    if bytes.len() > MAX_READ_BYTES
    {
        return None;
    }
    let (count, payload) = words.split_first_mut()?;
    *count = bytes.len() as u64;
    let mut used = 1usize;
    for (word, chunk) in payload.iter_mut().zip(bytes.chunks(8))
    {
        *word = pack_word(chunk);
        // At most MSG_DATA_WORDS_MAX iterations: no saturation.
        used = used.saturating_add(1);
    }
    Some(used)
}

/// The word that carries `chunk`, at most 8 bytes of a reply: the chunk's
/// bytes in little-endian order, zero-padded past its end. [`encode_reply`]
/// packs each word of a reply with it.
fn pack_word(chunk: &[u8]) -> u64
{
    let mut le = [0u8; 8];
    for (dst, &src) in le.iter_mut().zip(chunk)
    {
        *dst = src;
    }
    u64::from_le_bytes(le)
}

/// The bytes of the [`READ`] reply `reply`, copied into the front of `out`,
/// whose length is the most the caller asked for. Returns the byte count.
///
/// # Errors
///
/// [`Fault::Refused`] with [`errors::NOT_READY`] for that label with no data
/// word and no capability, and [`Fault::Malformed`] for any other reply that
/// is not a [`errors::SUCCESS`] whose words [`decode_reply`] reads. Every
/// capability the reply delivered, which no reply of the protocol carries, is
/// deleted first.
pub fn read_reply(reply: &IpcMessage, out: &mut [u8]) -> Result<usize, Fault>
{
    read_reply_with(reply, out, reply::delete)
}

/// [`read_reply`], deleting each capability with `delete`: for the host tests
/// and the property, which have no `CSpace`.
fn read_reply_with(
    reply: &IpcMessage,
    out: &mut [u8],
    delete: impl FnMut(u64),
) -> Result<usize, Fault>
{
    let reply = reply::capless_with(reply, delete)?;
    match reply.label
    {
        errors::SUCCESS => decode_reply(reply.words(), out).ok_or(Fault::Malformed),
        errors::NOT_READY if reply.word_count() == 0 => Err(Fault::Refused(errors::NOT_READY)),
        _ => Err(Fault::Malformed),
    }
}

/// The bytes of a [`READ`] reply's data words, copied into the front of
/// `out`, whose length is the most the caller asked for. Returns the byte
/// count, or `None` when the reply carries no count word, counts more bytes
/// than `out` holds or than [`MAX_READ_BYTES`], or delivers too few words to
/// hold the bytes it counts. The words are another process's, so each of
/// these is checked rather than trusted.
#[must_use]
pub fn decode_reply(words: &[u64], out: &mut [u8]) -> Option<usize>
{
    let (&count, payload) = words.split_first()?;
    let count = reply_count(count, payload.len(), out.len())?;
    let dst = out.get_mut(..count)?;
    for (chunk, &word) in dst.chunks_mut(8).zip(payload)
    {
        unpack_word(word, chunk);
    }
    Some(count)
}

/// The byte count a reply's count word `count` names, when the reply can
/// carry it: at most `out_len`, the length of the caller's buffer, at most
/// [`MAX_READ_BYTES`], and at most the bytes `words` words after the count
/// hold. `None` otherwise. [`decode_reply`] checks a reply with it before
/// it unpacks any word.
fn reply_count(count: u64, words: usize, out_len: usize) -> Option<usize>
{
    let count = usize::try_from(count).ok()?;
    (count <= out_len && count <= MAX_READ_BYTES && words >= count.div_ceil(8)).then_some(count)
}

/// Unpack `word` into `chunk`, at most 8 bytes of a reply: the word's bytes
/// in little-endian order, as many as the chunk holds. [`decode_reply`]
/// unpacks each word of a reply with it.
fn unpack_word(word: u64, chunk: &mut [u8])
{
    for (byte, src) in chunk.iter_mut().zip(word.to_le_bytes())
    {
        *byte = src;
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn reply_round_trips_a_partial_last_word()
    {
        let bytes: [u8; 13] = core::array::from_fn(|i| u8::try_from(i * 19 + 1).unwrap());
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        let used = encode_reply(&bytes, &mut words).unwrap();
        assert_eq!(used, 3);
        let mut out = [0u8; 16];
        assert_eq!(decode_reply(&words[..used], &mut out), Some(13));
        assert_eq!(&out[..13], &bytes);
        assert_eq!(&out[13..], &[0, 0, 0]);
    }

    #[test]
    fn reply_round_trips_the_largest_read()
    {
        let bytes: [u8; MAX_READ_BYTES] = core::array::from_fn(|i| u8::try_from(i % 251).unwrap());
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        assert_eq!(encode_reply(&bytes, &mut words), Some(MSG_DATA_WORDS_MAX));
        let mut out = [0u8; MAX_READ_BYTES];
        assert_eq!(decode_reply(&words, &mut out), Some(MAX_READ_BYTES));
        assert_eq!(out, bytes);
    }

    #[test]
    fn empty_reply_is_the_count_word_alone()
    {
        let mut words = [7u64; MSG_DATA_WORDS_MAX];
        assert_eq!(encode_reply(&[], &mut words), Some(1));
        assert_eq!(words[0], 0);
        assert_eq!(decode_reply(&words[..1], &mut []), Some(0));
    }

    #[test]
    fn encode_refuses_more_than_one_reply_carries()
    {
        let bytes = [0u8; MAX_READ_BYTES + 1];
        assert_eq!(encode_reply(&bytes, &mut [0; MSG_DATA_WORDS_MAX]), None);
    }

    #[test]
    fn decode_refuses_a_count_past_the_callers_buffer()
    {
        // A driver answering more than was asked must not overrun the caller.
        let words = [9u64, 0, 0];
        assert_eq!(decode_reply(&words, &mut [0u8; 8]), None);
    }

    #[test]
    fn decode_refuses_a_count_past_the_words_delivered()
    {
        let words = [9u64, 0];
        assert_eq!(decode_reply(&words, &mut [0u8; 16]), None);
    }

    #[test]
    fn decode_refuses_a_count_past_the_protocol_bound()
    {
        let words = [MAX_READ_BYTES as u64 + 1; MSG_DATA_WORDS_MAX];
        assert_eq!(decode_reply(&words, &mut [0u8; 1024]), None);
    }

    #[test]
    fn decode_refuses_a_reply_without_a_count_word()
    {
        assert_eq!(decode_reply(&[], &mut [0u8; 8]), None);
    }

    // Defect caught: a capability a driver sends on its reply left in the
    // consumer's CSpace, or the rest of such a reply read as an answer.
    #[test]
    fn a_reply_with_a_capability_is_malformed_and_its_capabilities_are_deleted()
    {
        for label in [errors::SUCCESS, errors::NOT_READY, 9]
        {
            let reply = IpcMessage::builder(label)
                .words(0, &[8, 0x0807_0605_0403_0201])
                .cap(41)
                .cap(42)
                .build();
            let mut deleted = Vec::new();
            let mut out = [0u8; 8];
            let read = read_reply_with(&reply, &mut out, |cap| deleted.push(cap));
            assert_eq!(read, Err(Fault::Malformed), "label {label}");
            assert_eq!(deleted, [41, 42], "label {label}");
            assert_eq!(out, [0; 8], "label {label}");
        }
    }

    // Defect caught: a label the protocol does not state read as the driver's
    // refusal, or its one refusal read as a fault.
    #[test]
    fn a_reply_is_its_bytes_the_one_refusal_or_malformed()
    {
        let read = |reply: IpcMessage| {
            let mut out = [0u8; 8];
            read_reply_with(&reply, &mut out, |_| panic!("deleted")).map(|n| out[..n].to_vec())
        };
        let build = |label, words: &[u64]| IpcMessage::builder(label).words(0, words).build();
        assert_eq!(
            read(build(errors::SUCCESS, &[3, 0x0003_0201])),
            Ok(vec![1, 2, 3])
        );
        assert_eq!(
            read(build(errors::NOT_READY, &[])),
            Err(Fault::Refused(errors::NOT_READY))
        );
        for malformed in [
            build(errors::SUCCESS, &[]),
            build(errors::SUCCESS, &[9, 0]),
            build(errors::NOT_READY, &[0]),
            build(ipc::gate::REQUEST_REFUSED, &[1]),
            build(9, &[]),
        ]
        {
            let label = malformed.label;
            assert_eq!(read(malformed), Err(Fault::Malformed), "label {label}");
        }
    }

    #[test]
    fn a_request_is_capped_at_the_protocol_bound()
    {
        assert_eq!(capped_len(0), 0);
        assert_eq!(capped_len(17), 17);
        assert_eq!(capped_len(u64::MAX), MAX_READ_BYTES);
    }

    // Defect caught: a row that serves the read without its right, on another
    // kind or on the un-badged 0, or one that admits a second word or a cap,
    // which would stay in the driver's CSpace.
    #[test]
    fn a_read_is_admitted_on_its_right_with_one_word_and_no_cap()
    {
        use ipc::badge::Badge;
        use ipc::gate::Refusal;
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let holder = badge(Kind::CLIENT, READ_AUTHORITY);
        let decide = |badge, words, caps| {
            TABLE
                .admit(READ, badge, words, caps)
                .map(|admitted| admitted.op)
        };
        assert_eq!(decide(holder, 1, 0), Ok(Op::Read));
        assert_eq!(
            decide(badge(Kind::CLIENT, Rights::bit::<1>()), 1, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(decide(0, 1, 0), Err(Refusal::MissingRight));
        assert_eq!(
            decide(badge(Kind::new::<1>(), Rights::first::<12>()), 1, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(decide(holder, 0, 0), Err(Refusal::WordCount));
        assert_eq!(decide(holder, 2, 0), Err(Refusal::WordCount));
        assert_eq!(decide(holder, 1, 1), Err(Refusal::CapCount));
        assert_eq!(
            TABLE.admit(READ + 1, holder, 1, 0),
            Err(Refusal::UnknownLabel)
        );
    }

    /// The checked-in inputs of the fuzz target `hwrng-protocol` of the `kinds`
    /// given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/hwrng-protocol");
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

    // Defect caught: a parser change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/hwrng-protocol/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(
            !inputs.is_empty(),
            "no checked-in input under fuzz/hwrng-protocol"
        );
        for bytes in &inputs
        {
            property::hwrng_protocol_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a decoded reply (a count
    // past its words after an edit, say), so the fuzz target starts from
    // the refusals alone.
    #[test]
    fn a_seed_decodes_as_a_reply_of_a_partial_last_word()
    {
        let decoded = fuzz_inputs(&["seeds"]).iter().any(|bytes| {
            let out_len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
            let words: Vec<u64> = bytes[2..]
                .as_chunks::<8>()
                .0
                .iter()
                .map(|w| u64::from_le_bytes(*w))
                .collect();
            let mut out = vec![0u8; out_len];
            decode_reply(&words, &mut out).is_some_and(|count| count % 8 != 0)
        });
        assert!(decoded, "no seed decodes as a reply of a partial last word");
    }

    // Defect caught: seeds that no longer reach the gate's row, so the fuzz
    // target starts from its refusals alone.
    #[test]
    fn a_seed_reaches_the_gates_row()
    {
        assert!(fuzz_inputs(&["seeds"]).iter().any(|bytes| {
            let words: Vec<u64> = bytes[2..]
                .as_chunks::<8>()
                .0
                .iter()
                .map(|w| u64::from_le_bytes(*w))
                .collect();
            let (label, badge, count, caps) = property::request_of(&words);
            TABLE.admit(label, badge, count, caps).is_ok()
        }));
    }
}

/// Proofs of the parsers' contract (docs/testing.md § Bounded verification,
/// Parser proofs), in the induction form over a reply's words.
///
/// The gate proof covers every label, badge and count, the request proof
/// every data word, and the reply proof every label and capability set of a
/// reply of up to a count word and one after it. The decoder checks a reply's count word with `reply_count`,
/// then walks the counted bytes of the caller's buffer eight at a time beside
/// the words after the count, and unpacks each word into its chunk with
/// `unpack_word`; the encoder walks the bytes eight at a time beside the
/// words after the count, and packs each chunk into its word with
/// `pack_word`. The count proof proves the check on every count word, every
/// number of words after it and every buffer length. The step proofs prove the
/// unpacking and the packing on every word and every chunk of up to eight
/// bytes, so each word of a reply of any length gives, or receives, exactly
/// the bytes of its chunk, which is the property's check of each byte at its
/// own index. The base proofs run the whole decoder and encoder on replies of
/// up to two words after the count, a whole word and a partial last one, with
/// every count word, every buffer of up to one byte past those two words and
/// every byte string of that length: the walks start, step to the next word,
/// and end as the property asks. The encoder's refusal of an over-long reply
/// comes before any loop and is proven at its threshold. What lies outside
/// the proofs is the code that drives the steps over the replies longer than
/// the base proofs': the two walks, `chunks` and `chunks_mut` zipped with
/// the words, the encoder's count of the words it walks, and the loop that
/// hands the property its words. The fuzz target `hwrng-protocol` and the
/// replay of the checked-in inputs check them on replies of every length.
#[cfg(kani)]
mod proofs
{
    use super::MAX_READ_BYTES;
    use super::property;

    /// The most words after the count a base reply holds: a whole word and a
    /// partial last one.
    const WORDS_AFTER_COUNT: usize = 2;

    /// The longest buffer a base reply is decoded into: one byte past the
    /// bytes `WORDS_AFTER_COUNT` words carry.
    const OUT_BOUND: usize = WORDS_AFTER_COUNT * 8 + 1;

    /// Every request, of any label, badge and counts, is decided as the README
    /// § Label 1: `READ` says. The longest loop is the search of the table's
    /// one row, so an unwind bound of 2 covers it.
    #[kani::proof]
    #[kani::unwind(2)]
    fn every_request_is_gated_by_its_label_badge_and_counts()
    {
        const _: () = assert!(super::ROWS.len() < 2);
        property::gate_holds(kani::any(), kani::any(), kani::any(), kani::any());
    }

    /// The request contract holds on every data word. No loop.
    #[kani::proof]
    fn every_request_holds_the_request_contract()
    {
        property::request_holds(kani::any());
    }

    /// The decoder's check of a reply's count holds on every count word,
    /// every number of words after it and every buffer length. No loop.
    #[kani::proof]
    fn every_count_word_is_checked_before_the_walk()
    {
        property::count_holds(kani::any(), kani::any(), kani::any());
    }

    /// Step of the decoder's walk: any word unpacks into a chunk of any length
    /// up to 8 as its little-endian bytes, and writes nothing past the chunk.
    /// The longest loops are the unpacking and the check of the 8 bytes, so
    /// an unwind bound of 9 covers them.
    #[kani::proof]
    #[kani::unwind(9)]
    fn each_word_unpacks_into_its_chunk()
    {
        let len: usize = kani::any();
        kani::assume(len <= 8);
        property::unpack_holds(kani::any(), len);
    }

    /// Step of the encoder's walk: any chunk of up to 8 bytes packs into the
    /// word of its little-endian bytes, zero-padded. The longest loops are
    /// the packing and the check of the 8 bytes, so an unwind bound of 9
    /// covers them.
    #[kani::proof]
    #[kani::unwind(9)]
    fn each_chunk_packs_into_its_word()
    {
        let chunk: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= chunk.len());
        property::pack_holds(&chunk[..len]);
    }

    /// Base of the decoder's walk: the reply contract holds on the first
    /// `len` of any count word and `WORDS_AFTER_COUNT` words after it,
    /// decoded into a buffer of every length up to `OUT_BOUND`. The longest
    /// loops are the walks of a word's 8 bytes, the decoder's unpacking and
    /// the check's, and the walks over the reply's words and the buffer's
    /// 8-byte chunks take at most `WORDS_AFTER_COUNT + 1` (3) steps, so an
    /// unwind bound of 9 covers every loop.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_bounded_reply_holds_the_reply_contract()
    {
        const _: () = assert!(OUT_BOUND.div_ceil(8) < 9);
        let words: [u64; WORDS_AFTER_COUNT + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= words.len());
        let out_len: usize = kani::any();
        kani::assume(out_len <= OUT_BOUND);
        property::reply_holds_within::<OUT_BOUND>(&words[..len], out_len);
    }

    /// Every reply of any label and capabilities and of up to two data words is
    /// its bytes, the one refusal, or malformed with each of its capabilities
    /// deleted, read into a buffer of up to one byte past a word. The longest
    /// loops are the walks of a word's 8 bytes and of the buffer's 9, so an
    /// unwind bound of 10 covers every loop.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_bounded_reply_is_read_whole_or_not_at_all()
    {
        let words: [u64; 2] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= words.len());
        let caps: [u64; 4] = kani::any();
        let sent: usize = kani::any();
        kani::assume(sent <= caps.len());
        let out_len: usize = kani::any();
        kani::assume(out_len <= 9);
        property::read_holds::<9>(kani::any(), &caps[..sent], &words[..len], out_len);
    }

    /// Base of the encoder's walk: the encode contract holds on every byte
    /// string of up to `OUT_BOUND` bytes, which the encoder packs into at
    /// most `WORDS_AFTER_COUNT + 1` words after the count, the last partial.
    /// The longest loops are the packing of a word's 8 bytes, so an unwind
    /// bound of 9 covers every loop.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_bounded_reply_encodes_to_its_words()
    {
        let bytes: [u8; OUT_BOUND] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::encode_holds(&bytes[..len]);
    }

    /// The encoder refuses a reply one byte longer than `MAX_READ_BYTES`, of
    /// any bytes, as it refuses every longer one: on its length alone, before
    /// any loop.
    #[kani::proof]
    fn a_reply_past_the_largest_is_refused()
    {
        let bytes: [u8; MAX_READ_BYTES + 1] = kani::any();
        property::encode_holds(&bytes);
    }
}
