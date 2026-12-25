// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/create_blobs.rs

//! Argv/env checks for procmgr's create requests.
//!
//! A create request that sets `procmgr_labels::CREATE_ARGV_ENV` carries the
//! child's argv and env in a Memory cap the caller sized, with their byte
//! lengths and counts in an [`ArgvEnvHeader`] of four data words (see
//! `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`).
//! Every field and every blob byte is client input. procmgr decodes the
//! header ([`decode_header`]), bounds the blobs by the cap and by the
//! argv/env region, and refuses a count its blob is too short to hold
//! ([`checked_total`]), before it acquires anything for the child. It then
//! copies the blobs, a window at a time, into pages only it and the child
//! will map, and checks each blob's strings on that copy ([`ArgvEnvTally`]),
//! so a request it cannot deliver intact is refused with `INVALID_ARGUMENT`
//! rather than degraded, and a caller that rewrites its pages during the copy
//! cannot change what is checked.

use ipc::IpcMessage;
use ipc::procmgr_labels::{ARGV_ENV_HEADER_WORDS, ArgvEnvHeader};

use crate::names::{NameCapture, ProcessName};

/// Why procmgr refuses a create request's argv and env. Every refusal is
/// replied as `procmgr_errors::INVALID_ARGUMENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgvEnvRefusal
{
    /// Fewer data words arrived than the header occupies.
    MissingHeader,
    /// The argv/env cap is not a Memory cap procmgr can size.
    NotMemory,
    /// The argv and env lengths sum past a `u64`.
    LengthOverflow,
    /// The blobs reach past the end of the cap that carries them.
    PastCap,
    /// The blobs exceed the argv/env region
    /// (`process_abi::ARGV_ENV_MAX_BYTES`).
    PastRegion,
    /// A blob's declared count is more than its bytes, or its NULs disagree
    /// with the count, or a nonempty blob does not end in a NUL.
    Malformed,
}

/// Decode the [`ArgvEnvHeader`] from `req`'s data words, starting at
/// `first_word`: `procmgr_labels::CREATE_FIRST_WORD` for the create labels
/// whose word 0 is the object's length or `file_size`, 0 for
/// `CREATE_FROM_APP`, which has no such word.
///
/// # Errors
/// [`ArgvEnvRefusal::MissingHeader`] when the request delivered fewer than
/// `first_word + ARGV_ENV_HEADER_WORDS` words, so no header field is read
/// from the zero tail past the delivered words.
pub fn decode_header(req: &IpcMessage, first_word: usize) -> Result<ArgvEnvHeader, ArgvEnvRefusal>
{
    if first_word
        .checked_add(ARGV_ENV_HEADER_WORDS)
        .is_none_or(|end| req.word_count() < end)
    {
        return Err(ArgvEnvRefusal::MissingHeader);
    }
    let mut words = [0u64; ARGV_ENV_HEADER_WORDS];
    for (i, word) in words.iter_mut().enumerate()
    {
        // The check above keeps `first_word + i` below `word_count`.
        *word = req.word(first_word.saturating_add(i));
    }
    Ok(ArgvEnvHeader::from_words(words))
}

/// The combined byte length of `header`'s blobs, checked against the
/// `cap_bytes` the carrying cap holds and the `region_bytes` the child's
/// argv/env region can map. Each blob's count is checked against its length
/// too, since each string takes at least its NUL; so a total of 0 is that of
/// a request with no strings, whose copy a caller may skip.
///
/// # Errors
/// [`ArgvEnvRefusal::LengthOverflow`] when the two lengths overflow a
/// `u64`, [`ArgvEnvRefusal::PastRegion`] when they exceed the region,
/// [`ArgvEnvRefusal::PastCap`] when they reach past the cap, and
/// [`ArgvEnvRefusal::Malformed`] when a blob's count is more than its bytes.
pub fn checked_total(
    header: ArgvEnvHeader,
    cap_bytes: u64,
    region_bytes: u64,
) -> Result<u64, ArgvEnvRefusal>
{
    let total = header.total_bytes().ok_or(ArgvEnvRefusal::LengthOverflow)?;
    if total > region_bytes
    {
        return Err(ArgvEnvRefusal::PastRegion);
    }
    if total > cap_bytes
    {
        return Err(ArgvEnvRefusal::PastCap);
    }
    if header.args_count > header.args_bytes || header.env_count > header.env_bytes
    {
        return Err(ArgvEnvRefusal::Malformed);
    }
    Ok(total)
}

/// One blob's NUL count and whether its last byte, once fed, was a NUL.
#[derive(Clone, Copy, Debug, Default)]
struct BlobTally
{
    nuls: u64,
    ends_in_nul: bool,
}

impl BlobTally
{
    fn feed(&mut self, bytes: &[u8])
    {
        // A blob's NULs are at most its byte count, a `u64`.
        self.nuls = bytes
            .iter()
            .fold(self.nuls, |n, &b| n.saturating_add(u64::from(b == 0)));
        if let Some(&last) = bytes.last()
        {
            self.ends_in_nul = last == 0;
        }
    }

    /// Whether the blob, of `len` bytes, holds exactly `count`
    /// NUL-terminated strings. An empty blob holds zero.
    fn holds(self, len: u64, count: u64) -> bool
    {
        self.nuls == count && (len == 0 || self.ends_in_nul)
    }
}

/// The string check of a create request's argv and env, fed the blobs'
/// bytes in order (argv, then env) in chunks of any size, as procmgr copies
/// them a window at a time. [`Self::finish`] accepts only when every byte the
/// header declares was fed and each blob holds exactly its declared count of
/// NUL-terminated strings.
#[derive(Clone, Copy, Debug)]
pub struct ArgvEnvTally
{
    header: ArgvEnvHeader,
    fed: u64,
    args: BlobTally,
    env: BlobTally,
    /// The process's name, read from the argv blob as it is fed.
    name: NameCapture,
}

impl ArgvEnvTally
{
    /// A tally of the blobs `header` declares, none of their bytes fed yet.
    #[must_use]
    pub fn new(header: ArgvEnvHeader) -> Self
    {
        Self {
            header,
            fed: 0,
            args: BlobTally::default(),
            env: BlobTally::default(),
            name: NameCapture::default(),
        }
    }

    /// Feed the next `chunk` of the concatenated blobs. Bytes past the
    /// declared lengths (a window's page tail) are ignored.
    pub fn feed(&mut self, chunk: &[u8])
    {
        let total = self.header.args_bytes.saturating_add(self.header.env_bytes);
        let take = usize::try_from(total.saturating_sub(self.fed))
            .map_or(chunk.len(), |left| left.min(chunk.len()));
        let chunk = chunk.get(..take).unwrap_or(chunk);
        let args_left = usize::try_from(self.header.args_bytes.saturating_sub(self.fed))
            .map_or(chunk.len(), |left| left.min(chunk.len()));
        let (args, env) = chunk.split_at(args_left);
        self.args.feed(args);
        self.name.feed(args);
        self.env.feed(env);
        // `fed` stays at most the declared total, a `u64`.
        self.fed = self.fed.saturating_add(take as u64);
    }

    /// Check the fed blobs against the header; returns the process's name,
    /// the first string of the argv blob ([`ProcessName`]).
    ///
    /// # Errors
    /// [`ArgvEnvRefusal::Malformed`] when fewer bytes were fed than the
    /// header declares, or either blob's NULs disagree with its count, or a
    /// nonempty blob does not end in a NUL.
    pub fn finish(self) -> Result<ProcessName, ArgvEnvRefusal>
    {
        let h = self.header;
        let complete = Some(self.fed) == h.total_bytes();
        if complete
            && self.args.holds(h.args_bytes, h.args_count)
            && self.env.holds(h.env_bytes, h.env_count)
        {
            Ok(self.name.name())
        }
        else
        {
            Err(ArgvEnvRefusal::Malformed)
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const FIRST_WORD: usize = ipc::procmgr_labels::CREATE_FIRST_WORD;
    const CAP: u64 = 4096;
    const REGION: u64 = 1 << 30;

    fn header(args_bytes: u64, args_count: u64, env_bytes: u64, env_count: u64) -> ArgvEnvHeader
    {
        ArgvEnvHeader {
            args_bytes,
            args_count,
            env_bytes,
            env_count,
        }
    }

    /// Run `blobs` (argv then env, concatenated) through a tally in chunks of
    /// `chunk` bytes.
    fn tally(blobs: &[u8], header: ArgvEnvHeader, chunk: usize) -> Result<(), ArgvEnvRefusal>
    {
        let mut t = ArgvEnvTally::new(header);
        for piece in blobs.chunks(chunk)
        {
            t.feed(piece);
        }
        t.finish().map(|_| ())
    }

    // Defect guarded: a sender encoding or procmgr decoding the header words
    // in a different order or position, so a child receives argv lengths as
    // env lengths, or a CREATE_FROM_FILE header read over `file_size`.
    #[test]
    fn header_round_trips_through_the_create_request_words()
    {
        let sent = header(9000, 3, 5000, 2);
        let msg = IpcMessage::builder(0)
            .word(0, 0x1234)
            .words(FIRST_WORD, &sent.to_words())
            .build();
        assert_eq!(decode_header(&msg, FIRST_WORD), Ok(sent));
        // At word 0 the header would be read over the object's length.
        assert_ne!(decode_header(&msg, 0), Ok(sent));
    }

    // Defect guarded: a header read from the zero tail past the delivered
    // words, which would accept a truncated request as empty blobs.
    #[test]
    fn a_header_short_of_its_words_is_refused()
    {
        let msg = IpcMessage::builder(0).word(0, 7).word(3, 1).build();
        assert_eq!(
            decode_header(&msg, FIRST_WORD),
            Err(ArgvEnvRefusal::MissingHeader)
        );
        assert_eq!(
            decode_header(&IpcMessage::new(0), FIRST_WORD),
            Err(ArgvEnvRefusal::MissingHeader)
        );
    }

    // Defect guarded: a first word so large that its header's end wraps,
    // which would compare a small end against the word count and read
    // header words from the zero tail.
    #[test]
    fn a_header_whose_end_overflows_is_refused()
    {
        let msg = IpcMessage::builder(0).word(3, 1).build();
        assert_eq!(
            decode_header(&msg, usize::MAX),
            Err(ArgvEnvRefusal::MissingHeader)
        );
    }

    // Defect guarded: procmgr mapping or copying past the caller's cap, or
    // past the region the child's layout leaves, on lengths a client chose.
    #[test]
    fn lengths_past_the_cap_the_region_or_a_u64_are_refused()
    {
        assert_eq!(checked_total(header(4000, 1, 96, 1), CAP, REGION), Ok(CAP));
        assert_eq!(
            checked_total(header(4000, 1, 97, 1), CAP, REGION),
            Err(ArgvEnvRefusal::PastCap)
        );
        assert_eq!(
            checked_total(header(REGION, 1, 1, 1), u64::MAX, REGION),
            Err(ArgvEnvRefusal::PastRegion)
        );
        assert_eq!(
            checked_total(header(u64::MAX, 1, 1, 1), u64::MAX, u64::MAX),
            Err(ArgvEnvRefusal::LengthOverflow)
        );
        assert_eq!(checked_total(header(0, 0, 0, 0), 0, REGION), Ok(0));
    }

    // Defect guarded: a request of two empty blobs that counts strings in
    // them, whose copy, and with it the tally, procmgr skips: the child was
    // created with no argv where the creator declared some.
    #[test]
    fn a_count_its_blob_cannot_hold_is_refused_before_the_copy()
    {
        for refused in [
            header(0, 1, 0, 0),
            header(0, 0, 0, 5),
            header(2, 3, 9, 1),
            header(9, 1, 2, u64::MAX),
        ]
        {
            assert_eq!(
                checked_total(refused, CAP, REGION),
                Err(ArgvEnvRefusal::Malformed),
                "{refused:?}"
            );
        }
        // Empty strings alone: a NUL each.
        assert_eq!(checked_total(header(2, 2, 3, 3), CAP, REGION), Ok(5));
    }

    // Defect guarded: a tally that splits argv from env at the wrong byte,
    // or loses a NUL or a blob's last byte at a chunk boundary, so a
    // well-formed request is refused only when its blobs straddle a window.
    #[test]
    fn a_well_formed_request_passes_in_any_chunking()
    {
        let blobs = b"a\0bc\0K=v\0\0\0\0";
        let h = header(5, 2, 4, 1);
        for chunk in 1..=blobs.len()
        {
            assert_eq!(tally(blobs, h, chunk), Ok(()), "chunk {chunk}");
        }
        assert_eq!(tally(b"", header(0, 0, 0, 0), 1), Ok(()));
    }

    // Defect guarded: a child started with argv or env its readers would
    // split differently from what the spawner declared, or a copy that
    // stopped short being accepted.
    #[test]
    fn blobs_whose_strings_disagree_with_their_counts_are_refused()
    {
        let malformed = Err(ArgvEnvRefusal::Malformed);
        assert_eq!(tally(b"a\0b\0", header(4, 1, 0, 0), 3), malformed);
        assert_eq!(tally(b"a\0b\0", header(4, 3, 0, 0), 3), malformed);
        assert_eq!(tally(b"a\0b", header(3, 1, 0, 0), 2), malformed);
        assert_eq!(tally(b"", header(0, 1, 0, 0), 1), malformed);
        assert_eq!(tally(b"a\0K=v", header(2, 1, 3, 1), 4), malformed);
        assert_eq!(tally(b"a\0K=v\0", header(2, 1, 4, 2), 4), malformed);
        // The argv blob's last byte is a NUL only in the env blob's bytes.
        assert_eq!(tally(b"ab\0", header(2, 0, 1, 1), 1), malformed);
        // Fewer bytes fed than declared.
        assert_eq!(tally(b"a\0", header(2, 1, 4, 1), 1), malformed);
    }
}

/// Proofs of the decoders' contract (`crate::property`; docs/testing.md
/// § Bounded verification, Parser proofs), the tally's in the induction form.
///
/// The header proof covers every message a request can be. The total
/// proof covers every header, cap and region. The tally walks the blobs'
/// bytes in chunks: its base proof shows that a new tally has counted
/// nothing; its step proof, that a chunk fed to a tally in any state its
/// header allows moves each blob's count by the NULs of that blob's share of
/// the chunk, sets whether the blob ends in a NUL from the share's last byte,
/// and leaves a state the header allows; and its finish proof, that any state
/// is accepted exactly when every declared byte was fed and each blob's count
/// and last byte are what the header asks. By induction over the chunks, blobs
/// of any length are judged by the strings they hold. The whole proof runs the
/// property itself on short streams, with the process's name, whose own step
/// `names.rs` proves. What lies outside the proofs is the walk of a
/// chunk past the step proof's bound (a fold over its bytes and its last
/// byte) and the caller's loop over the chunks; the fuzz target
/// `procmgr-create` and the replay of the checked-in inputs check both.
#[cfg(kani)]
mod proofs
{
    use ipc::IpcMessage;
    use ipc::procmgr_labels::ArgvEnvHeader;
    use syscall_abi::MSG_DATA_WORDS_MAX;

    use super::{ArgvEnvRefusal, ArgvEnvTally, BlobTally};
    use crate::names::NameCapture;
    use crate::property;

    /// The longest chunk the step proof feeds: a byte of each blob, one more
    /// of either, and one past both.
    const CHUNK: usize = 4;

    /// The longest stream the whole proof feeds: two one-character strings of
    /// argv, or one of argv and one of env, and a byte past them.
    const STREAM: usize = 5;

    fn any_header() -> ArgvEnvHeader
    {
        ArgvEnvHeader::from_words(kani::any())
    }

    fn any_blob() -> BlobTally
    {
        BlobTally {
            nuls: kani::any(),
            ends_in_nul: kani::any(),
        }
    }

    /// Any tally of `header` that has fed at most the bytes it declares and
    /// counted in each blob at most the bytes fed of it.
    fn any_tally(header: ArgvEnvHeader) -> ArgvEnvTally
    {
        let tally = ArgvEnvTally {
            header,
            fed: kani::any(),
            args: any_blob(),
            env: any_blob(),
            name: NameCapture::default(),
        };
        kani::assume(allowed(&tally));
        tally
    }

    /// The invariant of the step proof.
    fn allowed(tally: &ArgvEnvTally) -> bool
    {
        let args = tally.fed.min(tally.header.args_bytes);
        header_sum(tally.header) >= u128::from(tally.fed)
            && tally.args.nuls <= args
            && tally.env.nuls <= tally.fed - args
    }

    fn header_sum(header: ArgvEnvHeader) -> u128
    {
        u128::from(header.args_bytes) + u128::from(header.env_bytes)
    }

    /// Every request, of any label, any data words up to the most a message
    /// carries, and any first word, has its header read in place or is
    /// refused as short of it. The one loop is the comparison of the four
    /// header words, so an unwind bound of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_header_is_read_in_place()
    {
        let data: [u64; MSG_DATA_WORDS_MAX] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        let msg = IpcMessage::builder(kani::any())
            .words(0, &data[..len])
            .build();
        property::header_holds(&msg, kani::any());
    }

    /// Every header's lengths and counts, against every cap and region, give
    /// the exact sum or the refusal of the first check they fail. No loop.
    #[kani::proof]
    fn every_total_is_exact_or_refused_by_its_cause()
    {
        property::total_holds(any_header(), kani::any(), kani::any());
    }

    /// Base of the tally's walk: a new tally of any header is in the
    /// invariant, with nothing fed or counted. No loop.
    #[kani::proof]
    fn a_new_tally_has_counted_nothing()
    {
        let tally = ArgvEnvTally::new(any_header());
        assert!(allowed(&tally));
        assert_eq!(tally.fed, 0);
        assert_eq!((tally.args.nuls, tally.env.nuls), (0, 0));
    }

    /// Step of the tally's walk: any chunk of up to `CHUNK` bytes, fed to a
    /// tally in any state of the invariant under any header, adds each
    /// blob's share of its NULs and keeps the invariant. `CHUNK` bytes hold
    /// the end of argv, bytes of env and bytes past both in one chunk, the
    /// three shares the feed cuts. The longest loops walk the chunk's bytes,
    /// so an unwind bound of `CHUNK + 1` covers them.
    #[kani::proof]
    #[kani::unwind(5)]
    fn each_chunk_moves_each_blob_by_its_share()
    {
        const _: () = assert!(CHUNK + 1 == 5);
        let before = any_tally(any_header());
        let bytes: [u8; CHUNK] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= CHUNK);
        let mut after = before;
        after.feed(&bytes[..len]);

        let mut fed = u128::from(before.fed);
        let (mut args, mut env) = (before.args, before.env);
        for &byte in &bytes[..len]
        {
            let blob = if fed < u128::from(before.header.args_bytes)
            {
                &mut args
            }
            else if fed < header_sum(before.header)
            {
                &mut env
            }
            else
            {
                break;
            };
            blob.nuls += u64::from(byte == 0);
            blob.ends_in_nul = byte == 0;
            fed += 1;
        }
        // A `u64` counts the bytes fed, so a header whose sum passes one is
        // never complete (`every_final_state_is_judged`).
        if fed <= u128::from(u64::MAX)
        {
            assert_eq!(u128::from(after.fed), fed);
            assert_eq!(after.args.nuls, args.nuls);
            assert_eq!(after.args.ends_in_nul, args.ends_in_nul);
            assert_eq!(after.env.nuls, env.nuls);
            assert_eq!(after.env.ends_in_nul, env.ends_in_nul);
            assert!(allowed(&after));
        }
    }

    /// End of the tally's walk: any state is accepted exactly when the bytes
    /// fed are the header's exact sum, each blob's count is the header's, and
    /// each nonempty blob ended in a NUL, and is refused as malformed
    /// otherwise. No loop.
    #[kani::proof]
    fn every_final_state_is_judged()
    {
        let header = any_header();
        let tally = any_tally(header);
        let accepted = u128::from(tally.fed) == header_sum(header)
            && tally.args.nuls == header.args_count
            && tally.env.nuls == header.env_count
            && (header.args_bytes == 0 || tally.args.ends_in_nul)
            && (header.env_bytes == 0 || tally.env.ends_in_nul);
        assert_eq!(tally.finish().is_ok(), accepted);
        if !accepted
        {
            assert_eq!(tally.finish(), Err(ArgvEnvRefusal::Malformed));
        }
    }

    /// The whole property on every stream of up to `STREAM` bytes, in chunks
    /// of any length, under every header. The longest loops walk the stream,
    /// so an unwind bound of `STREAM + 1` covers them.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_short_stream_is_judged_by_its_strings()
    {
        const _: () = assert!(STREAM + 1 == 6);
        let stream: [u8; STREAM] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= STREAM);
        let chunk: usize = kani::any();
        kani::assume(chunk >= 1 && chunk <= STREAM);
        property::tally_holds(any_header(), &stream[..len], chunk);
    }
}
