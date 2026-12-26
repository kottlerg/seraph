// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/property.rs

//! The contract of the decoders procmgr runs on a create request's caps, argv,
//! env and memory max, and on the rounds protocol a creator endpoint serves, as
//! one property over any input, [`create_request_holds`], which the fuzz target
//! `procmgr-create` (`xtask/fuzz/targets`) drives, the replay test of the
//! checked-in inputs under `fuzz/procmgr-create/` runs on every
//! `cargo xtask test`, and the proofs of `request_caps.rs`, `creator.rs`,
//! `create_blobs.rs` and `names.rs` check on every input up to their bounds
//! (docs/testing.md § Fuzzing, § Bounded verification). A creator chooses every word of the request, how many caps
//! it carries and what each names, the size of the cap that carries the
//! blobs, and every blob byte.
//! Each check reads the words and the bytes itself, with sums a `u128` holds,
//! and names the one answer the decoder may give: the value, or the refusal
//! of the check that failed.

use ipc::IpcMessage;
use ipc::procmgr_errors::INVALID_ARGUMENT;
use ipc::procmgr_labels::{
    ARGV_ENV_HEADER_WORDS, ArgvEnvHeader, CREATE_APP_INTERPRETER, CREATE_ARGV_ENV,
    CREATE_CHARGE_NODE, CREATE_CREATOR_NAMED, CREATE_DEATH_RELAY, CREATE_MEMORY_MAX,
    CREATE_RESTORE,
};
use ipc::svcmgr_labels::NAME_MAX;
use process_abi::{CREATOR_ROUNDS_NAMED, CREATOR_ROUNDS_OWN};
use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

use crate::app_create::split_app_caps;
use crate::creator::{CreatorRequest, check_request, create_rounds};
use crate::{
    ArgvEnvRefusal, ArgvEnvTally, BudgetRefusal, CreateCaps, CreateTailCaps, checked_total,
    decode_header, decode_memory_max, split_create_caps,
};

/// The bytes of an input before its request's data words: the first word, the
/// number of data words, the chunk length and the split, one byte each, then
/// the label, the cap's size and the region's, eight each.
const PREFIX: usize = 4 + 3 * 8;

/// The first words an input's first byte names as they are; the values from
/// here to 255 name the 56 largest `usize` values, whose sums overflow.
const LARGE_FIRST_WORD: u8 = 200;

/// An input read as a create request and the blobs its cap carries.
pub(crate) struct Request<'a>
{
    /// The request, as procmgr receives it.
    pub(crate) msg: IpcMessage,
    /// The first data word of the label's optional fields.
    pub(crate) first_word: usize,
    /// The bytes the argv/env cap holds.
    pub(crate) cap_bytes: u64,
    /// The bytes the child's argv/env region can map.
    pub(crate) region_bytes: u64,
    /// The bytes read from the cap.
    pub(crate) blobs: &'a [u8],
    /// The bytes fed to the tally at a time, at least 1.
    chunk: usize,
    /// Where [`counted`] ends the argv blob, modulo the blobs' length.
    split: usize,
}

impl<'a> Request<'a>
{
    /// Read `input` as [`PREFIX`] lays it out, bytes it lacks as zeros: the
    /// data words follow the prefix, as many as the input holds whole of the
    /// number it names (modulo 65), and the blobs follow them.
    pub(crate) fn read(input: &'a [u8]) -> Self
    {
        let byte = |at: usize| input.get(at).copied().unwrap_or(0);
        let word = |at: usize| {
            let mut le = [0u8; 8];
            let sent = input.get(at..).unwrap_or_default();
            le.iter_mut().zip(sent).for_each(|(dst, &src)| *dst = src);
            u64::from_le_bytes(le)
        };
        let first_word = match byte(0)
        {
            small if small < LARGE_FIRST_WORD => usize::from(small),
            large => usize::MAX.saturating_sub(usize::from(u8::MAX.saturating_sub(large))),
        };
        let body = input.get(PREFIX..).unwrap_or_default();
        let named = usize::from(byte(1))
            .checked_rem(MSG_DATA_WORDS_MAX + 1)
            .unwrap_or(0);
        let count = named.min(body.len() / 8);
        let mut data = [0u64; MSG_DATA_WORDS_MAX];
        for (at, dst) in data.iter_mut().take(count).enumerate()
        {
            *dst = word(at.saturating_mul(8).saturating_add(PREFIX));
        }
        Self {
            msg: IpcMessage::builder(word(4))
                .words(0, data.get(..count).unwrap_or_default())
                .build(),
            first_word,
            cap_bytes: word(12),
            region_bytes: word(20),
            blobs: body.get(count.saturating_mul(8)..).unwrap_or_default(),
            chunk: usize::from(byte(2)).max(1),
            split: usize::from(byte(3)),
        }
    }

    /// The first data words, at most [`MSG_CAP_SLOTS_MAX`], as the request's
    /// caps.
    fn caps(&self) -> &[u64]
    {
        let words = self.msg.words();
        words
            .get(..words.len().min(MSG_CAP_SLOTS_MAX))
            .unwrap_or_default()
    }
}

/// Check the decoders' contract on `input`, read as [`Request::read`] does:
/// the split of its caps, which are its data words, as many as a message
/// carries caps; the rounds protocol of a creator endpoint, its label, cap and
/// protocol word the request's label and first two words; the header and the
/// memory max of the request, the bound on
/// the header's lengths, and the tally of the blobs under two headers, the
/// request's own and one that counts the blobs' strings as they are
/// ([`counted`]), so any input whose blobs end in NULs reaches a tally that
/// accepts.
///
/// # Panics
///
/// When a decoder breaks its contract on `input`: a defect of the decoder.
pub fn create_request_holds(input: &[u8])
{
    let request = Request::read(input);
    create_caps_hold(request.caps(), request.msg.label);
    creator_rounds_hold(request.msg.label, request.msg.word(0), request.msg.word(1));
    header_holds(&request.msg, request.first_word);
    memory_max_holds(&request.msg, request.first_word);
    if let Ok(header) = decode_header(&request.msg, request.first_word)
    {
        total_holds(header, request.cap_bytes, request.region_bytes);
        tally_holds(header, request.blobs, request.chunk);
    }
    tally_holds(
        counted(request.blobs, request.split),
        request.blobs,
        request.chunk,
    );
}

/// [`split_create_caps`] and [`split_app_caps`] of the caps `caps` under
/// `label` give each cap the one role `services/procmgr/docs/ipc-interface.md`
/// § Label 1: `CREATE_PROCESS` and § Label 39: `CREATE_FROM_APP` give its
/// place, and refuse a request without a source cap or an interpreter's
/// directory it flags, one that flags argv and env with a restore, and one a
/// tail cap of which is missing or zero.
///
/// The model counts places from the front: the source cap at 0, the
/// interpreter's directory after it when flagged, the creator endpoint, the
/// caps the layout does not name, then the charge node, the argv/env cap or the
/// snapshot handle, and the relay, each when flagged.
pub(crate) fn create_caps_hold(caps: &[u64], label: u64)
{
    let tail = CreateTailCaps::of_create(label);
    let flagged = |flag: u64| label & flag != 0;
    assert_eq!(
        (
            tail.argv_env,
            tail.death_relay,
            tail.charge_node,
            tail.restore
        ),
        (
            flagged(CREATE_ARGV_ENV),
            flagged(CREATE_DEATH_RELAY),
            flagged(CREATE_CHARGE_NODE),
            flagged(CREATE_RESTORE)
        ),
        "a tail cap was read from another flag"
    );
    let split = split_create_caps(caps, tail);
    roles_hold(caps, tail, 1, split.map(|split| (0, split)));
    let head = if flagged(CREATE_APP_INTERPRETER)
    {
        2
    }
    else
    {
        1
    };
    roles_hold(caps, tail, head, split_app_caps(caps, label));
}

/// Check `got`, an interpreter's directory and a split of `caps`, against the
/// places [`create_caps_hold`] states, the first `head` caps, 1 or 2, being the
/// source cap and an interpreter's directory.
fn roles_hold(caps: &[u64], tail: CreateTailCaps, head: usize, got: Option<(u64, CreateCaps<'_>)>)
{
    let at = |place: usize| caps.get(place).copied().unwrap_or(0);
    let blob = tail.argv_env || tail.restore;
    let [charge_n, blob_n, relay_n] = [tail.charge_node, blob, tail.death_relay].map(usize::from);
    let tails = charge_n.saturating_add(blob_n).saturating_add(relay_n);
    // Where the tail caps start, when the request carries them all.
    let start = caps
        .len()
        .checked_sub(tails)
        .filter(|start| *start >= head)
        .filter(|_| !(tail.argv_env && tail.restore));
    let expected = start.filter(|start| {
        (0..head)
            .chain(*start..caps.len())
            .all(|place| at(place) != 0)
    });
    assert_eq!(
        got.is_some(),
        expected.is_some(),
        "a create's caps were taken, or refused, against its label"
    );
    let (Some((interpreter, split)), Some(start)) = (got, expected)
    else
    {
        return;
    };
    let named = |present: bool, place: usize| if present { at(place) } else { 0 };
    let blob_at = start.saturating_add(charge_n);
    let relay_at = blob_at.saturating_add(blob_n);
    assert_eq!(
        (interpreter, split.source, split.creator),
        (named(head == 2, 1), at(0), named(start > head, head)),
        "a cap before the tail took another's role"
    );
    assert_eq!(
        (split.charge, split.argv_env, split.snapshot, split.relay),
        (
            named(tail.charge_node, start),
            named(tail.argv_env, blob_at),
            named(tail.restore, blob_at),
            named(tail.death_relay, relay_at)
        ),
        "a tail cap took another's role"
    );
    // Compared cap by cap: a slice comparison of `u64`s is a `memcmp` over
    // their bytes, whose loop the proof's unwind bound does not cover.
    let extra = caps
        .get(head.saturating_add(1).min(start)..start)
        .unwrap_or_default();
    assert!(
        split.extra.len() == extra.len() && split.extra.iter().zip(extra).all(|(a, b)| a == b),
        "a cap the layout does not name was not given back as extra"
    );
}

/// `creator::check_request` takes a `CONFIGURE_CREATOR` request exactly when
/// its cap `cap` is nonzero and holds the send right and its `data[0]`,
/// `protocol`, is one of the two protocols, which it gives; and
/// `creator::create_rounds` gives a create labelled `label` with the creator
/// endpoint `cap` the named protocol exactly when the label asks for it, for
/// an endpoint it carries and no restore, and refuses the flag otherwise.
pub(crate) fn creator_rounds_hold(label: u64, cap: u64, protocol: u64)
{
    for send in [false, true]
    {
        let checked = check_request(CreatorRequest {
            cap,
            send,
            protocol,
        });
        let known = protocol == u64::from(CREATOR_ROUNDS_OWN)
            || protocol == u64::from(CREATOR_ROUNDS_NAMED);
        assert!(
            match checked
            {
                Ok(rounds) => cap != 0 && send && known && u64::from(rounds) == protocol,
                Err(code) => code == INVALID_ARGUMENT && !(cap != 0 && send && known),
            },
            "a CONFIGURE_CREATOR request was judged otherwise"
        );
    }
    let expected = if label & CREATE_CREATOR_NAMED == 0
    {
        Ok(CREATOR_ROUNDS_OWN)
    }
    else if cap != 0 && label & CREATE_RESTORE == 0
    {
        Ok(CREATOR_ROUNDS_NAMED)
    }
    else
    {
        Err(INVALID_ARGUMENT)
    };
    assert!(
        create_rounds(label, cap) == expected,
        "a create's rounds were taken from another flag"
    );
}

/// The header of `blobs` cut into argv and env at `split` modulo one past
/// their length, each blob's count the NULs it holds.
fn counted(blobs: &[u8], split: usize) -> ArgvEnvHeader
{
    let split = split
        .checked_rem(blobs.len().saturating_add(1))
        .unwrap_or(0);
    let (args, env) = blobs.split_at_checked(split).unwrap_or_default();
    ArgvEnvHeader {
        args_bytes: args.len() as u64,
        args_count: nuls(args),
        env_bytes: env.len() as u64,
        env_count: nuls(env),
    }
}

/// The NULs in `blob`.
pub(crate) fn nuls(blob: &[u8]) -> u64
{
    let mut count = 0u64;
    for &byte in blob
    {
        if byte == 0
        {
            count = count.saturating_add(1);
        }
    }
    count
}

/// [`decode_header`] of `msg` at `first_word` reads the four words there, in
/// the order of `services/procmgr/docs/ipc-interface.md` § Label 1:
/// `CREATE_PROCESS`, when the request delivered all four, and refuses the
/// request as [`ArgvEnvRefusal::MissingHeader`] otherwise.
pub(crate) fn header_holds(msg: &IpcMessage, first_word: usize)
{
    let delivered = first_word
        .checked_add(ARGV_ENV_HEADER_WORDS)
        .and_then(|end| msg.words().get(first_word..end));
    let expected = match delivered
    {
        Some(&[args_bytes, args_count, env_bytes, env_count]) => Ok(ArgvEnvHeader {
            args_bytes,
            args_count,
            env_bytes,
            env_count,
        }),
        _ => Err(ArgvEnvRefusal::MissingHeader),
    };
    assert_eq!(
        decode_header(msg, first_word),
        expected,
        "a header was read from other words, or refused, against its delivery"
    );
}

/// [`decode_memory_max`] of `msg` at `first_word` gives no max without
/// `CREATE_MEMORY_MAX`, whatever the words; with it, the word at
/// `first_word`, or four words later with `CREATE_ARGV_ENV`, at any value,
/// when the request delivered that word, and refuses the request as
/// [`BudgetRefusal::MissingMax`] otherwise.
pub(crate) fn memory_max_holds(msg: &IpcMessage, first_word: usize)
{
    let after = if msg.label & CREATE_ARGV_ENV == 0
    {
        0
    }
    else
    {
        ARGV_ENV_HEADER_WORDS
    };
    let delivered = first_word
        .checked_add(after)
        .and_then(|at| msg.words().get(at).copied());
    let expected = if msg.label & CREATE_MEMORY_MAX == 0
    {
        Ok(None)
    }
    else
    {
        delivered.map(Some).ok_or(BudgetRefusal::MissingMax)
    };
    assert_eq!(
        decode_memory_max(msg, first_word),
        expected,
        "a memory max was read from another word, or refused, against its delivery"
    );
}

/// [`checked_total`] of `header` is the exact sum of its two lengths when a
/// `u64` holds it, neither the region nor the cap is shorter, and neither
/// blob counts more strings than it has bytes, and otherwise the refusal of
/// the first of those checks to fail: the sum, the region, the cap, the
/// counts.
pub(crate) fn total_holds(header: ArgvEnvHeader, cap_bytes: u64, region_bytes: u64)
{
    let sum = u128::from(header.args_bytes).saturating_add(u128::from(header.env_bytes));
    let result = checked_total(header, cap_bytes, region_bytes);
    if sum > u128::from(u64::MAX)
    {
        assert_eq!(result, Err(ArgvEnvRefusal::LengthOverflow));
    }
    else if sum > u128::from(region_bytes)
    {
        assert_eq!(result, Err(ArgvEnvRefusal::PastRegion));
    }
    else if sum > u128::from(cap_bytes)
    {
        assert_eq!(result, Err(ArgvEnvRefusal::PastCap));
    }
    else if header.args_count > header.args_bytes || header.env_count > header.env_bytes
    {
        assert_eq!(result, Err(ArgvEnvRefusal::Malformed));
    }
    else
    {
        assert_eq!(result.map(u128::from), Ok(sum), "a total is not the sum");
    }
}

/// An [`ArgvEnvTally`] of `header`, fed `stream` in chunks of `chunk` bytes (at
/// least 1), accepts exactly when the stream holds every byte the header
/// declares and each blob holds its declared count of NULs, a nonempty one
/// ending in a NUL, whatever follows the blobs; it then names the process by
/// the first string of the argv blob, cut at `NAME_MAX` bytes. It refuses
/// every other stream as [`ArgvEnvRefusal::Malformed`].
pub(crate) fn tally_holds(header: ArgvEnvHeader, stream: &[u8], chunk: usize)
{
    let mut tally = ArgvEnvTally::new(header);
    for piece in stream.chunks(chunk.max(1))
    {
        tally.feed(piece);
    }
    let result = tally.finish();
    let blobs = usize::try_from(header.args_bytes)
        .ok()
        .and_then(|len| stream.split_at_checked(len))
        .and_then(|(args, rest)| {
            let len = usize::try_from(header.env_bytes).ok()?;
            Some((args, rest.get(..len)?))
        });
    let whole =
        |blob: &[u8], count: u64| nuls(blob) == count && blob.last().is_none_or(|&last| last == 0);
    let accepted =
        blobs.filter(|(args, env)| whole(args, header.args_count) && whole(env, header.env_count));
    assert_eq!(
        result.err(),
        accepted.is_none().then_some(ArgvEnvRefusal::Malformed),
        "blobs were accepted, or refused, against their header"
    );
    if let (Ok(name), Some((args, _))) = (result, accepted)
    {
        name_is(name.as_bytes(), args);
    }
}

/// `name` is the bytes of `args` before its first NUL, at most `NAME_MAX` of
/// them.
fn name_is(name: &[u8], args: &[u8])
{
    let mut len = 0usize;
    for &byte in args.iter().take(NAME_MAX)
    {
        if byte == 0
        {
            break;
        }
        assert_eq!(name.get(len), Some(&byte), "a byte of the name was misread");
        len = len.saturating_add(1);
    }
    assert_eq!(name.len(), len, "the name ends elsewhere than its string");
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The checked-in inputs of the fuzz target `procmgr-create` of the
    /// `kinds` given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/procmgr-create");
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

    // Defect caught: a decoder change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/procmgr-create/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_decoder_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(
            !inputs.is_empty(),
            "no checked-in input under fuzz/procmgr-create"
        );
        for bytes in &inputs
        {
            create_request_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach an accepted request or one of
    // the refusals (a word moved by an edit, say), so the fuzz target starts
    // without the path behind it.
    #[test]
    fn the_seeds_reach_an_accepted_request_and_every_refusal()
    {
        let mut answers = Vec::new();
        let mut maxes = Vec::new();
        for bytes in fuzz_inputs(&["seeds"])
        {
            let request = Request::read(&bytes);
            maxes.push(decode_memory_max(&request.msg, request.first_word));
            answers.push(
                decode_header(&request.msg, request.first_word).and_then(|header| {
                    checked_total(header, request.cap_bytes, request.region_bytes)?;
                    let mut tally = ArgvEnvTally::new(header);
                    tally.feed(request.blobs);
                    tally.finish().map(|_| ())
                }),
            );
        }
        for answer in [
            Ok(()),
            Err(ArgvEnvRefusal::MissingHeader),
            Err(ArgvEnvRefusal::LengthOverflow),
            Err(ArgvEnvRefusal::PastRegion),
            Err(ArgvEnvRefusal::PastCap),
            Err(ArgvEnvRefusal::Malformed),
        ]
        {
            assert!(answers.contains(&answer), "no seed reaches {answer:?}");
        }
        for max in [Ok(None), Ok(Some(33)), Err(BudgetRefusal::MissingMax)]
        {
            assert!(maxes.contains(&max), "no seed reaches {max:?}");
        }
    }

    // Defect caught: seeds that reach no split with each cap the layout names,
    // no interpreter's directory, or no refusal of a null tail cap, so the
    // fuzz target starts without the paths behind them.
    #[test]
    fn the_seeds_reach_every_role_of_a_creates_caps()
    {
        let inputs = fuzz_inputs(&["seeds"]);
        let requests: Vec<Request<'_>> = inputs.iter().map(|bytes| Request::read(bytes)).collect();
        let split = |request: &Request<'_>, f: fn(CreateCaps<'_>) -> bool| {
            let tail = CreateTailCaps::of_create(request.msg.label);
            split_create_caps(request.caps(), tail).is_some_and(f)
        };
        assert!(
            requests
                .iter()
                .any(|r| split(r, |s| s.charge != 0 && s.snapshot != 0 && s.relay != 0)),
            "no seed carries every tail cap of a restore"
        );
        assert!(
            requests.iter().any(|r| {
                split_app_caps(r.caps(), r.msg.label).is_some_and(|(interpreter, s)| {
                    interpreter != 0 && s.argv_env != 0 && s.relay != 0
                })
            }),
            "no seed carries an interpreter's directory before its tail caps"
        );
        assert!(
            requests.iter().any(|r| {
                r.msg.label & CREATE_DEATH_RELAY != 0
                    && r.caps().last() == Some(&0)
                    && !split(r, |_| true)
            }),
            "no seed carries a null relay"
        );
    }
}
