// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/svcmgr.rs

//! svcmgr's protocol, and the stop protocol its sources serve: svcmgr gates a
//! request by the table of the endpoint it came on ([`svcmgr_labels::TABLE`],
//! [`svcmgr_labels::STOP_TABLE`]) and reads a client's name
//! ([`unpack_named_request`]), and a stop holder reads svcmgr's stop-source
//! list ([`unpack_stop_source`]) and a stop source's candidates
//! ([`unpack_candidate`]).

use super::{Input, WORD, byte, packs_name, same_bytes, same_words};
use crate::stop_labels::{
    CANDIDATE_WORDS, Candidate, HEADER_WORDS, LIST_CANDIDATES_PAGE, pack_candidate,
    unpack_candidate,
};
use crate::svcmgr_labels::{
    LIST_STOP_SOURCES_PAGE, NAME_MAX, NAME_WORDS, STOP_SOURCE_WORDS, STOP_SOURCES_HEADER_WORDS,
    pack_name, pack_stop_source, unpack_exact_name, unpack_name, unpack_name_block,
    unpack_named_request, unpack_stop_source,
};
use crate::{memhog_labels, restart_probe_labels, stopsrc_labels, svcmgr_labels};

/// The checks of svcmgr's protocol, of the stop protocol and of the fixtures
/// svcmgr supervises on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    let data = input.data();
    input.gate_holds(&svcmgr_labels::TABLE);
    input.gate_holds(&svcmgr_labels::STOP_TABLE);
    input.gate_holds(&stopsrc_labels::TABLE);
    input.gate_holds(&memhog_labels::TABLE);
    input.gate_holds(&restart_probe_labels::TABLE);
    named_request_holds(input.label(), data);
    name_block_words_hold(data);
    pack_holds(input.body());
    for len in 0..=NAME_MAX.saturating_add(1)
    {
        name_holds(data, len);
        name_round_trip_holds(data, len);
        exact_name_holds(data, len);
    }
    for index in 0..=LIST_STOP_SOURCES_PAGE
    {
        stop_source_holds(data, index);
        stop_source_round_trip_holds(data, index);
    }
    for index in 0..=LIST_CANDIDATES_PAGE
    {
        candidate_holds(data, index);
        candidate_round_trip_holds(data, index);
    }
}

/// [`unpack_name`] reads a `len`-byte name from `words`, byte `i` from byte
/// `i % 8` of word `i / 8`, zero-padded to [`NAME_MAX`]; it refuses a length
/// of 0 or past [`NAME_MAX`] and words too few for the length.
pub(crate) fn name_holds(words: &[u64], len: usize)
{
    let got = unpack_name(words, len);
    let taken = (1..=NAME_MAX).contains(&len) && words.len() >= len.div_ceil(WORD);
    let Some(name) = got
    else
    {
        assert!(!taken, "a well-formed name was refused");
        return;
    };
    assert!(taken, "an ill-formed name was taken");
    for (w, chunk) in name.chunks(WORD).enumerate()
    {
        let word = words.get(w).copied().unwrap_or(0);
        for (j, &b) in chunk.iter().enumerate()
        {
            let i = w.saturating_mul(WORD).saturating_add(j);
            let expected = if i < len { byte(word, j) } else { 0 };
            assert_eq!(b, expected, "a name's bytes were misread");
        }
    }
}

/// Whether `words` are exactly the words of a `len`-byte name: a length of 1
/// to [`NAME_MAX`], its words and no more, and every byte past it zero.
fn exactly_named(words: &[u64], len: usize) -> bool
{
    (1..=NAME_MAX).contains(&len)
        && words.len() == len.div_ceil(WORD)
        && words.iter().enumerate().all(|(w, &word)| {
            (0..WORD).all(|j| w.saturating_mul(WORD).saturating_add(j) < len || byte(word, j) == 0)
        })
}

/// Whether `got`, a name decoder's answer, is the `len`-byte name `words` are
/// exactly ([`exactly_named`]), with its length, each eight bytes of it one
/// word and zero past the last; or a refusal when they are no such name.
fn reads_exact_name(got: Option<([u8; NAME_MAX], usize)>, words: &[u64], len: usize) -> bool
{
    let Some((name, got_len)) = got
    else
    {
        return !exactly_named(words, len);
    };
    exactly_named(words, len)
        && got_len == len
        && name
            .chunks(WORD)
            .enumerate()
            .all(|(w, chunk)| same_bytes(chunk, &words.get(w).copied().unwrap_or(0).to_le_bytes()))
}

/// [`unpack_exact_name`] reads a `len`-byte name from words that are exactly
/// the name's, and refuses any other ([`reads_exact_name`]).
pub(crate) fn exact_name_holds(words: &[u64], len: usize)
{
    let got = unpack_exact_name(words, len).map(|name| (name, len));
    assert!(reads_exact_name(got, words, len), "a name was misread");
}

/// [`unpack_named_request`] reads the name of a request of label `label` from
/// words that are exactly the name's at the length in the label's bits 16 to
/// 31, and refuses any other ([`reads_exact_name`]).
pub(crate) fn named_request_holds(label: u64, words: &[u64])
{
    let len = usize::from(u16::from_le_bytes([byte(label, 2), byte(label, 3)]));
    assert!(
        reads_exact_name(unpack_named_request(label, words), words, len),
        "a request's name was misread"
    );
}

/// [`unpack_name_block`] reads a name block's name from the words after its
/// first, which are exactly the name's at the length the first holds, and
/// refuses any other block ([`reads_exact_name`]) and one with no length word.
pub(crate) fn name_block_words_hold(words: &[u64])
{
    let got = unpack_name_block(words);
    let holds = match words.split_first()
    {
        None => got.is_none(),
        Some((&len, name)) =>
        {
            usize::try_from(len).map_or(got.is_none(), |len| reads_exact_name(got, name, len))
        }
    };
    assert!(holds, "a name block was misread");
}

/// A name [`unpack_name`] reads, which [`name_holds`] holds to its
/// contract, [`pack_name`] packs to the words it was read from, the bytes
/// past its length zero.
pub(crate) fn name_round_trip_holds(words: &[u64], len: usize)
{
    let Some(name) = unpack_name(words, len)
    else
    {
        return;
    };
    let mut packed = [0u64; NAME_WORDS];
    assert_eq!(
        pack_name(name.get(..len).unwrap_or_default(), &mut packed),
        Some(len.div_ceil(WORD)),
        "a name packed to another length"
    );
    for (w, &got) in packed.iter().enumerate()
    {
        // The bytes of word `w` the name holds; the rest pack as zero.
        let held = len.saturating_sub(w.saturating_mul(WORD)).min(WORD);
        let mask = u32::try_from(WORD.saturating_sub(held).saturating_mul(8))
            .ok()
            .and_then(|shift| u64::MAX.checked_shr(shift))
            .unwrap_or(0);
        assert_eq!(
            got,
            words.get(w).copied().unwrap_or(0) & mask,
            "a name does not round-trip"
        );
    }
}

/// [`pack_name`] refuses a name past [`NAME_MAX`], leaving its words zero, and
/// packs every other into its words, byte `i` at byte `i % 8` of word `i / 8`,
/// the bytes past it zero.
pub(crate) fn pack_holds(name: &[u8])
{
    let mut packed = [u64::MAX; NAME_WORDS];
    let got = pack_name(name, &mut packed);
    if name.len() > NAME_MAX
    {
        assert_eq!(got, None, "an over-long name was packed");
        assert!(
            packed.iter().all(|&w| w == 0),
            "a refused name left its words set"
        );
        return;
    }
    assert_eq!(
        got,
        Some(name.len().div_ceil(WORD)),
        "a name packed to another length"
    );
    for (i, &w) in packed.iter().enumerate()
    {
        for (j, &b) in w.to_le_bytes().iter().enumerate()
        {
            let at = i.saturating_mul(WORD).saturating_add(j);
            assert_eq!(
                b,
                name.get(at).copied().unwrap_or(0),
                "a name was mispacked"
            );
        }
    }
}

/// Whether two read stop sources are the same: the class, the length and the
/// name's bytes, compared a word at a time.
fn same_entry(
    a: Option<(u64, [u8; NAME_MAX], usize)>,
    b: Option<(u64, [u8; NAME_MAX], usize)>,
) -> bool
{
    match (a, b)
    {
        (None, None) => true,
        (Some((class_a, name_a, len_a)), Some((class_b, name_b, len_b))) =>
        {
            class_a == class_b && len_a == len_b && same_bytes(&name_a, &name_b)
        }
        _ => false,
    }
}

/// [`unpack_stop_source`] reads entry `index` of a `LIST_STOP_SOURCES` reply
/// as the [`STOP_SOURCE_WORDS`] words after the two header words and `index`
/// entries: the class, the name's length and the name; it refuses an index at
/// or past the count `words[0]`, an entry not all in `words` and a name
/// [`unpack_name`] refuses.
pub(crate) fn stop_source_holds(words: &[u64], index: usize)
{
    let got = unpack_stop_source(words, index);
    let count = words.first().copied().unwrap_or(0);
    let entry = index
        .checked_mul(STOP_SOURCE_WORDS)
        .and_then(|i| i.checked_add(STOP_SOURCES_HEADER_WORDS))
        .and_then(|base| words.get(base..)?.get(..STOP_SOURCE_WORDS));
    let expected = entry
        .filter(|_| u64::try_from(index).is_ok_and(|i| i < count))
        .and_then(|e| {
            let len = usize::try_from(*e.get(1)?).ok()?;
            let name = unpack_name(e.get(2..)?, len)?;
            Some((*e.first()?, name, len))
        });
    assert!(same_entry(got, expected), "a stop source was misread");
}

/// A stop source [`unpack_stop_source`] reads, which [`stop_source_holds`]
/// holds to its contract, [`pack_stop_source`] writes to an entry that reads
/// the same.
pub(crate) fn stop_source_round_trip_holds(words: &[u64], index: usize)
{
    let got = unpack_stop_source(words, index);
    let Some((class, name, len)) = got
    else
    {
        return;
    };
    let mut out = [0u64; STOP_SOURCES_HEADER_WORDS + STOP_SOURCE_WORDS];
    assert!(
        pack_stop_source(&mut out, 0, class, name.get(..len).unwrap_or_default()),
        "a stop source did not fit its entry"
    );
    if let Some(count) = out.first_mut()
    {
        *count = 1;
    }
    assert!(
        same_entry(unpack_stop_source(&out, 0), got),
        "a stop source does not round-trip"
    );
}

/// Whether two read candidates are the same, their names compared a word at
/// a time.
fn same_candidate(a: Option<Candidate>, b: Option<Candidate>) -> bool
{
    match (a, b)
    {
        (None, None) => true,
        (Some(a), Some(b)) =>
        {
            (a.key, a.rank, a.pages, a.len) == (b.key, b.rank, b.pages, b.len)
                && same_bytes(&a.name, &b.name)
        }
        _ => false,
    }
}

/// [`unpack_candidate`] reads entry `index` of a `LIST_CANDIDATES` reply as
/// the [`CANDIDATE_WORDS`] words after the [`HEADER_WORDS`] header words and
/// `index` entries: the key, the rank, the pages, the name's length and the
/// name; it refuses an index at or past the count `words[0]`, an entry not
/// all in `words` and a name [`unpack_name`] refuses.
pub(crate) fn candidate_holds(words: &[u64], index: usize)
{
    let count = words.first().copied().unwrap_or(0);
    let expected = index
        .checked_mul(CANDIDATE_WORDS)
        .and_then(|i| i.checked_add(HEADER_WORDS))
        .and_then(|base| words.get(base..)?.get(..CANDIDATE_WORDS))
        .filter(|_| u64::try_from(index).is_ok_and(|i| i < count))
        .and_then(|e| {
            let len = usize::try_from(*e.get(3)?).ok()?;
            Some(Candidate {
                key: *e.first()?,
                rank: *e.get(1)?,
                pages: *e.get(2)?,
                name: unpack_name(e.get(4..)?, len)?,
                len,
            })
        });
    assert!(
        same_candidate(unpack_candidate(words, index), expected),
        "a stop candidate was misread"
    );
}

/// A candidate [`unpack_candidate`] reads, which [`candidate_holds`] holds
/// to its contract, [`pack_candidate`] writes as entry 0 into the words that
/// contract reads it from: the key, the rank, the pages, the length and the
/// name's words after the header; so, by that contract, the entry reads the
/// same.
pub(crate) fn candidate_round_trip_holds(words: &[u64], index: usize)
{
    let Some(c) = unpack_candidate(words, index)
    else
    {
        return;
    };
    let mut out = [0u64; HEADER_WORDS + CANDIDATE_WORDS];
    assert!(
        pack_candidate(
            &mut out,
            0,
            c.key,
            c.rank,
            c.pages,
            c.name.get(..c.len).unwrap_or_default()
        ),
        "a stop candidate did not fit its entry"
    );
    let entry = out.get(HEADER_WORDS..).unwrap_or_default();
    assert!(
        same_words(
            entry.get(..4).unwrap_or_default(),
            &[c.key, c.rank, c.pages, c.len as u64]
        ) && packs_name(entry.get(4..).unwrap_or_default(), &c.name),
        "a stop candidate does not round-trip"
    );
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::{badged_seeds, reach, seed_messages};
    use crate::IpcMessage;
    use crate::gate::gate_with;
    use crate::stop_labels::unpack_candidate;
    use crate::{memhog_labels, restart_probe_labels, stopsrc_labels, svcmgr_labels};

    // Defect caught: no seed that reaches a row of svcmgr's table with a name
    // its decoder reads, or a row of a fixture's, so the search starts from no
    // input past the refusal.
    #[test]
    fn the_seeds_reach_each_table_and_a_name()
    {
        assert!(badged_seeds().iter().any(|msg| {
            gate_with(&svcmgr_labels::TABLE, msg, |_| {}).is_ok_and(|request| {
                svcmgr_labels::unpack_named_request(request.label(), request.words()).is_some()
            })
        }));
        assert!(reach(&svcmgr_labels::STOP_TABLE));
        assert!(reach(&stopsrc_labels::TABLE));
        assert!(reach(&memhog_labels::TABLE));
        assert!(reach(&restart_probe_labels::TABLE));
    }

    // Defect caught: seeds that no longer reach a stop source's candidate (a
    // changed format leaves each refused at its first check), so the search
    // starts from no input past that refusal.
    #[test]
    fn the_seeds_reach_a_candidate()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(&|_, d| unpack_candidate(d, 0).is_some()));
    }
}
