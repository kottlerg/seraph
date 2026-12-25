// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/bootstrap.rs

//! A creator's bootstrap rounds (`crate::bootstrap`): a child reads its round
//! ([`round_holds`]), its named round ([`named_round_holds`]) and the
//! positional slots of a round or window ([`spread_holds`]), and a creator a
//! child's request ([`request_refusal_holds`]).

use syscall_abi::{FAULT_LABEL, FAULT_REPLY_KILL, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

use super::{Input, byte, same_words};
use crate::bootstrap::{
    self, BootstrapRound, NameTable, NamedWindow, SlotAccumulator, request_refusal, round_of,
    spread_slots, unpack_named, unpack_slots,
};
use crate::gate::REQUEST_REFUSED;
use crate::{IpcMessage, bootstrap_errors};

/// The checks of the bootstrap rounds on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    let msg = input.message();
    bootstrap_rounds_hold(msg, input.datum(0), input.shape(), input.caps());
    input.gate_holds(&bootstrap::TABLE);
    request_refusal_holds(msg, u64::from(input.shape_byte(3)));
    spread_holds(input.caps(), input.datum(0));
}

/// [`round_of`] reads a creator's reply to [`bootstrap::REQUEST`]: the low
/// byte of the label is the base, bits 8 to 15 the cap count and bits 16 to
/// 23 the data word count it declares. A base other than `MORE` or `DONE`
/// is the creator's code, returned as it is; a declared cap count that is not
/// the delivered one, or a declared word count past `MSG_DATA_WORDS_MAX`, is
/// `INVALID`; and else the round holds the delivered caps and words, as many
/// valid words as both counts allow, and `done` for `DONE`. The round's
/// positional slots are checked as [`slots_of_round_holds`] states them.
pub(crate) fn round_holds(reply: &IpcMessage)
{
    let base = reply.label & 0xFF;
    let declared_caps = (reply.label >> 8) & 0xFF;
    let declared_words = (reply.label >> 16) & 0xFF;
    let got = round_of(reply);
    if base != bootstrap::MORE && base != bootstrap::DONE
    {
        assert!(
            got.as_ref().err() == Some(&base),
            "a refused round's code was misread"
        );
        return;
    }
    let caps = reply.caps();
    let words = reply.words();
    if u64::try_from(caps.len()).ok() != Some(declared_caps)
        || declared_words > u64::try_from(MSG_DATA_WORDS_MAX).unwrap_or(u64::MAX)
    {
        assert!(
            got.as_ref().err() == Some(&bootstrap_errors::INVALID),
            "a round whose label disagrees with its payload was taken"
        );
        return;
    }
    assert!(got.is_ok(), "a well-formed round was refused");
    if let Ok(round) = got
    {
        assert!(
            round.cap_count == caps.len()
                && same_words(round.caps.get(..round.cap_count).unwrap_or_default(), caps),
            "a round's caps were misread"
        );
        assert!(
            same_words(round.data.get(..words.len()).unwrap_or_default(), words),
            "a round's words were misread"
        );
        let valid = usize::try_from(declared_words)
            .unwrap_or(usize::MAX)
            .min(words.len());
        assert_eq!(round.data_words, valid, "a round's word count was misread");
        assert_eq!(
            round.done,
            base == bootstrap::DONE,
            "a round's last flag was misread"
        );
        slots_of_round_holds(&round);
    }
}

/// [`unpack_slots`] spreads a round's caps by the presence word in its
/// `data[0]`: `INVALID` for a round with no valid data word, and else as
/// [`spread_holds`] states it.
fn slots_of_round_holds(round: &BootstrapRound)
{
    let caps = round.caps.get(..round.cap_count).unwrap_or_default();
    match round.data.get(..round.data_words).and_then(<[u64]>::first)
    {
        None => assert!(
            same_spread(unpack_slots(round), Err(bootstrap_errors::INVALID)),
            "a round with no presence word was spread"
        ),
        Some(&presence) => assert!(
            same_spread(unpack_slots(round), spread_expected(caps, presence)),
            "a round's slots were misspread"
        ),
    }
}

/// The slots `caps` fill by `presence`: `INVALID` when `presence` sets a
/// bit at or above `MSG_CAP_SLOTS_MAX` or names a number of caps other than
/// `caps` holds; else slot `i` takes the next cap when bit `i` is set and
/// is `0` otherwise.
fn spread_expected(caps: &[u64], presence: u64) -> Result<[u64; MSG_CAP_SLOTS_MAX], u64>
{
    let set = usize::try_from(presence.count_ones()).unwrap_or(usize::MAX);
    if presence >> MSG_CAP_SLOTS_MAX != 0 || set != caps.len()
    {
        return Err(bootstrap_errors::INVALID);
    }
    let mut slots = [0u64; MSG_CAP_SLOTS_MAX];
    let mut taken = 0usize;
    for (i, slot) in slots.iter_mut().enumerate()
    {
        if (presence >> i) & 1 == 1
        {
            *slot = caps.get(taken).copied().unwrap_or(0);
            taken = taken.saturating_add(1);
        }
    }
    Ok(slots)
}

/// Whether two spreads agree, compared a slot at a time, so a bounded
/// proof unwinds no comparison of the whole array.
fn same_spread(
    a: Result<[u64; MSG_CAP_SLOTS_MAX], u64>,
    b: Result<[u64; MSG_CAP_SLOTS_MAX], u64>,
) -> bool
{
    match (a, b)
    {
        (Ok(a), Ok(b)) => same_words(&a, &b),
        (Err(a), Err(b)) => a == b,
        _ => false,
    }
}

/// [`spread_slots`] spreads `caps` by `presence` as [`spread_expected`]
/// states it, and a [`SlotAccumulator`] of 6 slots given the same window
/// twice fills slots 0 to 3 from the first and 4 and 5 from the second,
/// handing the second window's caps past slot 5 to its overflow in order,
/// or records nothing and hands nothing over for a window that does not
/// spread.
pub(crate) fn spread_holds(caps: &[u64], presence: u64)
{
    let expected = spread_expected(caps, presence);
    assert!(
        same_spread(spread_slots(caps, presence), expected),
        "a window was misspread"
    );

    let mut acc = SlotAccumulator::<6>::new();
    let mut spilled = [0u64; MSG_CAP_SLOTS_MAX];
    let mut spills = 0usize;
    let first = acc.push(caps, presence, |cap| {
        if let Some(place) = spilled.get_mut(spills)
        {
            *place = cap;
        }
        spills = spills.saturating_add(1);
    });
    let second = acc.push(caps, presence, |cap| {
        if let Some(place) = spilled.get_mut(spills)
        {
            *place = cap;
        }
        spills = spills.saturating_add(1);
    });
    match expected
    {
        Err(code) =>
        {
            assert!(
                first == Err(code) && second == Err(code),
                "a bad window was pushed"
            );
            assert!(
                spills == 0 && acc.slots().iter().all(|&slot| slot == 0),
                "a bad window filled a slot or spilled a cap"
            );
        }
        Ok(window) =>
        {
            assert!(first.is_ok() && second.is_ok(), "a good window was refused");
            let slots = acc.slots();
            let [w0, w1, w2, w3] = window;
            assert!(
                same_words(slots, &[w0, w1, w2, w3, w0, w1]),
                "a window landed in the wrong slots"
            );
            let past: [u64; 2] = [w2, w3];
            let mut expect_spill = past.iter().copied().filter(|&cap| cap != 0);
            let (a, b) = (expect_spill.next(), expect_spill.next());
            let wanted = usize::from(a.is_some()).saturating_add(usize::from(b.is_some()));
            assert!(
                spills == wanted
                    && a.is_none_or(|cap| spilled.first() == Some(&cap))
                    && b.is_none_or(|cap| spilled.get(1) == Some(&cap)),
                "a cap past the slots was lost or misordered"
            );
        }
    }
}

/// [`request_refusal`] answers a bootstrap request: nothing for one
/// [`bootstrap::TABLE`] admits on `expected_badge`, `NO_CHILD` for one it
/// admits on another badge, and the gate's refusal, each capability deleted,
/// for every other message; the code beside it is `NO_CHILD` for a badge other
/// than `expected_badge` and `INVALID` otherwise. The table's own decisions
/// are [`super::request_gate_holds`]'s.
pub(crate) fn request_refusal_holds(request: &IpcMessage, expected_badge: u64)
{
    let admitted = request.label == bootstrap::REQUEST
        && request.badge >> 60 == 0
        && request.word_count() == 0
        && request.caps().is_empty();
    let expected_child = request.badge == expected_badge;
    let mut deleted = 0usize;
    let refusal = request_refusal(request, expected_badge, |_| {
        deleted = deleted.saturating_add(1);
    });
    assert!(
        refusal.is_none() == (admitted && expected_child),
        "a bootstrap request was misjudged"
    );
    let refused_caps = if admitted { 0 } else { request.caps().len() };
    assert!(
        deleted == refused_caps,
        "a refused bootstrap request's capabilities were not each deleted"
    );
    let Some((reply, code)) = refusal
    else
    {
        return;
    };
    let expected_code = if expected_child
    {
        bootstrap_errors::INVALID
    }
    else
    {
        bootstrap_errors::NO_CHILD
    };
    assert!(
        code == expected_code,
        "a bootstrap request failed its round with another code"
    );
    let expected_reply = if admitted
    {
        bootstrap_errors::NO_CHILD
    }
    else if request.label == FAULT_LABEL
    {
        FAULT_REPLY_KILL
    }
    else
    {
        REQUEST_REFUSED
    };
    assert!(
        reply.label == expected_reply && reply.caps().is_empty(),
        "a bootstrap request was answered another refusal"
    );
}

/// [`unpack_named`] reads a named round as [`bootstrap::pack_named`] states
/// its format: byte `i` of `data[0]` the length of name `i`, from 1 to
/// [`bootstrap::NAME_MAX`] for each delivered cap and `0` past them, then
/// the names' bytes, each visible ASCII, 8 to a word little-endian, the rest
/// of the last word zero, in exactly `1 + ceil(total / 8)` words; any other
/// round is `INVALID`. A round it reads names each delivered cap in order,
/// packs back to the same words, and to the same caps with a stand-in for
/// each cap of `0` ([`named_pack_holds`]), and fills a table as
/// [`named_table_holds`] states. A delivered cap of `0`, the handle the
/// kernel delivers for a cap a revoke freed in transfer, is read and named
/// like any other, though no pack makes it.
pub(crate) fn named_round_holds(reply: &IpcMessage)
{
    if let Ok(round) = round_of(reply)
    {
        named_of_round_holds(&round);
    }
}

/// The read of [`named_round_holds`] alone: [`unpack_named`] reads every
/// round as that format states, without the pack back and the table, which
/// [`named_pack_round_trip_holds`] proves for small names.
#[cfg(kani)]
pub(crate) fn named_read_holds(reply: &IpcMessage)
{
    if let Ok(round) = round_of(reply)
    {
        let _ = named_read_of_round(&round);
    }
}

/// A creator's rounds: [`round_holds`] and [`named_round_holds`] on `msg`,
/// and [`named_pack_round_trip_holds`] on its `caps`, each named by a slot
/// of 2 bytes of `word` cut to the length from 0 to 2 that `shape`'s top
/// byte gives it, or by the whole word for a length of 3, so an empty name,
/// which the pack refuses, is reached too.
fn bootstrap_rounds_hold(msg: &IpcMessage, word: u64, shape: u64, caps: &[u64])
{
    round_holds(msg);
    named_round_holds(msg);
    let bytes = word.to_le_bytes();
    let mut names: [&[u8]; MSG_CAP_SLOTS_MAX] = [&[]; MSG_CAP_SLOTS_MAX];
    let mut lengths = byte(shape, 7);
    for (name, slot) in names.iter_mut().zip(bytes.chunks(2))
    {
        *name = slot.get(..usize::from(lengths & 3)).unwrap_or(&bytes);
        lengths >>= 2;
    }
    named_pack_round_trip_holds(names.get(..caps.len()).unwrap_or_default(), caps);
}

/// [`bootstrap::pack_named`] packs `names` and `caps` exactly when they
/// pair one to one, hold at most `MSG_CAP_SLOTS_MAX` entries, every cap is
/// non-zero and every name [`bootstrap::valid_name`]; the round a child
/// receives for a packed round reads back to the same entries in order, as
/// [`named_round_holds`] states the read.
pub(crate) fn named_pack_round_trip_holds(names: &[&[u8]], caps: &[u64])
{
    let valid = names.len() == caps.len()
        && caps.len() <= MSG_CAP_SLOTS_MAX
        && caps.iter().all(|&cap| cap != 0)
        && names.iter().all(|name| bootstrap::valid_name(name));
    let packed = bootstrap::pack_named(names, caps);
    assert!(
        packed.is_some() == valid,
        "a named round was packed or refused wrongly"
    );
    let Some(packed) = packed
    else
    {
        return;
    };
    let mut round = BootstrapRound {
        caps: [0; MSG_CAP_SLOTS_MAX],
        cap_count: packed.caps().len(),
        data: [0; MSG_DATA_WORDS_MAX],
        data_words: packed.data().len(),
        done: true,
    };
    for (dst, &cap) in round.caps.iter_mut().zip(packed.caps())
    {
        *dst = cap;
    }
    for (dst, &word) in round.data.iter_mut().zip(packed.data())
    {
        *dst = word;
    }
    let window = named_read_of_round(&round);
    assert!(
        window.is_some_and(|window| {
            window.len() == names.len()
                && names
                    .iter()
                    .zip(caps)
                    .enumerate()
                    .all(|(i, (&name, &cap))| window.entry(i) == Some((name, cap)))
        }),
        "a packed named round does not read back to its entries"
    );
}

/// [`named_table_holds`] on the window of `names[i]` naming `caps[i]`.
#[cfg(kani)]
pub(crate) fn named_table_of_holds(names: &[&[u8]], caps: &[u64])
{
    if let Some(window) = NamedWindow::of(names, caps)
    {
        named_table_holds(&window, names, caps);
    }
}

/// [`named_round_holds`] on a received `round`.
fn named_of_round_holds(round: &BootstrapRound)
{
    let Some(window) = named_read_of_round(round)
    else
    {
        return;
    };
    let caps = round.caps.get(..round.cap_count).unwrap_or_default();
    let words = round.data.get(..round.data_words).unwrap_or_default();
    let mut names: [&[u8]; MSG_CAP_SLOTS_MAX] = [&[]; MSG_CAP_SLOTS_MAX];
    for (slot, (name, _)) in names.iter_mut().zip(window.entries())
    {
        *slot = name;
    }
    let names = names.get(..window.len()).unwrap_or_default();
    named_pack_holds(names, caps, words);
    named_table_holds(&window, names, caps);
}

/// The read of [`named_round_holds`] on a received `round`: the window
/// [`unpack_named`] reads, checked against the format, or `None` for a
/// round it refuses as malformed.
fn named_read_of_round(round: &BootstrapRound) -> Option<NamedWindow>
{
    let caps = round.caps.get(..round.cap_count).unwrap_or_default();
    let words = round.data.get(..round.data_words).unwrap_or_default();
    let got = unpack_named(round);
    let Some(lengths) = named_lengths(caps, words)
    else
    {
        assert!(
            matches!(got, Err(bootstrap_errors::INVALID)),
            "a malformed named round was read"
        );
        return None;
    };
    assert!(got.is_ok(), "a well-formed named round was refused");
    let window = got.ok()?;
    assert_eq!(
        window.len(),
        caps.len(),
        "a named round's count was misread"
    );
    // Each slot: a delivered cap is named, by a name of its length, and no
    // entry lies past the delivered caps.
    for (i, &len) in lengths.iter().enumerate()
    {
        let read = match (window.entry(i), caps.get(i))
        {
            (Some((name, cap)), Some(&want)) => cap == want && name.len() == len,
            (None, None) => true,
            _ => false,
        };
        assert!(read, "a named round's entry was misread");
    }
    // One pass over the names' bytes: byte `j` is byte `k` of name `entry`.
    let total = lengths
        .iter()
        .fold(0usize, |sum, &len| sum.saturating_add(len));
    let (mut entry, mut k) = (0usize, 0usize);
    for j in 0..total
    {
        let name = window.entry(entry).map_or(&[][..], |(name, _)| name);
        assert!(
            name.get(k) == Some(&named_byte(words, j)),
            "a named round's name was misread"
        );
        k = k.saturating_add(1);
        if k >= name.len()
        {
            entry = entry.saturating_add(1);
            k = 0;
        }
    }
    Some(window)
}

/// [`bootstrap::pack_named`] packs the entries of a named round back to the
/// round's own words, and to its caps with a stand-in for each cap of `0`.
fn named_pack_holds(names: &[&[u8]], caps: &[u64], words: &[u64])
{
    // No pack sends a cap of `0`, which the kernel delivers for a cap freed
    // in transfer, so a stand-in packs in its place: the words do not depend
    // on the caps.
    let mut sent = [0u64; MSG_CAP_SLOTS_MAX];
    for (dst, &cap) in sent.iter_mut().zip(caps)
    {
        *dst = if cap == 0 { 1 } else { cap };
    }
    let sent = sent.get(..caps.len()).unwrap_or_default();
    assert!(
        bootstrap::pack_named(names, sent)
            .is_some_and(|p| same_words(p.caps(), sent) && same_words(p.data(), words)),
        "a named round does not pack back to itself"
    );
}

/// A table of two entries takes a named round's entries in order, the first
/// cap of each name until it is full, and hands every other cap back.
fn named_table_holds(window: &NamedWindow, names: &[&[u8]], caps: &[u64])
{
    let mut table = NameTable::<2>::new();
    let mut handed_back = 0usize;
    table.push(window, |_| handed_back = handed_back.saturating_add(1));
    let mut kept = 0usize;
    for (i, &name) in names.iter().enumerate()
    {
        let first = names.iter().position(|&other| other == name) == Some(i);
        if first && kept < 2
        {
            kept = kept.saturating_add(1);
            assert!(
                table.get(name) == caps.get(i).copied(),
                "a named table lost a name's first cap"
            );
        }
    }
    assert!(
        table.len() == kept && handed_back == caps.len().saturating_sub(kept),
        "a named table kept or handed back the wrong caps"
    );
}

/// The name lengths of a named round with `caps` delivered and `words`
/// valid, by the format [`named_round_holds`] states, or `None` for a
/// round that breaks it.
fn named_lengths(caps: &[u64], words: &[u64]) -> Option<[usize; MSG_CAP_SLOTS_MAX]>
{
    let first = *words.first()?;
    let mut lengths = [0usize; MSG_CAP_SLOTS_MAX];
    let mut total = 0usize;
    for i in 0..8usize
    {
        let len = usize::from(byte(first, i));
        if (i < caps.len()) != (len != 0) || len > bootstrap::NAME_MAX
        {
            return None;
        }
        if let Some(slot) = lengths.get_mut(i)
        {
            *slot = len;
        }
        total = total.saturating_add(len);
    }
    let name_words = words.len().saturating_sub(1);
    if name_words != total.div_ceil(8)
    {
        return None;
    }
    for j in 0..name_words.saturating_mul(8)
    {
        let b = named_byte(words, j);
        let fits = if j < total
        {
            (0x21..=0x7E).contains(&b)
        }
        else
        {
            b == 0
        };
        if !fits
        {
            return None;
        }
    }
    Some(lengths)
}

/// Byte `j` of the names a named round's `words` carry after its length
/// word, little-endian, or `0` past them.
fn named_byte(words: &[u64], j: usize) -> u8
{
    byte(
        words
            .get(1usize.saturating_add(j / 8))
            .copied()
            .unwrap_or(0),
        j % 8,
    )
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::seed_messages;
    use crate::IpcMessage;
    use crate::bootstrap::{self, request_refusal, round_of, unpack_named, unpack_slots};

    // Defect caught: seeds that no longer reach a bootstrap round, a child's
    // request or a named round of two capabilities (a changed format leaves
    // each refused at its first check), so the search starts from no input
    // past that refusal.
    #[test]
    fn the_seeds_reach_the_round_decoders()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(&|m, _| round_of(m).is_ok_and(|r| r.done
            && r.cap_count == 1
            && unpack_slots(&r).is_ok())));
        assert!(reaches(
            &|m, _| m.label == bootstrap::REQUEST && request_refusal(m, 0, |_| {}).is_none()
        ));
        assert!(reaches(
            &|m, _| round_of(m).is_ok_and(|r| unpack_named(&r).is_ok_and(|w| w.len() == 2))
        ));
    }
}
