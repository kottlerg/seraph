// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/drivers.rs

//! The device drivers' protocols: the request gates of the block, framebuffer,
//! input, RTC and serial drivers, of the two driver fixtures and of a kept
//! driver's control endpoint, the reads of a
//! byte write and of the framebuffer's colours, a serial client's reads of a
//! byte write's and of a byte read's reply, and an input client's reads of a
//! read's reply and of an event word ([`unpack_event`]).

use super::{Deleted, Input, carries_no_result, same, word_of};
use crate::gate::{REQUEST_REFUSED, gate_with};
use crate::keysym::{INPUT_MAX_EVENTS_PER_READ, pack_event, unpack_event};
use crate::{
    IpcMessage, blk_labels, driver_power_labels, fb_errors, fb_labels, input_errors, input_labels,
    rtc_labels, serial_errors, serial_labels, test_dma_labels, test_fault_labels,
};

/// The checks of the device drivers' protocols on `input`, each data word read
/// as an input event word and as the framebuffer's colours.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&blk_labels::TABLE);
    input.gate_holds(&fb_labels::TABLE);
    input.gate_holds(&input_labels::TABLE);
    input.gate_holds(&rtc_labels::TABLE);
    input.gate_holds(&serial_labels::TABLE);
    input.gate_holds(&serial_labels::RECEIVE_TABLE);
    input.gate_holds(&test_dma_labels::TABLE);
    input.gate_holds(&test_fault_labels::TABLE);
    input.gate_holds(&driver_power_labels::TABLE);
    let badged = IpcMessage {
        badge: input.badge(),
        ..*input.message()
    };
    serial_write_holds(&badged);
    serial_read_reply_holds(input.message());
    input_reply_holds(input.message());
    for len in [0, usize::from(input.message().label as u16), 512]
    {
        serial_write_reply_holds(input.message(), len);
    }
    fb_write_holds(&badged);
    for &word in input.data()
    {
        event_holds(word);
        attrs_holds(word);
    }
}

/// The bytes a byte write `msg` names (`serial_labels::SERIAL_WRITE_BYTES`,
/// `fb_labels::FB_WRITE_BYTES`): as many as bits 16 to 31 of its label say, from the front of its
/// data words; `None` when they carry fewer.
fn written(msg: &IpcMessage) -> Option<&[u8]>
{
    msg.data_bytes()
        .get(..usize::from((msg.label >> 16) as u16))
}

/// A write `got`, decoded of `msg`, is the bytes [`written`] names, or
/// `refusal` when the words carry fewer.
fn write_is_its_bytes(msg: &IpcMessage, got: Result<&[u8], u64>, refusal: u64)
{
    let expected = written(msg);
    assert!(
        got.is_ok() == expected.is_some(),
        "a write was read past its words, or one its words carry was refused"
    );
    match (got, expected)
    {
        (Ok(got), Some(expected)) => assert!(
            same(got, expected),
            "a write's bytes were not its label's length of its words"
        ),
        (Err(code), None) => assert!(code == refusal, "a short write was refused by another code"),
        (Ok(_), None) | (Err(_), Some(_)) => (),
    }
}

/// [`serial_labels::decode_write`] of `msg`, when the gate admits it as a
/// write, is the bytes [`written`] names and the label's bit 32.
pub(crate) fn serial_write_holds(msg: &IpcMessage)
{
    if let Ok(admitted) = gate_with(&serial_labels::TABLE, msg, |_| {})
        && admitted.op() == serial_labels::Op::Write
    {
        let write = serial_labels::decode_write(&admitted);
        write_is_its_bytes(msg, write.map(|w| w.bytes), serial_errors::BAD_LENGTH);
        assert!(
            write.is_ok_and(|w| w.sent == (msg.label >> 32 == 1)) || write.is_err(),
            "a write's wait was misread"
        );
    }
}

/// [`serial_labels::read_reply`] of `msg` is the bytes [`written`] names,
/// exactly when bits 0 to 15 and 32 to 63 of the label are zero, the reply
/// carries no capability and its words are as many as those bytes take; any
/// other reply carries no result ([`carries_no_result`]).
pub(crate) fn serial_read_reply_holds(msg: &IpcMessage)
{
    let mut deleted = Deleted::default();
    let got = serial_labels::read_reply_with(msg, |cap| deleted.note(cap));
    let len = usize::from((msg.label >> 16) as u16);
    let shaped = msg.label as u16 == 0
        && msg.label >> 32 == 0
        && msg.caps().is_empty()
        && msg.word_count() == len.div_ceil(super::WORD);
    match got
    {
        Ok(bytes) => assert!(
            shaped && deleted.count == 0 && written(msg).is_some_and(|b| same(bytes, b)),
            "a read's reply was taken that has another shape, or not as its bytes"
        ),
        Err(fault) =>
        {
            assert!(!shaped, "a read's reply of the stated shape was not taken");
            carries_no_result(msg, &[REQUEST_REFUSED], fault, &deleted);
        }
    }
}

/// [`serial_labels::write_reply`] of `msg`, the reply to a write of `len`
/// bytes, is `len` exactly for a bare success and the one word of a stall
/// exactly when it is at most `len` and the reply carries no capability; any
/// other reply carries no result ([`carries_no_result`]).
pub(crate) fn serial_write_reply_holds(msg: &IpcMessage, len: usize)
{
    let mut deleted = Deleted::default();
    let got = serial_labels::write_reply_with(msg, len, |cap| deleted.note(cap));
    let taken = match (msg.label, msg.word_count(), msg.caps().len())
    {
        (serial_errors::SUCCESS, 0, 0) => Some(len as u64),
        (serial_errors::STALLED, 1, 0) => Some(word_of(msg, 0)).filter(|&n| n <= len as u64),
        _ => None,
    };
    match got
    {
        Ok(count) => assert!(
            taken == Some(count as u64) && deleted.count == 0,
            "a write's reply was taken that has another shape, or as another count"
        ),
        Err(fault) =>
        {
            assert!(
                taken.is_none(),
                "a write's reply of the stated shape was not taken"
            );
            carries_no_result(
                msg,
                &[serial_errors::BAD_LENGTH, REQUEST_REFUSED],
                fault,
                &deleted,
            );
        }
    }
}

/// [`input_labels::read_reply`] of `msg` is the words after its first exactly
/// when they are 1 to [`INPUT_MAX_EVENTS_PER_READ`], as many as the first
/// says, in a success with no capability; any other reply carries no result
/// ([`carries_no_result`]).
pub(crate) fn input_reply_holds(msg: &IpcMessage)
{
    let mut deleted = Deleted::default();
    let got = input_labels::read_reply_with(msg, |cap| deleted.note(cap));
    let count = msg.word_count().saturating_sub(1);
    let shaped = msg.label == input_errors::SUCCESS
        && msg.caps().is_empty()
        && (1..=INPUT_MAX_EVENTS_PER_READ).contains(&count)
        && word_of(msg, 0) == count as u64;
    match got
    {
        Ok(events) => assert!(
            shaped
                && deleted.count == 0
                && events.len() == count
                && events.first().is_some_and(|e| *e == [word_of(msg, 1)])
                && events.last().is_some_and(|e| *e == [word_of(msg, count)]),
            "a batch of events was taken that has another shape, or from other words"
        ),
        Err(fault) =>
        {
            assert!(!shaped, "a batch of the stated shape was not taken");
            carries_no_result(msg, &[REQUEST_REFUSED], fault, &deleted);
        }
    }
}

/// [`fb_labels::decode_write`] of `msg`, when the gate admits it as a write,
/// is the bytes [`written`] names; [`fb_labels::decode_attrs`] of an admitted
/// colour request is those of its one word.
pub(crate) fn fb_write_holds(msg: &IpcMessage)
{
    let Ok(admitted) = gate_with(&fb_labels::TABLE, msg, |_| {})
    else
    {
        return;
    };
    match admitted.op()
    {
        fb_labels::Op::Write => write_is_its_bytes(
            msg,
            fb_labels::decode_write(&admitted),
            fb_errors::BAD_LENGTH,
        ),
        fb_labels::Op::SetAttrs => assert!(
            fb_labels::decode_attrs(&admitted) == fb_labels::attrs_of(word_of(msg, 0)),
            "a colour request was read from another word"
        ),
    }
}

/// [`fb_labels::attrs_of`] reads a word's bytes 0 to 2 as the foreground and
/// 3 to 5 as the background.
pub(crate) fn attrs_holds(word: u64)
{
    let colour = |low: u64| [low, low >> 8, low >> 16].map(|bits| bits as u8);
    let read = fb_labels::attrs_of(word);
    assert!(
        read.foreground == colour(word) && read.background == colour(word >> 24),
        "a colour's bytes were misplaced"
    );
}

/// [`unpack_event`] reads an event word's keysym in bits 0..32, its modifier
/// mask in bits 32..63 and its press bit in bit 63; the word [`pack_event`]
/// packs of them reads the same.
pub(crate) fn event_holds(word: u64)
{
    let expected = (
        (word & 0xFFFF_FFFF) as u32,
        ((word >> 32) & 0x7FFF_FFFF) as u32,
        word >> 63 == 1,
    );
    assert_eq!(unpack_event(word), expected, "an input event was misread");
    let (keysym, modifiers, pressed) = expected;
    assert_eq!(
        pack_event(keysym, modifiers, pressed),
        word,
        "an input event does not round-trip"
    );
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::{badged_seeds, reach, seed_messages};
    use super::*;

    // Defect caught: no seed that reaches a row of each table, so the search
    // starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_each_table()
    {
        assert!(reach(&blk_labels::TABLE));
        assert!(reach(&fb_labels::TABLE));
        assert!(reach(&input_labels::TABLE));
        assert!(reach(&rtc_labels::TABLE));
        assert!(reach(&serial_labels::TABLE));
        assert!(reach(&serial_labels::RECEIVE_TABLE));
        assert!(reach(&test_dma_labels::TABLE));
        assert!(reach(&test_fault_labels::TABLE));
        assert!(reach(&driver_power_labels::TABLE));
    }

    // Defect caught: no seed that is a read's reply with bytes, or none that
    // differs from one by a capability, so the search starts on one side of
    // the check.
    #[test]
    fn the_seeds_hold_a_read_reply_and_one_with_a_capability()
    {
        let some = |caps: bool| {
            seed_messages().iter().any(|(msg, _)| {
                let bare = IpcMessage::builder(msg.label).words(0, msg.words()).build();
                msg.caps().is_empty() != caps
                    && serial_labels::read_reply_with(&bare, |_| {}).is_ok_and(|b| !b.is_empty())
            })
        };
        assert!(some(false) && some(true));
    }

    // Defect caught: no seed that is a batch of events, or a write's reply of
    // either shape, so the search starts on one side of each check.
    #[test]
    fn the_seeds_hold_a_batch_of_events_and_both_write_replies()
    {
        let some =
            |taken: &dyn Fn(&IpcMessage) -> bool| seed_messages().iter().any(|(msg, _)| taken(msg));
        assert!(some(&|msg| {
            input_labels::read_reply_with(msg, |_| {}).is_ok()
        }));
        for label in [serial_errors::SUCCESS, serial_errors::STALLED]
        {
            assert!(some(&|msg| {
                msg.label == label && serial_labels::write_reply_with(msg, 512, |_| {}).is_ok()
            }));
        }
    }

    // Defect caught: seeds that reach a write's row and no payload, or no
    // refusal of a short one, so the search starts on one side of the check.
    #[test]
    fn the_seeds_hold_a_whole_write_and_a_short_one()
    {
        let read = |whole: bool| {
            badged_seeds().iter().any(|msg| {
                gate_with(&serial_labels::TABLE, msg, |_| {}).is_ok_and(|a| {
                    a.op() == serial_labels::Op::Write
                        && serial_labels::decode_write(&a)
                            .map_or(!whole, |w| whole && !w.bytes.is_empty())
                })
            }) && badged_seeds().iter().any(|msg| {
                gate_with(&fb_labels::TABLE, msg, |_| {}).is_ok_and(|a| {
                    a.op() == fb_labels::Op::Write
                        && fb_labels::decode_write(&a)
                            .map_or(!whole, |bytes| whole && !bytes.is_empty())
                })
            })
        };
        assert!(read(true) && read(false));
    }
}
