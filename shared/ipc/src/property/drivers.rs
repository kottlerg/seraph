// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/drivers.rs

//! The device drivers' protocols: the gates of the framebuffer's, input's, the
//! RTC's and serial's labels, and an input client's read of an event word
//! ([`unpack_event`]).

use super::{Input, client_gate_holds};
use crate::keysym::{pack_event, unpack_event};
use crate::{fb_labels, input_labels, rtc_labels, serial_labels};

/// The checks of the device drivers' protocols on `input`, each data word read
/// as an input event word.
pub(super) fn holds(input: &Input<'_>)
{
    let (opcode, raw, more) = (input.label(), input.badge(), input.more_rights(1));
    fb_gate_holds(opcode, raw, more);
    input_gate_holds(opcode, raw, more);
    rtc_gate_holds(opcode, raw, more);
    serial_gate_holds(opcode, raw, more);
    for &word in input.data()
    {
        event_holds(word);
    }
}

/// [`fb_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn fb_gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        fb_labels::served_on,
        &[(
            &[fb_labels::FB_WRITE_BYTES, fb_labels::FB_SET_ATTRS],
            fb_labels::WRITE_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
}

/// [`input_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn input_gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        input_labels::served_on,
        &[(
            &[input_labels::INPUT_READ_EVENTS],
            input_labels::READ_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
}

/// [`rtc_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn rtc_gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        rtc_labels::served_on,
        &[(
            &[rtc_labels::RTC_GET_EPOCH_TIME],
            rtc_labels::READ_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
}

/// [`serial_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn serial_gate_holds(opcode: u64, raw: u64, more: u16)
{
    use serial_labels as s;
    client_gate_holds(
        s::served_on,
        &[
            (&[s::SERIAL_WRITE_BYTES], s::WRITE_AUTHORITY),
            (
                &[s::SERIAL_READ_BYTES, s::SERIAL_REGISTER_RX_NOTIFY],
                s::READ_AUTHORITY,
            ),
        ],
        opcode,
        raw,
        more,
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
