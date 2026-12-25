// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/fb_labels.rs

//! IPC labels for the framebuffer device driver
//! (`services/drivers/framebuffer`).
//!
//! The driver answers a byte-write ([`fb_labels::FB_WRITE_BYTES`](crate::fb_labels::FB_WRITE_BYTES)) and a
//! colour-attribute set ([`fb_labels::FB_SET_ATTRS`](crate::fb_labels::FB_SET_ATTRS)). It owns the
//! bootloader-handed GOP linear-framebuffer MMIO end-to-end and is the
//! sole driver-mediated sink for userspace framebuffer bytes. devmgr
//! spawns it and hands clients a [`fb_labels::WRITE_AUTHORITY`](crate::fb_labels::WRITE_AUTHORITY)-badged
//! SEND via [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the `framebuffer` class. Graphical
//! primitives, cursor control, mode set, and multi-head dispatch are
//! planned but unimplemented (see the driver `README.md`); they are not
//! on the wire.
//!
//! The driver's request gate admits a request by [`TABLE`] and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::fb_errors;
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::serial_labels::{ALL_WORDS, LENGTH_FIELD, payload};

/// Write bytes to the framebuffer (text rendered through the
/// embedded 9×20 bitmap font).
///
/// Wire format, as [`serial_labels::SERIAL_WRITE_BYTES`]'s: the payload
/// byte length rides bits 16-31 of the label, and the bytes are packed via
/// `.bytes(0, …)` into the data words, which must carry them all:
/// [`decode_write`] reads the request, and the driver answers a length past
/// the words with [`super::fb_errors::BAD_LENGTH`], having drawn nothing.
/// Reply: empty body, status code in the reply label.
///
/// # Label encoding
/// - Bits 0-15: label ID (`FB_WRITE_BYTES`)
/// - Bits 16-31: byte length of the payload in this call (0..=512).
///
/// 512 is the whole data area (`MSG_DATA_WORDS_MAX * 8`); callers split a
/// longer write over more calls.
pub const FB_WRITE_BYTES: u64 = 1;

/// Set the foreground/background colour for subsequent
/// [`FB_WRITE_BYTES`] glyph rendering.
///
/// The driver holds the pair as sticky state: an `FB_SET_ATTRS` applies to
/// every following `FB_WRITE_BYTES` until the next `FB_SET_ATTRS`. The colours
/// are 24-bit truecolour, the six bytes `[fg_r, fg_g, fg_b, bg_r, bg_g, bg_b]`
/// packed via `.bytes(0, …)` into the request's one data word, which
/// [`decode_attrs`] reads. The driver renders the bytes it is given and holds
/// no palette — mapping the 16 ANSI SGR colours to RGB is the terminal's job
/// (`shared/ansi`). Reply: empty body, status code in the reply label.
///
/// The default (never set) is full-white-on-black, matching the
/// pre-colour monochrome output, so callers that never send
/// `FB_SET_ATTRS` (pre-terminal callers) render unchanged.
pub const FB_SET_ATTRS: u64 = 2;

/// Right of a client badge on a framebuffer driver's service endpoint, right
/// 0 of kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr
/// mints it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the
/// `framebuffer` class returns, as the class file grants. It gates
/// [`FB_WRITE_BYTES`] and [`FB_SET_ATTRS`].
pub const WRITE_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on a framebuffer driver's endpoint may carry:
/// [`WRITE_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = WRITE_AUTHORITY;

/// The operations of the framebuffer protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`FB_WRITE_BYTES`].
    Write,
    /// [`FB_SET_ATTRS`].
    SetAttrs,
}

/// The endpoint's gate rows, the write, the more frequent, first.
const ROWS: [Row<Op>; 2] = [
    Row {
        op: Op::Write,
        opcode: FB_WRITE_BYTES,
        mask: !LENGTH_FIELD,
        kind: Kind::CLIENT,
        rights: Need::Every(WRITE_AUTHORITY),
        words: Count::between(0, ALL_WORDS),
        caps: Count::exactly(0),
    },
    Row {
        op: Op::SetAttrs,
        opcode: FB_SET_ATTRS,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(WRITE_AUTHORITY),
        words: Count::exactly(1),
        caps: Count::exactly(0),
    },
];

/// The table a framebuffer driver checks every request on its service
/// endpoint against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a framebuffer driver's service endpoint serves.
pub const LABELS: [u64; 2] = [FB_WRITE_BYTES, FB_SET_ATTRS];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a framebuffer label has no row, or a row no label"
);

/// The bytes `admitted`, an [`Op::Write`], asks the driver to draw.
///
/// # Errors
///
/// [`fb_errors::BAD_LENGTH`] when the label's length is past the bytes the
/// data words carry.
pub fn decode_write<'m>(admitted: &Admitted<'m, Op>) -> Result<&'m [u8], u64>
{
    payload(admitted.label(), admitted.data_bytes()).ok_or(fb_errors::BAD_LENGTH)
}

/// The colours an [`FB_SET_ATTRS`] sets, each red, green and blue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attrs
{
    /// The colour of a glyph's set pixels.
    pub foreground: [u8; 3],
    /// The colour of its other pixels.
    pub background: [u8; 3],
}

/// The colours `admitted`, an [`Op::SetAttrs`], sets.
#[must_use]
pub fn decode_attrs(admitted: &Admitted<'_, Op>) -> Attrs
{
    attrs_of(admitted.word(0))
}

/// The colours of an [`FB_SET_ATTRS`]'s data word `word`: its low six bytes,
/// in the order [`FB_SET_ATTRS`] gives. The two above them are ignored.
pub(crate) const fn attrs_of(word: u64) -> Attrs
{
    let [fg_r, fg_g, fg_b, bg_r, bg_g, bg_b, _, _] = word.to_le_bytes();
    Attrs {
        foreground: [fg_r, fg_g, fg_b],
        background: [bg_r, bg_g, bg_b],
    }
}

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`,
    //! and the reads of its requests.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// A write of any label, badge and up to 6 data words is read as the bytes
    /// its length names, or refused when the words carry fewer. The payload is
    /// compared by its place, so the unwind bound of 50 of the gate's proof,
    /// which decides the same request here, covers every loop.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_write_is_read_as_its_length_of_bytes()
    {
        property::drivers::fb_write_holds(&property::any_message::<6>());
    }

    /// Any word is read as the colours its six low bytes hold. No loop.
    #[kani::proof]
    fn every_word_reads_as_its_colours()
    {
        property::drivers::attrs_holds(kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;

    // Defect caught: a row that serves a label without its right, on another
    // kind or on the un-badged 0, admits a cap, or admits a colour request
    // with no colour in it, which would be drawn as black on black.
    #[test]
    fn each_label_is_admitted_on_the_write_right_alone()
    {
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let holder = badge(Kind::CLIENT, WRITE_AUTHORITY);
        let other_right = badge(Kind::CLIENT, Rights::bit::<1>());
        let other_kind = badge(Kind::new::<1>(), Rights::first::<12>());
        for (label, op, words) in [
            (FB_WRITE_BYTES | LENGTH_FIELD, Op::Write, 0),
            (FB_SET_ATTRS, Op::SetAttrs, 1),
        ]
        {
            let decide = |badge, caps| {
                TABLE
                    .admit(label, badge, words, caps)
                    .map(|admitted| admitted.op)
            };
            assert_eq!(decide(holder, 0), Ok(op), "label {label:#x}");
            assert_eq!(decide(other_right, 0), Err(Refusal::MissingRight));
            assert_eq!(decide(0, 0), Err(Refusal::MissingRight));
            assert_eq!(decide(other_kind, 0), Err(Refusal::WrongKind));
            assert_eq!(decide(holder, 1), Err(Refusal::CapCount));
        }
        for words in [0, 2]
        {
            assert_eq!(
                TABLE.admit(FB_SET_ATTRS, holder, words, 0),
                Err(Refusal::WordCount)
            );
        }
        // No length rides the colours' label.
        assert_eq!(
            TABLE.admit(FB_SET_ATTRS | (6 << 16), holder, 1, 0),
            Err(Refusal::UnknownLabel)
        );
    }

    // Defect caught: the two colours swapped, or their bytes in another order.
    #[test]
    fn the_colours_are_read_in_the_order_the_label_gives()
    {
        let word = u64::from_le_bytes([1, 2, 3, 4, 5, 6, 0xAA, 0xBB]);
        assert_eq!(
            attrs_of(word),
            Attrs {
                foreground: [1, 2, 3],
                background: [4, 5, 6]
            }
        );
    }
}
