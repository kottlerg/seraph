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

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Write bytes to the framebuffer (text rendered through the
/// embedded 9×20 bitmap font).
///
/// Wire format, as [`serial_labels::SERIAL_WRITE_BYTES`]'s: the payload
/// byte length rides bits 16-31 of the label, the bytes are packed via
/// `.bytes(0, …)` into the data words, and the receiver reads
/// `byte_len.div_ceil(8)` words. Reply: empty body, status code in
/// the reply label.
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
/// The driver holds the pair as sticky state: an `FB_SET_ATTRS`
/// applies to every following `FB_WRITE_BYTES` until the next
/// `FB_SET_ATTRS`. The colours are 24-bit truecolour, packed as a
/// six-byte payload `[fg_r, fg_g, fg_b, bg_r, bg_g, bg_b]` via
/// `.bytes(0, …)`; the byte length rides bits 16-31 of the label,
/// mirroring [`FB_WRITE_BYTES`]. The driver renders the bytes it is
/// given and holds no palette — mapping the 16 ANSI SGR colours to
/// RGB is the terminal's job (`shared/ansi`). Reply: empty body,
/// status code in the reply label.
///
/// The default (never set) is full-white-on-black, matching the
/// pre-colour monochrome output, so callers that never send
/// `FB_SET_ATTRS` (pre-terminal callers) render unchanged.
///
/// # Label encoding
/// - Bits 0-15: label ID (`FB_SET_ATTRS`)
/// - Bits 16-31: payload byte length (`6`).
pub const FB_SET_ATTRS: u64 = 2;

/// Right of a client badge on a framebuffer driver's service endpoint, right
/// 0 of kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr
/// mints it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the
/// `framebuffer` class returns, as the class file grants. It gates
/// [`FB_WRITE_BYTES`] and [`FB_SET_ATTRS`]: the driver answers either label
/// with [`super::fb_errors::UNAUTHORIZED`] when the caller's badge lacks it.
pub const WRITE_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on a framebuffer driver's endpoint may carry:
/// [`WRITE_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = WRITE_AUTHORITY;

/// Whether a framebuffer driver serves the label whose ID (bits 0-15) is
/// `label` on `badge`: [`FB_WRITE_BYTES`] and [`FB_SET_ATTRS`] on a client
/// badge carrying [`WRITE_AUTHORITY`]; no other label.
#[must_use]
pub const fn served_on(label: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label
    {
        FB_WRITE_BYTES | FB_SET_ATTRS => badge.grants(Kind::CLIENT, WRITE_AUTHORITY),
        _ => false,
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the endpoint's gate (`crate::property`) on every label,
    //! badge and added rights.

    use crate::property;

    /// The gate serves each label on a client badge with its right alone, and
    /// adding a right to a badge never refuses a label. Loops only over the
    /// fixed label table.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::drivers::fb_gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that serves a label on a badge without its right,
    // on another kind or on the un-badged 0, or refuses one its right admits,
    // or serves a label the endpoint does not define.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let holder = Badge::new(Kind::CLIENT, WRITE_AUTHORITY, 1).unwrap().raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let without = Badge::new(
            Kind::CLIENT,
            Rights::from_raw(Rights::first::<12>().raw() & !WRITE_AUTHORITY.raw()).unwrap(),
            1,
        )
        .unwrap()
        .raw();
        for label in 0..=0x40
        {
            let gated = label == FB_WRITE_BYTES || label == FB_SET_ATTRS;
            assert_eq!(served_on(label, holder), gated, "label {label}");
            assert!(!served_on(label, other_kind), "label {label}");
            assert!(!served_on(label, without), "label {label}");
            assert!(!served_on(label, 0), "label {label}");
        }
    }
}
