// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/framebuffer/src/authority.rs

//! Gate of the framebuffer driver's service endpoint.
//!
//! [`fb_labels::FB_WRITE_BYTES`] and [`fb_labels::FB_SET_ATTRS`] are served
//! on a client badge carrying [`fb_labels::WRITE_AUTHORITY`]
//! ([`fb_labels::served_on`]; docs/capability-model.md § Kind and rights
//! pattern). Unknown opcodes carry no gate, so the driver answers them
//! `UNKNOWN_OPCODE`, not `UNAUTHORIZED`.

use ipc::fb_labels;

/// Whether a request with label `label` from a caller badged `badge` may be
/// served.
///
/// Returns `false` when the label's opcode (bits 0-15) is
/// [`fb_labels::FB_WRITE_BYTES`] or [`fb_labels::FB_SET_ATTRS`] and `badge`
/// is no client badge carrying [`fb_labels::WRITE_AUTHORITY`]; the driver
/// then replies `fb_errors::UNAUTHORIZED`. Returns `true` for every other
/// request.
#[must_use]
pub fn authorized(label: u64, badge: u64) -> bool
{
    let op = label & 0xFFFF;
    let gated = op == fb_labels::FB_WRITE_BYTES || op == fb_labels::FB_SET_ATTRS;
    !gated || fb_labels::served_on(op, badge)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::badge::{Badge, Kind, Rights};

    // Defect caught: a write served on a badge without the write right, on
    // another kind, or with its opcode hidden by the length field.
    #[test]
    fn write_and_set_attrs_are_refused_without_write_authority()
    {
        let write = fb_labels::FB_WRITE_BYTES | (5 << 16);
        let attrs = fb_labels::FB_SET_ATTRS | (6 << 16);
        let holder = Badge::new(Kind::CLIENT, fb_labels::WRITE_AUTHORITY, 0)
            .unwrap()
            .raw();
        let other_right = Badge::new(Kind::CLIENT, Rights::bit::<1>(), 0)
            .unwrap()
            .raw();
        let other_kind = Badge::new(Kind::new::<1>(), fb_labels::WRITE_AUTHORITY, 0)
            .unwrap()
            .raw();
        for label in [write, attrs]
        {
            assert!(!authorized(label, 0));
            assert!(!authorized(label, other_right));
            assert!(!authorized(label, other_kind));
            assert!(authorized(label, holder));
        }
    }

    #[test]
    fn unknown_opcode_is_not_gated()
    {
        assert!(authorized(0xFFFF, 0));
    }
}
