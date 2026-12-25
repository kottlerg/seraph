// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/input_labels.rs

//! IPC labels for the keyboard/input device driver
//! (`services/drivers/virtio/input` today; future USB / PS-2 backends reuse
//! this same protocol).
//!
//! The driver decodes hardware key events into a **keysym stream** and
//! answers a single read operation. It owns its transport device end-to-end
//! (virtio-input PCI today) and is the sole driver-mediated source of
//! keyboard input. devmgr spawns it and hands clients an
//! [`input_labels::READ_AUTHORITY`](crate::input_labels::READ_AUTHORITY)-badged SEND via
//! [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the `input` class. Key-repeat configuration, layout
//! switching, pointer/mouse events, and multi-device fan-out are out of
//! scope (see the driver `README.md`); they are not on the wire.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Read a batch of pending keyboard events (blocking).
///
/// Request: empty body; the caller's badge must carry
/// [`READ_AUTHORITY`], else the driver replies
/// [`super::input_errors::UNAUTHORIZED`] as soon as it reaches the request,
/// without waiting for input; the request still waits behind any authorized
/// read already blocked.
/// The driver blocks until at least one event is available, then replies
/// with up to [`super::keysym::INPUT_MAX_EVENTS_PER_READ`] events.
///
/// Reply ([`super::input_errors::SUCCESS`]): `word[0]` = event count `n`
/// (`1..=INPUT_MAX_EVENTS_PER_READ`); `word[1 + i]` = event `i` packed via
/// [`super::keysym::pack_event`] (keysym in bits 0-31, modifier mask in
/// bits 32-62, press/release in bit 63). Consumers decode with
/// [`super::keysym::unpack_event`].
pub const INPUT_READ_EVENTS: u64 = 1;

/// Right of a client badge on an input driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr mints
/// it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the `input` class
/// returns, as the class file grants. It gates [`INPUT_READ_EVENTS`]: the
/// driver answers the label with [`super::input_errors::UNAUTHORIZED`] when
/// the caller's badge lacks it.
pub const READ_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on an input driver's endpoint may carry:
/// [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = READ_AUTHORITY;

/// Whether an input driver serves the label whose ID is `label` on `badge`:
/// [`INPUT_READ_EVENTS`] on a client badge carrying [`READ_AUTHORITY`]; no
/// other label.
#[must_use]
pub const fn served_on(label: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label
    {
        INPUT_READ_EVENTS => badge.grants(Kind::CLIENT, READ_AUTHORITY),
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
        property::drivers::input_gate_holds(kani::any(), kani::any(), kani::any());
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
        let holder = Badge::new(Kind::CLIENT, READ_AUTHORITY, 1).unwrap().raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let without = Badge::new(
            Kind::CLIENT,
            Rights::from_raw(Rights::first::<12>().raw() & !READ_AUTHORITY.raw()).unwrap(),
            1,
        )
        .unwrap()
        .raw();
        for label in 0..=0x40
        {
            let gated = label == INPUT_READ_EVENTS;
            assert_eq!(served_on(label, holder), gated, "label {label}");
            assert!(!served_on(label, other_kind), "label {label}");
            assert!(!served_on(label, without), "label {label}");
            assert!(!served_on(label, 0), "label {label}");
        }
    }
}
