// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/crashd_labels.rs

//! crashd's labels (services/crashd/docs/operation.md § Live Core): a holder
//! of the live-core authority asks for an ELF core of a process that keeps
//! running.
//!
//! crashd serves them on the endpoint its recipe provides, published
//! seed-only as [`crate::published_names::CRASHD_CORE`] (a `:grant` entry)
//! on a client badge carrying [`LIVE_CORE_AUTHORITY`], and refuses every
//! badge [`served_on`] refuses with [`crate::crashd_errors::UNAUTHORIZED`]. The name is seed-only because a
//! live core holds the process for its capture and copies its memory, and
//! `:grant` because the request moves the account the capture is charged to.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Right of a client badge on crashd's endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern): the authority to
/// ask for a live core, which svcmgr mints on the recipe's `crashd.core`
/// entry and publishes under [`crate::published_names::CRASHD_CORE`].
pub const LIVE_CORE_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on crashd's endpoint may carry:
/// [`LIVE_CORE_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = LIVE_CORE_AUTHORITY;

/// Whether crashd serves `label` on `badge`: [`LIVE_CORE`] on a client
/// badge carrying [`LIVE_CORE_AUTHORITY`]; no other label.
#[must_use]
pub const fn served_on(label: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label
    {
        LIVE_CORE => badge.grants(Kind::CLIENT, LIVE_CORE_AUTHORITY),
        _ => false,
    }
}

/// Write a core of the live process named in the name block at `data[0]`
/// ([`crate::with_name_block`]; at most [`crate::svcmgr_labels::NAME_MAX`]
/// bytes), the first in badge order of the processes `LIST_PROCESSES` lists
/// under that name. `caps[0]` is the **account**: a memmgr SEND of the
/// requester's, which crashd presents to procmgr's `SNAPSHOT` as the account
/// the capture's frames are charged to, so the requester, not crashd, pays
/// for them. crashd deletes it, and any further cap the message carried,
/// before it replies.
///
/// Replies [`crate::crashd_errors::SUCCESS`] with `data[0]` the process
/// badge, `data[1]` the core's sequence number (its file is
/// `<seq>-<owner>-<label>.core` in crashd's core directory, `/data/machine/crash`), `data[2]` the
/// core's bytes, and `data[3]` [`LIVE_CORE_COMPLETE`] when the snapshot
/// holds every page it listed, else `0`. The refusals are
/// [`crate::crashd_errors`]'s; on every one crashd has released the
/// snapshot, so none stays charged to the account.
pub const LIVE_CORE: u64 = 1;

/// [`LIVE_CORE`]'s `data[3]` flag: the snapshot captured every page it
/// listed, as procmgr's `SNAPSHOT_COMPLETE`.
pub const LIVE_CORE_COMPLETE: u64 = 1;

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
        property::crashd::gate_holds(kani::any(), kani::any(), kani::any());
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
        let holder = Badge::new(Kind::CLIENT, LIVE_CORE_AUTHORITY, 1)
            .unwrap()
            .raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let without = Badge::new(
            Kind::CLIENT,
            Rights::from_raw(Rights::first::<12>().raw() & !LIVE_CORE_AUTHORITY.raw()).unwrap(),
            1,
        )
        .unwrap()
        .raw();
        for label in 0..=0x40
        {
            let gated = label == LIVE_CORE;
            assert_eq!(served_on(label, holder), gated, "label {label}");
            assert!(!served_on(label, other_kind), "label {label}");
            assert!(!served_on(label, without), "label {label}");
            assert!(!served_on(label, 0), "label {label}");
        }
    }
}
