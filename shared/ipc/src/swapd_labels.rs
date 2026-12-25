// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/swapd_labels.rs

//! The badge of swapd's endpoint (services/swapd/docs/operation.md).
//!
//! swapd serves one message on the endpoint its recipe provides: the fault
//! memmgr redirects to it, a kernel fault message (`FAULT_LABEL`), whose
//! shape the fault kinds fix, so this module names no label and no version.
//! The endpoint's badges are in the kind and rights layout (`crate::badge`):
//! the redirect authority is the one right of a client badge
//! ([`REDIRECT_AUTHORITY`]), and [`redirect_admitted`] is the gate, which
//! admits that right over identity 0 alone ([`REDIRECT_BADGE`]).

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Right of a client badge on swapd's endpoint, right 0 of kind 0: a fault
/// that arrives with it is one memmgr redirected, which swapd restores.
/// swapd mints it over identity 0 as [`REDIRECT_BADGE`] onto the SEND it
/// registers with memmgr; svcmgr publishes the recipe's `swapd.restore`
/// entry, which names it over identity 1, seed-only, and no recipe seeds that
/// name.
pub const REDIRECT_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on swapd's endpoint may carry:
/// [`REDIRECT_AUTHORITY`] (docs/capability-model.md § Kind and rights
/// pattern).
pub const CLIENT_RIGHTS: Rights = REDIRECT_AUTHORITY;

/// The badge of the SEND swapd registers with memmgr, which memmgr's redirect
/// of a fault names, so the fault arrives with it: a client badge carrying
/// [`REDIRECT_AUTHORITY`] over identity 0.
pub const REDIRECT_BADGE: u64 =
    Badge::with_identity_bits(Kind::CLIENT, REDIRECT_AUTHORITY, 0).raw();

/// Whether swapd serves a fault message badged `badge`: a client badge
/// carrying [`REDIRECT_AUTHORITY`] over identity 0, which only swapd mints
/// ([`REDIRECT_BADGE`]). svcmgr's published `swapd.restore` carries the same
/// right over identity 1 (`svcmgr_defs`' provided identity) and is refused,
/// so its holder reaches nothing. swapd answers every other message with a
/// forward of 0, deleting the caps it carried.
#[must_use]
pub const fn redirect_admitted(badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    badge.grants(Kind::CLIENT, REDIRECT_AUTHORITY) && badge.identity() == 0
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the endpoint's gate (`crate::property`) on every label,
    //! badge and added rights.

    use crate::property;

    /// The gate serves a redirected fault on the redirect right over identity 0
    /// alone, and adding a right never refuses one. No loop.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::swapd::gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that admits a fault on a badge without the
    // redirect right over identity 0: the un-badged 0, svcmgr's client badge
    // of identity 1 without the right or with it (the published
    // `swapd.restore`), another kind, or another right; or refuses the badge
    // swapd registers.
    #[test]
    fn only_the_redirect_right_over_identity_0_is_admitted()
    {
        assert!(redirect_admitted(REDIRECT_BADGE));
        assert!(!redirect_admitted(
            Badge::new(Kind::CLIENT, REDIRECT_AUTHORITY, 1)
                .unwrap()
                .raw()
        ));
        assert!(!redirect_admitted(0));
        assert!(!redirect_admitted(1));
        assert!(!redirect_admitted(
            Badge::new(Kind::new::<1>(), REDIRECT_AUTHORITY, 0)
                .unwrap()
                .raw()
        ));
        assert!(!redirect_admitted(
            Badge::new(Kind::CLIENT, Rights::bit::<1>(), 0)
                .unwrap()
                .raw()
        ));
    }
}
