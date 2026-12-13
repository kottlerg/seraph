// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/vfsd_labels.rs

//! IPC labels for the VFS daemon (`vfsd`).
//!
//! The service endpoint's badges are in the kind and rights layout
//! (`crate::badge`): the mount, seed and swap authorities are rights of a
//! client badge ([`CLIENT_RIGHTS`]), the session minter is a kind of its own
//! ([`SESSION_MINTER`]), and [`served_on`] is the gate.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Mount a filesystem at a path. The request body carries a
/// `MountRole` byte (see `services/vfsd/docs/vfs-ipc-interface.md`)
/// selecting which GPT type-GUID role to mount; vfsd looks the
/// partition up itself. The caller's badge MUST carry
/// [`MOUNT_AUTHORITY`] ([`served_on`]); vfsd replies `UNAUTHORIZED` otherwise, before it
/// reads the request.
pub const MOUNT: u64 = 10;
/// Unmount the filesystem mounted at a path, which then falls through
/// to the root filesystem's directory of the same name
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Label 11).
///
/// Request: `data[0]` = caller's compiled [`super::VFSD_LABELS_VERSION`],
/// `data[1]` = path length, `data[2..]` = path bytes; [`UNMOUNT_FORCE`]
/// in the label. The caller's badge MUST carry [`MOUNT_AUTHORITY`].
/// Reply: `SUCCESS` once the driver is gone; `BUSY` with the driver's
/// count of live opens in `data[0]`, the mount kept, when the request
/// lacks [`UNMOUNT_FORCE`] and a file is open; `UNAUTHORIZED` without
/// [`MOUNT_AUTHORITY`] and for `/`, which is never unmounted;
/// `LABEL_VERSION_MISMATCH` when `data[0]` differs; `NOT_FOUND` for a
/// path length the data words do not carry; `NO_MOUNT` when no mount
/// is at the path or its unmount is already under way.
pub const UNMOUNT: u64 = 11;
/// [`UNMOUNT`] flag (label bit 16): unmount even while files are open.
/// The driver ends every session, with every open made in it, which
/// revokes each client's liveness and cache-page caps.
pub const UNMOUNT_FORCE: u64 = 1 << 16;
// Label 12 is reserved and MUST NOT be reused for an unrelated request
// (services/vfsd/docs/vfs-ipc-interface.md).
/// Mint a fresh badged SEND on vfsd's namespace endpoint addressing
/// the synthetic system root at full namespace rights and return it
/// to the caller.
///
/// Request: `data[0]` = caller's compiled [`super::VFSD_LABELS_VERSION`].
/// Reply: `SUCCESS` with `caps[0]` = the system-root cap;
/// `UNAUTHORIZED` when the caller's badge lacks [`SEED_AUTHORITY`];
/// `LABEL_VERSION_MISMATCH` when `data[0]` differs; `NO_MOUNT` before
/// vfsd's own root mount completes; `IO_ERROR` when the derivation
/// fails. Init calls this once during bootstrap to obtain the seed cap
/// from which all later namespace-cap distribution flows.
pub const GET_SYSTEM_ROOT_CAP: u64 = 13;

/// Hand the caller a cap on the swap partition: a `SEND_GRANT` on the
/// block driver of the disk that holds the partition of
/// `boot_protocol::role_guids::SERAPH_SWAP` type, badged with that
/// partition's range. At most one cap vfsd handed out reaches the
/// partition: each hand-out revokes the one before it.
///
/// Request: `data[0]` = caller's compiled [`super::VFSD_LABELS_VERSION`].
/// Reply: `SUCCESS` with `caps[0]` = the partition cap; `UNAUTHORIZED`
/// when the caller's badge lacks [`SWAP_AUTHORITY`];
/// `LABEL_VERSION_MISMATCH` when `data[0]` differs; `NO_MOUNT` when no
/// held disk carries a swap partition or two tie at the highest priority;
/// `IO_ERROR` when the registration, the revoke, or the derivation fails.
pub const GET_SWAP_PARTITION: u64 = 14;

/// Right of a client badge on vfsd's service endpoint, right 1 of kind 0,
/// authorising [`GET_SYSTEM_ROOT_CAP`]. Without it the handler replies
/// `UNAUTHORIZED`. Holding this cap is equivalent to holding the
/// system-root cap (the handler is a seed source), so it is only
/// distributed to init. Distributing it to svcmgr's restart path is
/// design intent; not yet implemented.
pub const SEED_AUTHORITY: Rights = Rights::bit::<1>();

/// Right of a client badge on vfsd's service endpoint, right 0 of kind 0,
/// gating [`MOUNT`] and [`UNMOUNT`]: who may mount may unmount. init mints
/// it, alone, onto the SEND it endows svcmgr with; svcmgr publishes that SEND
/// seed-only as [`crate::published_names::VFSD_MOUNT`], which svctest alone
/// seeds. The cap is badged, so its holder cannot add [`SEED_AUTHORITY`].
pub const MOUNT_AUTHORITY: Rights = Rights::bit::<0>();

/// Right of a client badge on vfsd's service endpoint, right 2 of kind 0,
/// gating [`GET_SWAP_PARTITION`]. init mints it, alone, onto a SEND it endows
/// svcmgr with; svcmgr publishes that SEND seed-only as
/// [`crate::published_names::VFSD_SWAP`], which swapd's recipe seeds
/// (svctest's recipe seeds it too, to drive only the stale-version refusal,
/// which hands nothing out). The cap is badged, so its holder cannot add
/// another right.
pub const SWAP_AUTHORITY: Rights = Rights::bit::<2>();

/// Every right a client badge on vfsd's service endpoint may carry:
/// [`MOUNT_AUTHORITY`], [`SEED_AUTHORITY`] and [`SWAP_AUTHORITY`]
/// (docs/capability-model.md § Kind and rights pattern).
pub const CLIENT_RIGHTS: Rights = MOUNT_AUTHORITY.union(SEED_AUTHORITY).union(SWAP_AUTHORITY);

/// Kind of vfsd's session minter on its service endpoint, kind 1 with no
/// rights: the seed-only `vfsd.sessions` capability
/// ([`crate::published_names::VFSD_SESSIONS`]), which init mints over
/// identity 0 as [`SESSION_MINTER_BADGE`] onto a SEND it endows svcmgr with,
/// and which sessiond's recipes and, in an svctest image, svctest's seed.
/// No label is served on it, so [`served_on`] refuses it every label;
/// minting a per-session namespace through it is design intent; not yet
/// implemented.
pub const SESSION_MINTER: Kind = Kind::new::<1>();

/// The badge init mints vfsd's session minter with: [`SESSION_MINTER`] with no
/// rights over identity 0.
pub const SESSION_MINTER_BADGE: u64 =
    Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 0).raw();

/// The badge of a client badge on vfsd's service endpoint carrying `rights`
/// over identity 0: the badge init mints each of vfsd's authority SENDs with.
#[must_use]
pub const fn authority_badge(rights: Rights) -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, rights, 0).raw()
}

/// Whether vfsd serves label `opcode` (the label's low 16 bits) on its
/// service endpoint for a request badged `badge`, by the badge's kind and
/// rights: [`MOUNT`] and [`UNMOUNT`] on a client badge carrying
/// [`MOUNT_AUTHORITY`], [`GET_SYSTEM_ROOT_CAP`] on one carrying
/// [`SEED_AUTHORITY`], and [`GET_SWAP_PARTITION`] on one carrying
/// [`SWAP_AUTHORITY`]. Every label on a badge of another kind,
/// [`SESSION_MINTER`] among them, is served nothing; vfsd refuses a known
/// label it does not serve with `vfsd_errors::UNAUTHORIZED` and an unknown one
/// with `vfsd_errors::UNKNOWN_OPCODE`. Specified in
/// `services/vfsd/docs/vfs-ipc-interface.md` § Service endpoint badges.
#[must_use]
pub const fn served_on(opcode: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match opcode
    {
        MOUNT | UNMOUNT => badge.grants(Kind::CLIENT, MOUNT_AUTHORITY),
        GET_SYSTEM_ROOT_CAP => badge.grants(Kind::CLIENT, SEED_AUTHORITY),
        GET_SWAP_PARTITION => badge.grants(Kind::CLIENT, SWAP_AUTHORITY),
        _ => false,
    }
}

/// The badge init stamps on the no-authority SEND on vfsd's service
/// endpoint that svcmgr publishes seed-only as
/// [`crate::published_names::VFSD_DENY`]: a client badge with no rights over
/// the reserved identity 1, so [`MOUNT`], [`UNMOUNT`] and
/// [`GET_SYSTEM_ROOT_CAP`] refuse it, and non-zero, since a holder may badge
/// an un-badged SEND itself (docs/capability-model.md § Kind and rights
/// pattern). svctest
/// asserts the `MOUNT` and `UNMOUNT` refusals through it.
pub const DENY_BADGE: u64 = 1;
const _: () =
    core::assert!(DENY_BADGE == Badge::with_identity_bits(Kind::CLIENT, Rights::NONE, 1).raw());

#[cfg(kani)]
mod proofs
{
    //! The contract of vfsd's service-endpoint gate (`crate::property`) on
    //! every label, badge and added rights.

    use crate::property;

    /// The gate serves each label on a client badge with its right alone, and
    /// adding a right to a badge never refuses a label. No loop.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::vfsd_gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that serves a label on the session minter, on the
    // deny badge or on a badge without the label's right, or refuses one its
    // right admits.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let mount = authority_badge(MOUNT_AUTHORITY);
        let seed = authority_badge(SEED_AUTHORITY);
        let swap = authority_badge(SWAP_AUTHORITY);
        let full = Badge::new(SESSION_MINTER, Rights::first::<12>(), 3)
            .unwrap()
            .raw();
        for op in 0..=0x40
        {
            assert_eq!(
                served_on(op, mount),
                op == MOUNT || op == UNMOUNT,
                "label {op}"
            );
            assert_eq!(served_on(op, seed), op == GET_SYSTEM_ROOT_CAP, "label {op}");
            assert_eq!(served_on(op, swap), op == GET_SWAP_PARTITION, "label {op}");
            assert!(!served_on(op, DENY_BADGE), "label {op}");
            assert!(!served_on(op, 0), "label {op}");
            assert!(!served_on(op, SESSION_MINTER_BADGE), "label {op}");
            assert!(!served_on(op, full), "label {op}");
        }
    }
}
