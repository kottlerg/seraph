// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/namespace-protocol/src/wire.rs

//! Wire-format definitions for the namespace protocol.
//!
//! This module exposes the protocol's error-code namespace
//! ([`NsError`]) used as reply-label values. Per-opcode encode / decode
//! lives inline in `dispatch_request` (see crate root); the wire
//! shape is documented in `shared/namespace-protocol/README.md`.
//! Numeric label values live in [`ipc::ns_labels`].

// Under `rustc-dep-of-std` the crate root is `no_core` and the usual
// prelude is not auto-imported into submodules. Mirrors the
// `shared/ipc/src/bootstrap.rs` shape; no-op on regular no_std builds.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

/// Reply-label values used by the namespace protocol on error.
///
/// Each variant maps to a distinct numeric label transmitted as the
/// reply's label field. A successful reply uses label `0` (no
/// dedicated `NsError::Success` variant — success is the absence of
/// error).
///
/// Numeric values are stable wire codes and MUST NOT be reordered
/// without a coordinated migration.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum NsError
{
    /// Requested name does not exist, or is hidden by per-entry
    /// visibility filtering. Hidden and absent are indistinguishable to
    /// the caller by design.
    NotFound = 1,
    /// Caller holds the cap but lacks the namespace right required for
    /// this operation. "No cap at all" fails earlier at the kernel
    /// layer and never reaches the server.
    PermissionDenied = 2,
    /// Operation requires a directory cap but the addressed node is a
    /// file (e.g., a non-final walk component is a file).
    NotADirectory = 3,
    /// Operation requires a file cap but the addressed node is a
    /// directory (e.g., the final walk component is a directory and
    /// the caller asked to open a file).
    IsADirectory = 4,
    /// Name failed validation (see [`crate::name::validate_name`]).
    InvalidName = 5,
    /// Read offset is out of range for the addressed file. This and the next
    /// three are reserved for `NS_READ` and `NS_READ_MEMORY` labels, which are
    /// not implemented, so no server sends them. An `FS_READ_MEMORY` is
    /// answered with `ipc::fs_errors` codes, where the same numbers mean other
    /// things (`services/fs/docs/fs-driver-protocol.md` § Label 7). This one's
    /// code is `ipc::fs_labels::END_OF_DIR`'s, so no `NS_READDIR` answers it.
    InvalidOffset = 6,
    /// Reserved, as [`Self::InvalidOffset`] is: a Memory cap is missing
    /// required rights or has the wrong shape.
    InvalidMemoryCap = 7,
    /// Reserved, as [`Self::InvalidOffset`] is: a cookie is invalid (e.g.,
    /// zero, or duplicates an outstanding cookie).
    InvalidCookie = 8,
    /// Reserved, as [`Self::InvalidOffset`] is: the page a held cookie names
    /// has been evicted.
    Evicted = 9,
    /// Backend storage failed (disk read error, filesystem
    /// inconsistency, …).
    IoError = 10,
    /// Operation is recognised but not implemented on this server (or
    /// not yet implemented in this version of the protocol).
    NotSupported = 11,
    /// Server cannot satisfy the request due to resource exhaustion
    /// (table full, allocator failure, …).
    OutOfResources = 12,
    /// The server did not admit the request while others wait: nothing was
    /// done, and the same request may be sent again once one of them ends.
    /// The view service answers it for a launch view's walk it cannot
    /// forward now (`services/viewd/docs/view.md` § Threads).
    Busy = 13,
    /// [`Self::Busy`], because the requests it would wait behind wait for the
    /// disks, which the device phase of a system sleep holds
    /// (`docs/power-management.md` § What a client sees). How long that lasts
    /// says nothing of the server, so a client that bounds its repeats counts
    /// the bound again from this answer.
    Held = 14,
}

impl NsError
{
    /// The numeric reply-label value for this error.
    #[must_use]
    pub const fn as_label(self) -> u64
    {
        self as u64
    }

    /// The error whose reply label is `label`, or `None` when no error has
    /// it (`0`, the success label, among them).
    #[must_use]
    pub const fn from_label(label: u64) -> Option<Self>
    {
        Some(match label
        {
            1 => Self::NotFound,
            2 => Self::PermissionDenied,
            3 => Self::NotADirectory,
            4 => Self::IsADirectory,
            5 => Self::InvalidName,
            6 => Self::InvalidOffset,
            7 => Self::InvalidMemoryCap,
            8 => Self::InvalidCookie,
            9 => Self::Evicted,
            10 => Self::IoError,
            11 => Self::NotSupported,
            12 => Self::OutOfResources,
            13 => Self::Busy,
            14 => Self::Held,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn error_codes_match_protocol_specification()
    {
        // Stable wire codes per the error table in
        // shared/namespace-protocol/README.md.
        // Reordering or renumbering breaks the wire contract; this
        // test is a guard against accidental edits.
        assert_eq!(NsError::NotFound.as_label(), 1);
        assert_eq!(NsError::PermissionDenied.as_label(), 2);
        assert_eq!(NsError::NotADirectory.as_label(), 3);
        assert_eq!(NsError::IsADirectory.as_label(), 4);
        assert_eq!(NsError::InvalidName.as_label(), 5);
        assert_eq!(NsError::InvalidOffset.as_label(), 6);
        assert_eq!(NsError::InvalidMemoryCap.as_label(), 7);
        assert_eq!(NsError::InvalidCookie.as_label(), 8);
        assert_eq!(NsError::Evicted.as_label(), 9);
        assert_eq!(NsError::IoError.as_label(), 10);
        assert_eq!(NsError::NotSupported.as_label(), 11);
        assert_eq!(NsError::OutOfResources.as_label(), 12);
        assert_eq!(NsError::Busy.as_label(), 13);
        assert_eq!(NsError::Held.as_label(), 14);
    }

    #[test]
    fn from_label_inverts_as_label_and_refuses_every_other_label()
    {
        for label in 0..64
        {
            match NsError::from_label(label)
            {
                Some(error) => assert_eq!(error.as_label(), label),
                None => assert!(label == 0 || label > 14, "label {label} has an error"),
            }
        }
        assert_eq!(NsError::from_label(u64::MAX), None);
    }

    #[test]
    fn error_label_zero_is_reserved_for_success()
    {
        // No variant should map to label 0; that label is reserved for
        // success replies.
        for err in [
            NsError::NotFound,
            NsError::PermissionDenied,
            NsError::NotADirectory,
            NsError::IsADirectory,
            NsError::InvalidName,
            NsError::InvalidOffset,
            NsError::InvalidMemoryCap,
            NsError::InvalidCookie,
            NsError::Evicted,
            NsError::IoError,
            NsError::NotSupported,
            NsError::OutOfResources,
            NsError::Busy,
            NsError::Held,
        ]
        {
            assert_ne!(err.as_label(), 0);
        }
    }
}
