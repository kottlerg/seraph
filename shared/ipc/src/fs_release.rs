// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/fs_release.rs

//! The request gate of a process's release endpoint, on which a filesystem
//! driver asks the process's release handler to give back a cached page it
//! mapped (services/fs/docs/fs-driver-protocol.md § Label 8).
//!
//! std's handler owns the endpoint (`runtime/ruststd/src/sys/fs/release_handler.rs`)
//! and hands the driver a SEND on it with each `FS_OPEN`, badged for the one
//! open `File` ([`draw_file_badge`]). The one request served there is the
//! driver's `FS_RELEASE_MEMORY`. The label is also a client's request to the
//! driver, which the driver's own table serves on another endpoint.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::fs_labels::FS_RELEASE_MEMORY;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// The operations of a release endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`FS_RELEASE_MEMORY`]: word 0 is the page's cookie.
    ReleaseMemory,
}

/// A release endpoint's gate row: a driver's release of one page, its cookie
/// in the one data word, on the badge of the `File` that read it; no
/// capability.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::ReleaseMemory,
    opcode: FS_RELEASE_MEMORY,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Nothing,
    words: Count::exactly(1),
    caps: Count::exactly(0),
}];

/// The table a process's release handler checks every request against. Which
/// `File` a release is for, by its badge, and whether that `File` holds the
/// cookie are the handler's to check.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a release endpoint serves.
pub const LABELS: [u64; 1] = [FS_RELEASE_MEMORY];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "the release request has no row, or a row no label"
);

/// Draw the badge of one `File`'s SEND on the release endpoint: the badge
/// [`TABLE`] admits, a client badge with no right, over 48 random bits of
/// nonzero identity. `None` when the kernel's entropy draw fails.
///
/// The driver holds the SEND, so a random identity, unlike a count, tells it
/// nothing of how many files the process has opened, and a nonzero one is no
/// un-badged SEND's (0).
#[must_use]
pub fn draw_file_badge() -> Option<u64>
{
    file_badge_from(|| syscall::random_u64().ok())
}

/// [`draw_file_badge`] over the words `random` gives, drawn again while the
/// identity is 0, at 2^-48 a draw.
fn file_badge_from(mut random: impl FnMut() -> Option<u64>) -> Option<u64>
{
    loop
    {
        let badge = Badge::with_identity_bits(Kind::CLIENT, Rights::NONE, random()?).raw();
        if badge != 0
        {
            return Some(badge);
        }
    }
}

#[cfg(kani)]
mod proofs
{
    //! The release endpoint's gate table, through
    //! `property::request_gate_holds`.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the release table's first check that fails, its badge
    /// decoded at its bits, its capabilities deleted when it is refused, and
    /// its reply the refusal's. The longest loop is the byte compare of the
    /// admitted request's 6 data words with the message's, 48 bytes, so an
    /// unwind bound of 50 covers it and the walks of the 4 capabilities.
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
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;

    // Defect caught: a release without its cookie, whose word reads 0, taken
    // for cookie 0; one whose capabilities would stay in the process's CSpace;
    // or another label, or a badge of another kind, served.
    #[test]
    fn a_release_is_its_cookie_alone_on_a_files_badge()
    {
        let decide =
            |label, badge, words, caps| TABLE.admit(label, badge, words, caps).map(|a| a.op);
        assert_eq!(decide(FS_RELEASE_MEMORY, 9, 1, 0), Ok(Op::ReleaseMemory));
        for (label, badge, words, caps, why) in [
            (FS_RELEASE_MEMORY + 1, 9, 1, 0, Refusal::UnknownLabel),
            (FS_RELEASE_MEMORY | 1 << 16, 9, 1, 0, Refusal::UnknownLabel),
            (FS_RELEASE_MEMORY, 1 << 60 | 9, 1, 0, Refusal::WrongKind),
            (FS_RELEASE_MEMORY, 9, 0, 0, Refusal::WordCount),
            (FS_RELEASE_MEMORY, 9, 2, 0, Refusal::WordCount),
            (FS_RELEASE_MEMORY, 9, 1, 1, Refusal::CapCount),
        ]
        {
            assert_eq!(
                decide(label, badge, words, caps),
                Err(why),
                "{label:#x} {badge:#x}"
            );
        }
    }

    // Defect caught: a File's badge with a kind among its random bits, whose
    // every release the handler's gate refuses, or an identity of 0.
    #[test]
    fn a_files_badge_is_one_the_release_gate_admits()
    {
        let mut words = [0, 0xFFFF << 48, u64::MAX].into_iter();
        let badge = file_badge_from(|| words.next());
        assert_eq!(badge, Some((1 << 48) - 1));
        let admitted = badge.map(|b| TABLE.admit(FS_RELEASE_MEMORY, b, 1, 0).map(|a| a.op));
        assert_eq!(admitted, Some(Ok(Op::ReleaseMemory)));
        assert_eq!(file_badge_from(|| None), None);
    }
}
