// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/session_launcher_labels.rs

//! The `session-launcher` fixture's protocol
//! (services/fixtures/service-modes/README.md#session-launcher):
//! a supervised service created with a session creator, a SEND on procmgr of
//! the session-creator kind (`procmgr_labels::SESSION_CREATOR`), which its
//! recipe's `session_creator = yes` has svcmgr ask for. It serves the
//! endpoint of the name its recipe provides, [`NAME`]:
//!
//! - A request whose label is no label of the fixture's own
//!   ([`is_fixture_label`]) is relayed to procmgr through the session
//!   creator, its label, data words and caps as they came, and procmgr's
//!   reply is replied as it came, caps included, so svctest's requests reach
//!   procmgr on a kind that only a fatal service's create can mint.
//! - [`INSTALL`] installs the view of a child made by
//!   `procmgr_labels::CREATE_FROM_APP` (`procmgr_labels::INSTALL_VIEW`)
//!   through a view installer the fixture mints over the child, and can put
//!   a SEND on the fixture in the child's granted table, as the entry
//!   [`INSTALLS_NAME`], with which the child has the views of its own
//!   children installed ([`INSTALL_CHILD`]).
//!
//! The name is published seed-only, with `GRANT` for the caps a request
//! carries, to the recipes that seed it (svctest's), and is served every label
//! but [`INSTALL_CHILD`] and [`PROBE`]. A SEND the fixture puts in a granted
//! table is on a second endpoint of the fixture's own, badged with the grant
//! it came from: it is served those two labels alone and reaches no relay, so
//! the session creator's authority never leaves the fixture.

/// The name the fixture's recipe provides
/// (`rootfs/system/config/svcmgr/tests/session-launcher.svc`).
pub const NAME: &[u8] = b"session-launcher.ctl";
/// The reply label of a request the fixture did not relay: its call to
/// procmgr failed, and the request's caps were deleted. Above every label
/// procmgr replies (`procmgr_errors`) and below the request gate's
/// (`gate::REQUEST_REFUSED`).
pub const RELAY_FAILED: u64 = 0x1_0000;
/// The reply label of a request of the fixture's own that it refused: a
/// label it does not define, a label the SEND it came on is not served,
/// a layout the label does not take, a slot that holds no grant, or no free
/// slot for one. The request's caps were deleted. Above every label procmgr
/// replies and below the request gate's, as [`RELAY_FAILED`].
pub const REFUSED: u64 = 0x1_0001;

/// The bit that marks a label as the fixture's own: bit 47, which no
/// procmgr label sets (procmgr's labels hold their opcode in bits
/// `[0..16]` and their flags below bit 42), and whose opcode field is
/// zero, which names no procmgr label.
pub const FIXTURE_LABEL: u64 = 1 << 47;

/// `INSTALL`, on the seeded SEND: install the view of the unstarted child
/// that cap[0] names, a launcher handle on it with
/// `procmgr_labels::LAUNCHER_RIGHT_DESTROY`, which the fixture mints a view
/// installer over (`procmgr_labels::MINT_VIEW_INSTALLER`). data[0] holds
/// flags: `procmgr_labels::VIEW_ROOT`, `VIEW_CWD` and `VIEW_BUNDLE`, each
/// staging the next of caps[1..] in that order, and [`GRANT_INSTALLS`].
/// The fixture opens the install with those caps, grants [`INSTALLS_NAME`]
/// when asked, and commits it. Reply: `procmgr_errors::SUCCESS` and, with
/// [`GRANT_INSTALLS`], data[0] the slot that holds the grant, which
/// [`RELEASE`] frees; procmgr's code of the first round it refused, the
/// install aborted; or [`REFUSED`].
pub const INSTALL: u64 = FIXTURE_LABEL | (1 << 16);
/// `RELEASE`, on the seeded SEND: free the slot data[0] names, which an
/// [`INSTALL`] with [`GRANT_INSTALLS`] took. The SEND the slot's grant put
/// in a granted table is served nothing afterwards. Reply
/// `procmgr_errors::SUCCESS`, or [`REFUSED`] for a slot that holds no
/// grant.
pub const RELEASE: u64 = FIXTURE_LABEL | (2 << 16);
/// `INSTALL_CHILD`, on a SEND a grant put in a granted table: install an
/// empty view for the unstarted child cap[0] names (a handle on it with any
/// rights), through the installer of the slot the grant holds, whose root
/// is the child the grant went to, so the child's install covers its own
/// tree only. Reply: `procmgr_errors::SUCCESS`; procmgr's code of the first
/// round it refused, the install aborted; or [`REFUSED`] when the slot was
/// released.
pub const INSTALL_CHILD: u64 = FIXTURE_LABEL | (3 << 16);
/// `PROBE`, on a SEND a grant put in a granted table: reply
/// `procmgr_errors::SUCCESS` with data[0] the slot the grant holds, so a
/// child that found the SEND in its granted table shows it is the
/// fixture's; [`REFUSED`] when the slot was released.
pub const PROBE: u64 = FIXTURE_LABEL | (4 << 16);

/// The labels of the fixture's own.
pub const FIXTURE_LABELS: [u64; 4] = [INSTALL, RELEASE, INSTALL_CHILD, PROBE];

/// [`INSTALL`] flag (data[0] bit 8): put a SEND on the fixture in the
/// child's granted table as [`INSTALLS_NAME`].
pub const GRANT_INSTALLS: u64 = 1 << 8;
/// The flags [`INSTALL`]'s data[0] takes.
pub const INSTALL_FLAGS: u64 = crate::procmgr_labels::VIEW_FLAGS | GRANT_INSTALLS;
/// The granted-table name of the SEND an [`INSTALL`] with
/// [`GRANT_INSTALLS`] grants.
pub const INSTALLS_NAME: &str = "view-installs";
/// The grants the fixture holds at once: the slots [`INSTALL`] with
/// [`GRANT_INSTALLS`] takes.
pub const SLOTS: usize = 4;

/// Whether `label` is the fixture's own, which it serves itself rather
/// than relay.
#[must_use]
pub const fn is_fixture_label(label: u64) -> bool
{
    label & FIXTURE_LABEL != 0
}

#[cfg(test)]
mod tests
{
    use super::{FIXTURE_LABELS, INSTALL_FLAGS, is_fixture_label};
    use crate::procmgr_labels::{APP_TABLE, HANDLE_TABLE, VIEW_FLAGS};

    #[test]
    fn no_fixture_label_is_a_procmgr_label()
    {
        for label in FIXTURE_LABELS
        {
            assert!(is_fixture_label(label), "{label:#x}");
            assert_eq!(label & 0xFFFF, 0, "{label:#x} names a procmgr opcode");
            assert!(
                APP_TABLE.rows().iter().all(|row| !row.matches(label)),
                "{label:#x} matches an app row"
            );
            assert!(
                HANDLE_TABLE.rows().iter().all(|row| !row.matches(label)),
                "{label:#x} matches a handle row"
            );
        }
    }

    #[test]
    fn the_fixture_flags_leave_procmgrs_view_flags_alone()
    {
        assert_eq!(INSTALL_FLAGS & VIEW_FLAGS, VIEW_FLAGS);
        assert_eq!(super::GRANT_INSTALLS & VIEW_FLAGS, 0);
    }
}
