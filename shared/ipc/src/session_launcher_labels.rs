// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/session_launcher_labels.rs

//! The `session-launcher` fixture's protocol
//! (services/fixtures/service-modes/README.md#session-launcher):
//! a supervised service created with a session creator, a SEND on procmgr of
//! the session-creator kind (`procmgr_labels::SESSION_CREATOR`), which its
//! recipe's `session_creator = yes` has svcmgr ask for. It relays each request
//! it receives on the endpoint of the name its recipe provides, [`NAME`], to
//! procmgr through that cap, its label, data words and caps as they came, and
//! replies procmgr's reply as it came, caps included, so svctest's requests
//! reach procmgr on a kind that only an un-badged creator's create can mint.
//!
//! The fixture has no label of its own and checks no badge bit: the name is
//! published seed-only, with `GRANT` for the caps a request carries, to the
//! recipes that seed it (svctest's).

/// The name the fixture's recipe provides
/// (`rootfs/system/config/svcmgr/tests/session-launcher.svc`).
pub const NAME: &[u8] = b"session-launcher.ctl";
/// The reply label of a request the fixture did not relay: its call to
/// procmgr failed, and the request's caps were deleted. Above every label
/// procmgr replies (`procmgr_errors`) and below the request gate's
/// (`gate::REQUEST_REFUSED`).
pub const RELAY_FAILED: u64 = 0x1_0000;
