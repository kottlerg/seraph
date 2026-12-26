// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/bootstrap_errors.rs

//! Bootstrap-protocol error codes: what a creator answers a child, and what
//! the two sides' own functions return. A request the creator's gate does not
//! admit is answered [`crate::gate::REQUEST_REFUSED`], none of these.

/// The creator answers the sender's badge no round: it knows no child of that
/// badge, has served that child its last round, or awaits another child.
pub const NO_CHILD: u64 = 2;
/// A round that failed or does not decode.
pub const INVALID: u64 = 4;
