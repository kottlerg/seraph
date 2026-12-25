// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/bootstrap_errors.rs

//! Bootstrap-protocol error codes: what a creator answers a child, and what
//! the two sides' own functions return. A request the creator's gate does not
//! admit is answered [`crate::gate::REQUEST_REFUSED`], none of these.

/// Creator has no bootstrap plan for the sending child's badge.
pub const NO_CHILD: u64 = 2;
/// Creator's bootstrap plan for this child is already drained.
pub const EXHAUSTED: u64 = 3;
/// A round that failed or does not decode; and, to the creator itself, a
/// message of its child's that the request gate refused.
pub const INVALID: u64 = 4;
