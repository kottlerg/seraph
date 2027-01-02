// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blockd_errors.rs

//! Error replies of blockd's protocol (`services/blockd/README.md`).

/// Request handled.
pub const SUCCESS: u64 = 0;
/// No record at the index, or no disk of the source and number named.
pub const NO_DISK: u64 = 1;
/// The disk is still being read, or is removed: it has no partition to give.
pub const NOT_HELD: u64 = 2;
/// The range is no partition of the disk's table.
pub const NO_PARTITION: u64 = 3;
/// The disk's block server refused the grant, did not answer in its time, or is
/// gone.
pub const BLOCK_FAULT: u64 = 4;
/// As many grants wait for block servers as blockd asks at once. Nothing was
/// asked; the request can be sent again.
pub const BUSY: u64 = 5;
/// blockd's heap or `CSpace` cannot hold what the request needs.
pub const OUT_OF_MEMORY: u64 = 6;
/// A word holds a value its label does not define, or the presenter is
/// registered already.
pub const INVALID_REQUEST: u64 = 7;
