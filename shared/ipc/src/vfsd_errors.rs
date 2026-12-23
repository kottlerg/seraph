// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/vfsd_errors.rs

//! Error replies from vfsd.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// File / path not found, or mount-path invalid.
pub const NOT_FOUND: u64 = 1;
/// No mount covers the requested path / partition not found.
pub const NO_MOUNT: u64 = 2;
/// Reserved; not emitted by the current vfsd.
pub const NO_FS_MODULE: u64 = 3;
/// Failed to spawn filesystem driver.
pub const SPAWN_FAILED: u64 = 4;
/// I/O error or mount failed at the driver.
pub const IO_ERROR: u64 = 5;
/// The mount table is full, or a session-minter request is past one of vfsd's
/// session bounds: `vfsd_labels::MAX_SESSIONS`, `MAX_ANCHORS`,
/// `MAX_OWNER_WATCHES`, or the filesystem drivers or driver endpoints a
/// session reaches (`services/vfsd/docs/vfs-ipc-interface.md` § Bounds).
pub const TABLE_FULL: u64 = 6;
/// Caller's badge is not served the label (`vfsd_labels::served_on`): it is
/// not a client badge carrying the label's right (e.g. `SEED_AUTHORITY` for
/// `GET_SYSTEM_ROOT_CAP`). A session-minter badge whose identity names no
/// minter, and a `PATH_ROOT` at or below `/data/owners`, are refused it too.
pub const UNAUTHORIZED: u64 = 9;
/// Caller's compiled `VFSD_LABELS_VERSION` does not match the receiver's.
/// The handshake-checked entry point (`GET_SYSTEM_ROOT_CAP`),
/// `GET_SWAP_PARTITION` and `UNMOUNT` carry the caller's version as `data[0]`;
/// mismatch here means the caller was built against a different revision of
/// `shared/ipc`.
pub const LABEL_VERSION_MISMATCH: u64 = 10;
/// `UNMOUNT` without `UNMOUNT_FORCE` found files open on the mount,
/// which stays mounted; `data[0]` carries the driver's count of live
/// opens. Codes 7 and 8 are retired and not reused.
pub const BUSY: u64 = 11;
/// A session-minter request's session id, or an `UNWATCH_OWNERS` watch id,
/// names no open session or watch of the calling minter
/// (`vfsd_labels::END_SESSION`).
pub const NO_SESSION: u64 = 12;
/// A session-minter request's words or caps are out of protocol
/// (`vfsd_labels::decode_minter`).
pub const INVALID_ARGUMENT: u64 = 13;
/// A session's record page could not be charged to its node or mapped, or
/// vfsd's heap or `CSpace` could not hold what the request needs.
pub const OUT_OF_MEMORY: u64 = 14;
/// Unknown opcode on vfsd endpoint.
pub const UNKNOWN_OPCODE: u64 = 0xFF;
