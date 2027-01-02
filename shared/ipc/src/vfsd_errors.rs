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
/// Refused whatever the badge carries: an `UNMOUNT` of `/`, a session-minter
/// badge whose identity names no minter, and a `PATH_ROOT` at or below
/// `/data/owners`. A badge the label is not served on is the request gate's
/// refusal (`crate::gate`), not this one.
pub const UNAUTHORIZED: u64 = 9;
/// `UNMOUNT` without `UNMOUNT_FORCE` found files open on the mount,
/// which stays mounted; `data[0]` carries the driver's count of live
/// opens. Also a `MOUNT`, which mounted nothing, and an `UNMOUNT`, with 0
/// opens and its driver not asked, that would have taken vfsd's last free
/// service thread into a wait for a system sleep that holds the disks, or that
/// came while other mounts and unmounts held every service thread but one; and a
/// `MOUNT` whose grant the block layer refused since too many of its others wait
/// for a block server. Also a `PATH_ROOT` or an `OWNER_ROOT` that would have
/// taken that thread, which the minter sends again. Codes 7, 8, 10 and 255 are
/// retired and not reused.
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
/// No block layer serves, which finds the disks and has a partition granted
/// (`services/blockd/README.md`): it died and vfsd has not started another yet,
/// or starts none any more. A `MOUNT` and a `GET_SWAP_PARTITION` are refused
/// with it; what is mounted serves on.
pub const NO_BLOCK_LAYER: u64 = 15;
