// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/fs_errors.rs

//! Error replies from filesystem drivers (FAT, …).

/// Request handled.
pub const SUCCESS: u64 = 0;
/// File not found, or filesystem failed to validate on mount.
pub const NOT_FOUND: u64 = 1;
/// A failure: a block access failed, the volume is corrupt, the driver could
/// not mint a capability, a call to memmgr failed or its reply carried no
/// usable page, the kernel refused a session page's map for a reason other
/// than memory, or the driver's cache has no page to read a block into (memmgr
/// refuses it one and it holds none it can reuse), which the client may retry.
/// Never a want of the memory the request itself needs (`OUT_OF_MEMORY`) or a
/// bound (`TOO_MANY_OPEN`, `LIMIT`); services/fs/docs/fs-driver-protocol.md §
/// Refusals: memory, bounds, and failures.
pub const IO_ERROR: u64 = 2;
/// Refused at a bound of the driver's: its per-client bookkeeping, which
/// clients' sessions and opens hold, is full or cannot grow however it would
/// be funded. It lifts as other clients close, or, where its growth was
/// refused (the session index's first page, a `CSpace` top-up), as memory
/// comes back, so a client may retry it later. Its session or open ids are
/// spent, its window for session pages is full, an open is lent its
/// most pages, its session index cannot have its first page, or its
/// `CSpace` takes no more capabilities (it has fewer free slots than the
/// request takes and cannot grow, whether memmgr refuses the page or the
/// kernel the growth, or it has no slot for a capability the request keeps);
/// and its node table holds its most nodes (`FS_CREATE`, a create that
/// opens, `FS_MKDIR`, `FS_RENAME`).
pub const TOO_MANY_OPEN: u64 = 3;
/// File badge is invalid or expired.
pub const INVALID_BADGE: u64 = 4;
/// `FS_READ_MEMORY` cookie is zero, which names no page, or an
/// `FS_WRITE_MEMORY` byte range does not fit its source page (zero count, or
/// offset plus count past the page).
pub const BAD_MEMORY_OFFSET: u64 = 6;
/// The handler refuses the operation for its rights: the new node's cap
/// would carry none, say, or an `FS_CREATE` that may open an existing file
/// found one and the badge lacks `LOOKUP`. A badge that lacks the right its
/// label requires never reaches a handler: the request gate refuses the
/// request with `gate::REQUEST_REFUSED`.
pub const PERMISSION_DENIED: u64 = 7;
/// Mutation refused: the target name already exists in the parent
/// directory (`FS_CREATE`, `FS_MKDIR`, `FS_RENAME` destination). Code 8 is
/// retired and not reused.
pub const EXISTS: u64 = 9;
/// Mutation refused: the volume has no free cluster, the parent
/// directory has no room for a new entry (FAT16 fixed root full;
/// FAT32 cluster-chain extension failed), or a write would end past
/// the largest file size the filesystem records.
pub const NO_SPACE: u64 = 10;
/// `FS_REMOVE` refused: the target directory is non-empty.
pub const NOT_EMPTY: u64 = 11;
/// Operation refused because the target is a directory (e.g.
/// `FS_WRITE` on a directory cap) or because the operation is
/// permitted only on files.
pub const IS_A_DIRECTORY: u64 = 12;
/// `FS_UNMOUNT` without `UNMOUNT_FORCE` refused: live opens remain;
/// `data[0]` carries their count.
pub const BUSY: u64 = 13;
/// Refused at a bound of the client's: the page a session needs is over the
/// max of the session's node, or of an ancestor (`FS_SESSION`, `FS_OPEN` and
/// `FS_READ_MEMORY` in a session), or the block device refused the
/// driver's buffers at its region bound (`FS_MOUNT`,
/// `blk_errors::REGION_LIMIT`).
pub const LIMIT: u64 = 14;
/// The request is not one the label takes: a capability it carries is not
/// what the label takes (memmgr refuses the node handle of an `FS_SESSION`,
/// or of the session an `FS_OPEN` or `FS_READ_MEMORY` needs a page for, or
/// the handle is missing), or its lengths or names are malformed: an
/// `FS_WRITE` payload length of zero or past the message, an empty
/// `FS_REMOVE` name or one past the message, a name an `FS_CREATE` or
/// `FS_MKDIR` cannot create, an `FS_RENAME` source `validate_name` refuses
/// or destination it cannot create, and malformed `FS_RENAME` lengths.
pub const INVALID_ARGUMENT: u64 = 15;
/// Refused for want of memory, which a later request can outlive. memmgr
/// refused the page a session needs (`FS_SESSION`, `FS_OPEN` and
/// `FS_READ_MEMORY` in a session) as exhaustion, the free pool at the growth
/// floor its node may not take (`memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS` or
/// `OUT_OF_MEMORY_BEST_EFFORT`) or memmgr's own metadata not growing
/// (`memmgr_errors::QUOTA`), not by a max (`LIMIT`); or the driver's own
/// memory was refused, for want of memory or by a max of the driver's
/// own node: its heap cannot grow for a buffer the request needs, or memmgr
/// refuses a page of its node table (`FS_CREATE`, a create that opens,
/// `FS_MKDIR`, `FS_RENAME`) or the liveness Notification's object, or the
/// page tables the map of a session page or of an `FS_WRITE_MEMORY` source
/// page needs are refused.
pub const OUT_OF_MEMORY: u64 = 16;
/// The bytes of an `FS_WRITE` or `FS_WRITE_MEMORY` were not written: they lie
/// farther past the file's end than the driver fills in one request. The file
/// is longer than before, its new bytes read as zeros, and `data[0]` carries
/// its new length, still below the request's offset. The client sends the same
/// request again until it answers another code.
pub const EXTENDED: u64 = 17;
/// The endpoint does not serve this label, though the protocol's table admits
/// it: a service-level `FS_*` label on a per-session endpoint or on a tmpfs
/// endpoint, a socket or FIFO label (`FS_BIND`, `FS_CONNECT`, `FS_MKFIFO` and a
/// FIFO's opens) on a driver whose filesystem holds no such node, or an `FS_*`
/// label on a node of vfsd's. An app tree's endpoint answers a service-level
/// label `PERMISSION_DENIED`. A label no row of the table names is refused by
/// the request gate instead, with `gate::REQUEST_REFUSED`.
pub const UNKNOWN_OPCODE: u64 = 0xFF;
