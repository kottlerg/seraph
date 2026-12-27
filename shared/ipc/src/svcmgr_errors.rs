// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/svcmgr_errors.rs

//! Error replies from svcmgr.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// Reserved; not emitted by the current svcmgr.
pub const TABLE_FULL: u64 = 1;
/// Invalid service name (too long / malformed).
pub const INVALID_NAME: u64 = 2;
/// A cap could not be used: `PUBLISH_ENDPOINT`'s `caps[0]` is the handle 0,
/// which names no capability and which the kernel never delivers, or
/// `QUERY_ENDPOINT` could not derive from the stored cap: its publisher is
/// gone, and the entry is removed, or svcmgr was short of a slot, and the
/// entry stays.
pub const INSUFFICIENT_CAPS: u64 = 3;
/// Reserved; not emitted by the current svcmgr.
pub const EVENT_QUEUE_FAILED: u64 = 4;
/// Discovery registry lookup: name is not published.
pub const UNKNOWN_NAME: u64 = 5;
/// Discovery registry publish: duplicate name, or no memory in svcmgr to
/// keep the entry.
pub const REGISTER_REJECTED: u64 = 6;
/// `HANDOVER_COMPLETE`: the handover has already run.
pub const UNAUTHORIZED: u64 = 8;
/// Client-side: the underlying `ipc_call` returned `Err` (no reply
/// from svcmgr, transport-level failure), for a client that reports it
/// in the svcmgr status space. Never emitted by svcmgr itself; no
/// in-tree client synthesises it.
pub const IPC_FAILED: u64 = 9;
