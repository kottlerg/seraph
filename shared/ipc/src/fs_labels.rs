// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/fs_labels.rs

//! IPC labels for filesystem drivers (FAT, ext4, etc.).
//!
//! vfsd's per-session endpoint requests, [`FS_ADD_SESSION_ENDPOINT`] and
//! [`FS_END_SESSION_ENDPOINT`], are checked against [`ENDPOINT_TABLE`] by the
//! request gate and read by [`decode_endpoint`]; vfsd reads the driver's
//! reply with [`endpoint_reply`] (`services/fs/docs/fs-driver-protocol.md`
//! § Per-session endpoints). The driver's other requests keep their own
//! decoders.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;
use crate::badge::Kind;
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Read from a file node cap or open cap (driver-side). Inline reply:
/// `data[0]` = bytes read, payload follows starting at word 1. Drivers
/// cap per-call payload at the IPC inline ceiling; callers iterate.
pub const FS_READ: u64 = 2;
/// Close an open cap ([`FS_OPEN`]): the driver revokes that open's
/// outstanding [`FS_READ_MEMORY`] pages, deletes its recorded release
/// SEND, frees its record in its session's pages, and retires the open,
/// so the open cap answers `fs_errors::INVALID_BADGE` from then on.
/// Other opens of the file are untouched. A close that leaves its session
/// with no open, the session's liveness cap held nowhere outside the
/// driver, ends the session before the reply, its pages given back. A node
/// cap is answered `fs_errors::INVALID_BADGE`. The caller still cap-deletes the open cap
/// to drop the kernel-side reference. Specified in `services/fs/docs/fs-driver-protocol.md`
/// § Label 3: `FS_CLOSE`.
pub const FS_CLOSE: u64 = 3;
/// Inline write to a file node cap.
///
/// Request: `label = FS_WRITE | (byte_len << 16)` (bits 0-15 = label
/// ID, bits 16-31 = payload byte length, ≤ 504), `data[0]` = file
/// byte offset, payload bytes packed from word 1 onward via
/// `IpcMessageBuilder::bytes(1, &payload)`. Badge must carry the
/// `WRITE` namespace right (see `namespace-protocol::rights`). The 504
/// bytes are the `MSG_DATA_WORDS_MAX` data words less the offset word;
/// a larger write is split over more calls.
///
/// Reply (success label `fs_errors::SUCCESS`): `data[0]` =
/// `bytes_written` (may be short on `NO_SPACE` or on
/// partial-cluster failure; callers iterate). Error labels per
/// [`fs_errors`].
pub const FS_WRITE: u64 = 4;
/// End-of-directory marker in `NS_READDIR` replies.
pub const END_OF_DIR: u64 = 6;
/// Read file content into a cached Memory cap returned in the reply.
///
/// Request: badge identifies the open ([`FS_OPEN`]'s open cap; a node
/// cap is answered `fs_errors::INVALID_BADGE`), `data[0]` = byte offset
/// (no alignment requirement), `data[1]` = client-chosen release cookie
/// (must be non-zero; one full data word the client picks per page, so
/// its width bounds no count). No caps: the driver deletes any the
/// request carries. The page is the open's until released or the open
/// is closed (services/fs/docs/fs-driver-protocol.md § Label 7).
/// Reply: `data[0]` = bytes valid in the returned page starting at
/// the indicated page offset, `data[1]` = the same release cookie
/// echoed back, `data[2]` = byte offset within the returned page
/// where the file's content for the requested `offset` begins,
/// `caps[0]` = single-page Memory cap with `MAP` rights (read-only
/// mapping authority) covering the cached file page.
///
/// `bytes_valid` is bounded by file end, the current cluster
/// boundary on the underlying filesystem, and the page tail
/// (`PAGE_SIZE - memory_data_offset`); callers iterate forward from
/// `offset + bytes_valid` to read past those boundaries.
pub const FS_READ_MEMORY: u64 = 7;
/// Release of a previously-returned page, in either direction.
///
/// Driver-to-client (cooperative eviction): sent on the release endpoint
/// SEND that the [`FS_OPEN`] of the open that read the page carried;
/// `data[0]` = the release cookie naming
/// the Memory cap to unmap. The client unmaps it and replies
/// [`FS_RELEASE_ACK`], first letting a local copy from the page finish
/// within the watchdog window; any other reply label is no ack (the std
/// client sends `fs_errors::IO_ERROR`). After the reply, or the window
/// with none, the driver revokes the page's parent Memory cap.
///
/// Client-to-driver (synchronous release after a read): sent on the
/// open cap the page was read through; `data[0]` = the release cookie
/// from the [`FS_READ_MEMORY`] reply. The driver revokes the page's
/// derived caps and frees its cache slot. Reply: empty body on success
/// (a cookie matching no page of that open is a no-op success);
/// `fs_errors::PERMISSION_DENIED` when the badge carries no namespace
/// rights, `fs_errors::INVALID_BADGE` on a node cap or a closed open.
///
/// See `services/fs/docs/fs-driver-protocol.md` "Label 8:
/// `FS_RELEASE_MEMORY`" for the authoritative contract.
pub const FS_RELEASE_MEMORY: u64 = 8;
/// Client acknowledgement of [`FS_RELEASE_MEMORY`]: synchronous reply,
/// empty body.
pub const FS_RELEASE_ACK: u64 = 9;
/// Mount-time probe from vfsd. Specified in
/// `services/fs/docs/fs-driver-protocol.md` § Label 10: `FS_MOUNT`.
pub const FS_MOUNT: u64 = 10;
/// Write file content from a caller-supplied source Memory cap.
///
/// Mirror of [`FS_READ_MEMORY`] for the write direction. Caller maps,
/// fills, then transfers a Memory cap holding the bytes to write.
///
/// Request: badge identifies the file (per-file cap),
/// `data[0]` = file byte offset (no alignment requirement),
/// `data[1]` = bytes to write from the page (`≤ PAGE_SIZE -
/// memory_data_offset`), `data[2]` = byte offset within the source
/// page where the data begins. `caps[0]` = source Memory cap with
/// at least `MAP` rights, sized one page. Badge must carry the
/// `WRITE` namespace right.
///
/// Reply (label `fs_errors::SUCCESS`): `data[0]` = `bytes_written`
/// (short on `NO_SPACE` or cluster-boundary truncation; callers
/// iterate). `caps[0]` = the source Memory cap moved back to the
/// caller. Errors per [`fs_errors`].
pub const FS_WRITE_MEMORY: u64 = 12;
/// Create a new file in a directory.
///
/// Request: badge = parent-directory cap (must carry `MUTATE_DIR`),
/// `label = FS_CREATE | (name_len << 16)`, name bytes packed from
/// word 0 via `IpcMessageBuilder::bytes(0, name)`. Name validated
/// per `namespace-protocol::validate_name`.
///
/// Reply (label `fs_errors::SUCCESS`): `data[0]` = entry kind (per
/// `namespace_protocol::NodeKind`), `caps[0]` = node cap for the
/// newly-created file. With [`CREATE_OPEN`] the request also carries a
/// session cap and the reply an open cap instead. Errors: as
/// `services/fs/docs/fs-driver-protocol.md` § Label 13: `FS_CREATE` lists
/// them.
pub const FS_CREATE: u64 = 13;
/// [`FS_CREATE`] flag (label bit 32): create the file and open it in one
/// request. `caps[0]` = a copy of the session cap ([`FS_SESSION`]) and
/// `caps[1]` = an optional release SEND, as [`FS_OPEN`] takes them. The
/// driver records the open in the session before it writes the directory
/// entry, so an open the session refuses (`LIMIT`, `OUT_OF_MEMORY`) leaves
/// no entry. Reply (label `fs_errors::SUCCESS`): `data[0]` = entry kind
/// (File), `data[1]` = the file's size, `caps[0]` = the open cap, and no
/// node cap. Specified in `services/fs/docs/fs-driver-protocol.md`
/// § Label 13: `FS_CREATE`.
pub const CREATE_OPEN: u64 = 1 << 32;
/// [`FS_CREATE`] flag (label bit 33), valid only with [`CREATE_OPEN`]:
/// when the directory already holds a file of that name, open that file
/// instead of answering `fs_errors::EXISTS`; a directory of that name is
/// answered `fs_errors::IS_A_DIRECTORY`. Opening a file found by name needs
/// `LOOKUP` on the badge too: without it an existing entry is answered
/// `fs_errors::PERMISSION_DENIED`.
pub const CREATE_OPEN_EXISTING: u64 = 1 << 33;
/// Remove a file or empty directory from a directory.
///
/// Request: badge = parent-directory cap (must carry `MUTATE_DIR`),
/// `label = FS_REMOVE | (name_len << 16)`, name bytes from word 0.
///
/// Reply (label `fs_errors::SUCCESS`): empty body. Errors: as
/// `services/fs/docs/fs-driver-protocol.md` § Label 14: `FS_REMOVE`
/// lists them.
pub const FS_REMOVE: u64 = 14;
/// Create a new (empty) directory in a directory.
///
/// Request: identical shape to [`FS_CREATE`] without its flags
/// ([`CREATE_OPEN`], [`CREATE_OPEN_EXISTING`]), which are refused
/// `fs_errors::INVALID_ARGUMENT`. Badge must carry `MUTATE_DIR`.
/// Allocates one cluster zero-filled with `.` and `..` entries.
///
/// Reply: identical shape to [`FS_CREATE`], `data[0]` = kind (Dir).
pub const FS_MKDIR: u64 = 15;
/// Rename a directory entry within a single directory.
///
/// Request: badge = directory cap (must carry `MUTATE_DIR`),
/// `data[0]` = source name length, `data[1]` = destination name
/// length, name bytes packed contiguously from word 2 via
/// `IpcMessageBuilder::bytes(2, &concat(src, dst))` — source bytes
/// first, destination bytes immediately after with no padding.
///
/// Cross-directory rename is deferred to Issue #89: the request
/// carries one directory cap, so a destination in another directory
/// cannot be named.
///
/// Not atomic: an interrupted rename can leave only the source, both
/// names, or only the destination present. See
/// `services/fs/fat/docs/crash-safety.md`.
///
/// Reply (label `fs_errors::SUCCESS`): empty body. Errors: as
/// `services/fs/docs/fs-driver-protocol.md` § Label 16: `FS_RENAME`
/// lists them.
pub const FS_RENAME: u64 = 16;
/// Truncate a file to a new length.
///
/// Request: badge = file-node cap (must carry `WRITE`),
/// `label = FS_TRUNCATE`, `data[0]` = new length in bytes; only zero
/// is supported. Specified, with its errors, in
/// `services/fs/docs/fs-driver-protocol.md` § Label 17: `FS_TRUNCATE`.
pub const FS_TRUNCATE: u64 = 17;
/// Open a file: mint a per-open cap on the driver's endpoint.
///
/// Request: badge = file-node cap (any non-empty rights), empty body,
/// `caps[0]` = a copy of the session cap ([`FS_SESSION`]), which the
/// driver reads and deletes: every open is made in a session. `caps[1]` =
/// optional release-endpoint SEND for the open's cooperative
/// [`FS_RELEASE_MEMORY`] (omitted to opt out). The open's records live in
/// the session's pages, charged to the session's node. Reply (label
/// `fs_errors::SUCCESS`): `caps[0]` = the open cap, carrying the node cap's
/// rights; its badge names the open (`namespace_protocol::OPEN_INSTANCE`).
/// The open lives until its [`FS_CLOSE`], its node's removal, or its
/// session's end. [`FS_READ_MEMORY`], [`FS_RELEASE_MEMORY`], and
/// [`FS_CLOSE`] go to the open cap; the stateless file labels accept either
/// cap. Errors: `INVALID_ARGUMENT` (no `caps[0]`, or one on another
/// endpoint, or memmgr refuses the session's handle), `INVALID_BADGE` (no such node, a directory, or a `caps[0]` on
/// the driver's endpoint that names no live session), `PERMISSION_DENIED`,
/// `LIMIT` (the session needs a page its node's max refuses),
/// `OUT_OF_MEMORY` (the session needs a page memmgr refuses for want of
/// memory, or the driver's own memory for the open is refused),
/// `TOO_MANY_OPEN` (the driver's open ids are spent, its window for session
/// pages is full, or its `CSpace` takes no more capabilities), `IO_ERROR`
/// (the driver could not mint the open cap, memmgr's call fails or its reply
/// carries no usable page, or the kernel refuses the page's map otherwise).
/// Every refusal deletes the carried caps. Specified in
/// `services/fs/docs/fs-driver-protocol.md` § Label 18: `FS_OPEN`.
pub const FS_OPEN: u64 = 18;
/// Start a filesystem session: the records of the opens made in it live in
/// pages charged to a node of the client.
///
/// Request: badge = any node cap (any non-empty rights), empty body,
/// `caps[0]` = a charge-only handle to the client's node
/// (`services/memmgr/docs/ipc-interface.md` § Node Handles), which the
/// driver keeps for the session's life. The driver takes the session's
/// first page, charged to that node, and holds it until the session ends.
/// Reply (label `fs_errors::SUCCESS`): `caps[0]` = the session cap, a
/// SEND on the driver's endpoint with `IDENTIFY`, whose badge names the
/// session (`namespace_protocol::SESSION`): a copy of it is what [`FS_OPEN`]
/// carries, and the right lets its holder ask the kernel whether a node cap
/// is on this driver's endpoint (`SYS_ENDPOINT_IDENTIFY`); `caps[1]`
/// = the session's liveness cap, a zero-rights Notification cap: the
/// session lives while a copy of it lives outside the driver, and once every
/// copy is gone the driver may end the session, with every open made in it,
/// and give its pages back. An open handed to another process lives only
/// while that process, or another, holds a copy of the liveness cap.
/// Errors: `INVALID_BADGE` (an open cap or a session cap),
/// `PERMISSION_DENIED`, `INVALID_ARGUMENT` (no handle, or memmgr refuses
/// it), `LIMIT` (the node's max refuses the first page), `OUT_OF_MEMORY`
/// (memmgr refuses it for want of memory, or the driver's own memory for the
/// session is refused: the liveness object, its heap, the page tables of
/// the page's map), `IO_ERROR` (memmgr's call fails or its reply carries no
/// usable page, or the driver could not mint the session cap or map the
/// page), `TOO_MANY_OPEN` (the driver's session ids are spent, its window
/// for session pages is full, its session index cannot have its first page,
/// or its `CSpace` takes no more capabilities). Every refusal deletes the handle. Specified in
/// `services/fs/docs/fs-driver-protocol.md` § Label 23: `FS_SESSION`.
pub const FS_SESSION: u64 = 23;
/// Unmount: the driver ends its service and exits.
///
/// Request: un-badged, on the driver's service endpoint, as [`FS_MOUNT`];
/// `data[0]` = caller's compiled [`super::FS_LABELS_VERSION`]; the
/// [`UNMOUNT_FORCE`] flag in the label's flag bits. The driver ends
/// every session whose client is gone; when live opens remain and the
/// request is not forced, it replies `fs_errors::BUSY` with `data[0]` =
/// the live opens and keeps serving. Otherwise it releases every open,
/// as [`FS_CLOSE`] would, replies `fs_errors::SUCCESS`, and exits with
/// [`EXIT_UNMOUNTED`]. Specified in
/// `services/fs/docs/fs-driver-protocol.md` § Label 19: `FS_UNMOUNT`.
pub const FS_UNMOUNT: u64 = 19;
/// [`FS_UNMOUNT`] flag: unmount with live opens, releasing them.
pub const UNMOUNT_FORCE: u64 = 1 << 16;
/// Exit code of a driver that replied to [`FS_UNMOUNT`] and exited: the
/// exit reason its death observers receive is
/// `syscall_abi::encode_exit_code` of it. Specified, with
/// [`EXIT_DEVICE_GONE`], in `services/fs/docs/fs-driver-protocol.md`
/// § Driver exit.
pub const EXIT_UNMOUNTED: u32 = 0;
/// Exit code of a driver that found its block device gone: a region cap or
/// its block device capability revoked.
pub const EXIT_DEVICE_GONE: u32 = 1;

/// Add a per-session endpoint: vfsd hands the driver the receive side of an
/// endpoint it created for one session, and a SEND on it, and the driver
/// serves that session's requests on it from then on, minting every node,
/// open and filesystem-session cap of the session from that SEND.
///
/// Request: un-badged, on the driver's service endpoint, as [`FS_MOUNT`];
/// `data[0]` = caller's compiled [`super::FS_LABELS_VERSION`], `data[1]` =
/// vfsd's key for the endpoint, nonzero; `caps[0]` = the receive side,
/// `caps[1]` = an un-badged SEND with GRANT and IDENTIFY on the same
/// endpoint, from which the session caps the driver mints take IDENTIFY.
/// Reply:
/// `fs_errors::SUCCESS` with no data word and no cap. Errors:
/// `LABEL_VERSION_MISMATCH`, `INVALID_ARGUMENT` (a zero key, a cap
/// missing, or the two caps not a receive side and a SEND on one endpoint),
/// `EXISTS` (the key names an endpoint the driver serves), `TOO_MANY_OPEN`
/// (the driver serves its most per-session endpoints), `OUT_OF_MEMORY` (the
/// wait set or its receive thread could not be made). Every refusal deletes
/// the caps. Specified in `services/fs/docs/fs-driver-protocol.md` § Label
/// 25: `FS_ADD_SESSION_ENDPOINT`.
pub const FS_ADD_SESSION_ENDPOINT: u64 = 25;

/// End a per-session endpoint: the driver takes its receive side out of its
/// wait set, deletes both caps, and ends every filesystem session started on
/// it, its opens closed and its pages given back.
///
/// Request: un-badged, on the driver's service endpoint; `data[0]` =
/// caller's compiled [`super::FS_LABELS_VERSION`], `data[1]` = the key
/// [`FS_ADD_SESSION_ENDPOINT`] named. Reply: `fs_errors::SUCCESS` with no
/// data word and no cap. Errors: `LABEL_VERSION_MISMATCH`,
/// `INVALID_ARGUMENT` (a zero key), `NOT_FOUND` (no endpoint has the
/// key). Specified in `services/fs/docs/fs-driver-protocol.md` § Label 26:
/// `FS_END_SESSION_ENDPOINT`.
pub const FS_END_SESSION_ENDPOINT: u64 = 26;

/// Make a socket node in a directory and bind its endpoint: the binder
/// receives every connection made on the node.
///
/// Request: badge = parent-directory cap (must carry `MUTATE_DIR`),
/// `label = FS_BIND | (name_len << 16)`, name bytes from word 0, as
/// [`FS_MKDIR`] takes them. The driver makes the node and its endpoint,
/// whose memory is charged with the directory's tree.
///
/// Reply (label `fs_errors::SUCCESS`): `data[0]` = entry kind (Socket),
/// `caps[0]` = node cap on the socket, `caps[1]` = the endpoint's
/// RECEIVE cap, which no other request hands out. The endpoint lives until
/// the node is removed, which revokes every cap on it. Errors: as
/// `services/fs/docs/fs-driver-protocol.md` § Label 27: `FS_BIND` lists
/// them; a driver whose filesystem holds no socket answers
/// `UNKNOWN_OPCODE`.
pub const FS_BIND: u64 = 27;
/// Connect to a socket: a SEND on the endpoint its binder receives on.
///
/// Request: badge = socket-node cap (must carry `WRITE`), empty body.
/// Reply (label `fs_errors::SUCCESS`): `caps[0]` = a SEND with `GRANT`
/// on the socket's endpoint, badged with a connection number the driver
/// gives no other connection of the socket, never 0, so the binder tells
/// its connections apart. Errors: as
/// `services/fs/docs/fs-driver-protocol.md` § Label 28: `FS_CONNECT` lists
/// them.
pub const FS_CONNECT: u64 = 28;
/// Make a FIFO node in a directory: a named pipe.
///
/// Request: identical shape to [`FS_MKDIR`]. Badge must carry
/// `MUTATE_DIR`. The driver makes the node and its pipe, whose memory is
/// charged with the directory's tree.
///
/// Reply: identical shape to [`FS_MKDIR`], `data[0]` = kind (Fifo).
/// Errors: as `services/fs/docs/fs-driver-protocol.md` § Label 29:
/// `FS_MKFIFO` lists them; a driver whose filesystem holds no FIFO answers
/// `UNKNOWN_OPCODE`.
pub const FS_MKFIFO: u64 = 29;
/// Open a FIFO's read end: the caps of its pipe that a reader uses.
///
/// Request: badge = FIFO-node cap (must carry `READ`), empty body.
/// Reply (label `fs_errors::SUCCESS`): `data[0]` = the ring's capacity in
/// bytes, `caps[0]` = the ring page (`MAP` and `WRITE`), a
/// `shmem::SpscHeader` and its ring, `caps[1]` = the data notification
/// (`WAIT`), `caps[2]` = the space notification (`NOTIFY`), as
/// `runtime/ruststd`'s pipes use them. An open that finds the pipe closed
/// by either end makes the FIFO a new pipe first, revoking every cap of
/// the spent one; only the mappings its ends made of its ring stay.
/// Errors: as
/// `services/fs/docs/fs-driver-protocol.md` § Label 30:
/// `FS_OPEN_FIFO_READ` lists them.
pub const FS_OPEN_FIFO_READ: u64 = 30;
/// Open a FIFO's write end: as [`FS_OPEN_FIFO_READ`], with the badge
/// carrying `WRITE`, and the reply's `caps[1]` the space notification (`WAIT`)
/// and `caps[2]` the data notification (`NOTIFY`): in both opens `caps[1]` is
/// the notification the end waits on and `caps[2]` the one it rings. Specified
/// in `services/fs/docs/fs-driver-protocol.md` § Label 31:
/// `FS_OPEN_FIFO_WRITE`.
pub const FS_OPEN_FIFO_WRITE: u64 = 31;

/// The operation of a per-session endpoint request, as [`ENDPOINT_TABLE`]
/// admits it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointOp
{
    /// [`FS_ADD_SESSION_ENDPOINT`].
    Add,
    /// [`FS_END_SESSION_ENDPOINT`].
    End,
}

/// The per-session endpoint rows, both un-badged (kind 0, no right): only
/// vfsd holds an un-badged SEND on a driver's service endpoint.
/// [`FS_ADD_SESSION_ENDPOINT`] admits fewer caps than it takes, since the
/// kernel delivers a request whose transfer failed after the sender was
/// committed with none (docs/ipc-design.md § Receive-Failure Policy):
/// [`decode_endpoint`] then refuses it `INVALID_ARGUMENT`.
const ENDPOINT_ROWS: [Row<EndpointOp>; 2] = [
    Row {
        op: EndpointOp::Add,
        opcode: FS_ADD_SESSION_ENDPOINT,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Nothing,
        words: Count::exactly(2),
        caps: Count::between(0, 2),
    },
    Row {
        op: EndpointOp::End,
        opcode: FS_END_SESSION_ENDPOINT,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Nothing,
        words: Count::exactly(2),
        caps: Count::exactly(0),
    },
];

/// The table a driver checks every un-badged per-session endpoint request
/// against, on its service endpoint. The driver consults it for an
/// un-badged request of one of [`ENDPOINT_LABELS`]; its node and open caps'
/// badges are namespace badges, which this table does not read.
pub const ENDPOINT_TABLE: Table<EndpointOp, BadgeLayout> = Table::new(&ENDPOINT_ROWS);

/// Every per-session endpoint label.
pub const ENDPOINT_LABELS: [u64; 2] = [FS_ADD_SESSION_ENDPOINT, FS_END_SESSION_ENDPOINT];

const _: () = core::assert!(
    ENDPOINT_TABLE.serves_labels(&ENDPOINT_LABELS),
    "a per-session endpoint label has no row, or a row no label"
);

/// A per-session endpoint request, as [`decode_endpoint`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointRequest
{
    /// [`FS_ADD_SESSION_ENDPOINT`]: the key, the receive side and the SEND.
    Add
    {
        key: u64, receive: u64, send: u64
    },
    /// [`FS_END_SESSION_ENDPOINT`]: the key.
    End
    {
        key: u64
    },
}

/// Read a request [`ENDPOINT_TABLE`] admitted.
///
/// # Errors
///
/// The `fs_errors` code to reply: `LABEL_VERSION_MISMATCH` when `data[0]`
/// is not this build's [`super::FS_LABELS_VERSION`]; `INVALID_ARGUMENT` for
/// a zero key or an [`FS_ADD_SESSION_ENDPOINT`] without both caps. The
/// caller deletes the request's caps on a refusal.
pub fn decode_endpoint(admitted: &Admitted<'_, EndpointOp>) -> Result<EndpointRequest, u64>
{
    use crate::fs_errors::{INVALID_ARGUMENT, LABEL_VERSION_MISMATCH};
    if admitted.word(0) != u64::from(super::FS_LABELS_VERSION)
    {
        return Err(LABEL_VERSION_MISMATCH);
    }
    let key = admitted.word(1);
    if key == 0
    {
        return Err(INVALID_ARGUMENT);
    }
    match admitted.op()
    {
        EndpointOp::Add => match admitted.caps()
        {
            &[receive, send] => Ok(EndpointRequest::Add { key, receive, send }),
            _ => Err(INVALID_ARGUMENT),
        },
        EndpointOp::End => Ok(EndpointRequest::End { key }),
    }
}

/// The message of a per-session endpoint request, as vfsd sends it:
/// [`decode_endpoint`] reads it back as `request`.
#[must_use]
pub fn endpoint_message(request: &EndpointRequest) -> IpcMessage
{
    let (label, key, caps) = match *request
    {
        EndpointRequest::Add { key, receive, send } =>
        {
            (FS_ADD_SESSION_ENDPOINT, key, [receive, send].len())
        }
        EndpointRequest::End { key } => (FS_END_SESSION_ENDPOINT, key, 0),
    };
    let held = match *request
    {
        EndpointRequest::Add { receive, send, .. } => [receive, send],
        EndpointRequest::End { .. } => [0, 0],
    };
    let mut msg = IpcMessage::builder(label).words(0, &[u64::from(super::FS_LABELS_VERSION), key]);
    for &cap in held.get(..caps).unwrap_or_default()
    {
        msg = msg.cap(cap);
    }
    msg.build()
}

/// A driver's answer to a per-session endpoint request, as
/// [`endpoint_reply`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointReply
{
    /// `fs_errors::SUCCESS`.
    Done,
    /// One of the codes the requests document, which the label is.
    Refused(u64),
}

/// The codes a driver answers a per-session endpoint request with, other
/// than `SUCCESS`.
pub const ENDPOINT_REFUSALS: [u64; 6] = [
    crate::fs_errors::LABEL_VERSION_MISMATCH,
    crate::fs_errors::INVALID_ARGUMENT,
    crate::fs_errors::EXISTS,
    crate::fs_errors::TOO_MANY_OPEN,
    crate::fs_errors::OUT_OF_MEMORY,
    crate::fs_errors::NOT_FOUND,
];

/// Read a driver's reply to a per-session endpoint request: `None` for a
/// reply that carries a data word or a cap, or whose label is neither
/// `SUCCESS` nor one of [`ENDPOINT_REFUSALS`], the gate's refusal among
/// them, which vfsd takes as the driver's failure. The caller deletes any
/// cap the reply carries.
#[must_use]
pub fn endpoint_reply(reply: &IpcMessage) -> Option<EndpointReply>
{
    if reply.word_count() != 0 || !reply.caps().is_empty()
    {
        return None;
    }
    if reply.label == crate::fs_errors::SUCCESS
    {
        return Some(EndpointReply::Done);
    }
    ENDPOINT_REFUSALS
        .contains(&reply.label)
        .then_some(EndpointReply::Refused(reply.label))
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a per-session endpoint's request table, requests and
    //! replies (`crate::property`).

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of an fs driver's per-session endpoint table
    /// that fails (`property::request_gate_holds`). The longest loop is the
    /// byte compare of the admitted request's 6 data words with the message's,
    /// 48 bytes, so an unwind bound of 50 covers it, the search of the table's
    /// rows and the walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_endpoint_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::ENDPOINT_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every un-badged per-session endpoint request of up to 2 data words
    /// that the table admits is read by `fs_labels::decode_endpoint` with
    /// its nonzero key and this build's version, or refused with one of the
    /// decoder's two codes, and read back as `fs_labels::endpoint_message`
    /// builds it (`property::fs::fs_endpoint_request_reads_back`). 2 words hold
    /// every request. The longest loop is the byte compare of the 2 data
    /// words, 16 bytes, so an unwind bound of 20 covers it and the search of
    /// the 2 rows.
    #[kani::proof]
    #[kani::unwind(20)]
    fn every_endpoint_request_reads_back()
    {
        property::fs::fs_endpoint_request_reads_back(&property::any_message::<2>());
    }

    /// Every message read as a driver's reply to a per-session endpoint
    /// request is done, refused or failed by its label, its data words and
    /// its caps alone (`property::fs::fs_endpoint_reply_reads_what_it_carries`).
    /// The longest loop is the search of the 6 refusal codes, so an unwind
    /// bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_endpoint_reply_reads_what_it_carries()
    {
        property::fs::fs_endpoint_reply_reads_what_it_carries(&property::any_message::<4>());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::string::String;
    use std::vec::Vec;

    use super::*;
    use crate::fs_errors;
    use crate::gate::Refusal;

    fn admit(msg: &IpcMessage, badge: u64) -> Result<EndpointRequest, u64>
    {
        let msg = IpcMessage { badge, ..*msg };
        let admitted = crate::gate::gate_with(&ENDPOINT_TABLE, &msg, |_| {})
            .map_err(|refused| refused.refusal().code())?;
        decode_endpoint(&admitted)
    }

    // Defect caught: a request whose decode loses or alters a field.
    #[test]
    fn each_request_reads_back_as_built()
    {
        for request in [
            EndpointRequest::Add {
                key: 7,
                receive: 0x31,
                send: 0x32,
            },
            EndpointRequest::End { key: u64::MAX },
        ]
        {
            assert_eq!(admit(&endpoint_message(&request), 0), Ok(request));
        }
    }

    // Defect caught: a request of another build's wire read as this one's,
    // or a zero key admitted, which names no endpoint.
    #[test]
    fn another_version_and_a_zero_key_are_refused()
    {
        let old = IpcMessage::builder(FS_END_SESSION_ENDPOINT)
            .word(0, u64::from(crate::FS_LABELS_VERSION) - 1)
            .word(1, 7)
            .build();
        assert_eq!(admit(&old, 0), Err(fs_errors::LABEL_VERSION_MISMATCH));
        let zero = endpoint_message(&EndpointRequest::End { key: 0 });
        assert_eq!(admit(&zero, 0), Err(fs_errors::INVALID_ARGUMENT));
    }

    // Defect caught: an add whose cap transfer failed read as one with caps
    // it does not carry.
    #[test]
    fn an_add_without_both_caps_is_refused()
    {
        let one = IpcMessage::builder(FS_ADD_SESSION_ENDPOINT)
            .word(0, u64::from(crate::FS_LABELS_VERSION))
            .word(1, 7)
            .cap(0x31)
            .build();
        assert_eq!(admit(&one, 0), Err(fs_errors::INVALID_ARGUMENT));
        let none = endpoint_message(&EndpointRequest::End { key: 7 });
        let none = IpcMessage {
            label: FS_ADD_SESSION_ENDPOINT,
            ..none
        };
        assert_eq!(admit(&none, 0), Err(fs_errors::INVALID_ARGUMENT));
    }

    // Defect caught: an end that carries caps, or a request of the wrong
    // word count, reaching the decoder.
    #[test]
    fn the_gate_refuses_the_wrong_shape()
    {
        let end_with_cap = IpcMessage::builder(FS_END_SESSION_ENDPOINT)
            .word(0, u64::from(crate::FS_LABELS_VERSION))
            .word(1, 7)
            .cap(0x31)
            .build();
        assert_eq!(admit(&end_with_cap, 0), Err(Refusal::CapCount.code()));
        let short = IpcMessage::builder(FS_END_SESSION_ENDPOINT)
            .word(0, u64::from(crate::FS_LABELS_VERSION))
            .build();
        assert_eq!(admit(&short, 0), Err(Refusal::WordCount.code()));
        assert_eq!(
            admit(&IpcMessage::new(FS_MOUNT), 0),
            Err(Refusal::UnknownLabel.code())
        );
    }

    /// The per-session endpoint request seeds of the fuzz target `ipc`
    /// (`fuzz/ipc/seeds/fs-endpoint-*` of a request label), each with its
    /// file name, read as the target reads its input: the label, the caps
    /// the shape word counts, and the data words.
    fn endpoint_seeds() -> Vec<(String, IpcMessage)>
    {
        use crate::property::{MAX_INPUT, META_WORDS};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc/seeds");
        let mut seeds = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap()
        {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = std::fs::read(&path).unwrap();
            let bytes = bytes.get(..MAX_INPUT).unwrap_or(&bytes);
            let words: Vec<u64> = bytes
                .chunks(8)
                .map(|chunk| {
                    let mut le = [0u8; 8];
                    le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
                    u64::from_le_bytes(le)
                })
                .collect();
            let label = words.first().copied().unwrap_or(0);
            if !name.starts_with("fs-endpoint-") || !ENDPOINT_LABELS.contains(&label)
            {
                continue;
            }
            let shape = words.get(1).copied().unwrap_or(0).to_le_bytes();
            let caps = usize::from(shape[0]) % (crate::MSG_CAP_SLOTS_MAX + 1);
            let mut msg =
                IpcMessage::builder(label).words(0, words.get(META_WORDS..).unwrap_or_default());
            for &cap in words.get(2..2 + caps).unwrap_or_default()
            {
                msg = msg.cap(cap);
            }
            seeds.push((name, msg.build()));
        }
        seeds
    }

    // Defect caught: a bump of `FS_LABELS_VERSION` that left a request
    // seed on the old version, so the search started from the version
    // refusal and never from the request paths the seed was written for.
    // Each seed carries this build's version and passes the version check,
    // apart from the one named `-old-version`, which carries the version
    // before it and is refused for it.
    #[test]
    fn every_endpoint_request_seed_carries_this_version()
    {
        let seeds = endpoint_seeds();
        let version = u64::from(crate::FS_LABELS_VERSION);
        let mut decoded = [false; 2];
        for (name, msg) in &seeds
        {
            let outcome = admit(msg, 0);
            if name.ends_with("-old-version")
            {
                assert_eq!(msg.word(0), version - 1, "seed {name}");
                assert_eq!(
                    outcome,
                    Err(fs_errors::LABEL_VERSION_MISMATCH),
                    "seed {name}"
                );
                continue;
            }
            assert_eq!(msg.word(0), version, "seed {name} carries another version");
            assert_ne!(
                outcome,
                Err(fs_errors::LABEL_VERSION_MISMATCH),
                "seed {name}"
            );
            match outcome
            {
                Ok(EndpointRequest::Add { .. }) => decoded[0] = true,
                Ok(EndpointRequest::End { .. }) => decoded[1] = true,
                Err(_) =>
                {}
            }
        }
        assert_eq!(
            decoded,
            [true, true],
            "no seed of an add or of an end decodes"
        );
    }

    // Defect caught: vfsd acting on a reply that carries more than a code,
    // or on a code the requests do not document.
    #[test]
    fn a_reply_is_read_by_its_label_alone_when_bare()
    {
        assert_eq!(
            endpoint_reply(&IpcMessage::new(fs_errors::SUCCESS)),
            Some(EndpointReply::Done)
        );
        assert_eq!(
            endpoint_reply(&IpcMessage::new(fs_errors::TOO_MANY_OPEN)),
            Some(EndpointReply::Refused(fs_errors::TOO_MANY_OPEN))
        );
        assert_eq!(endpoint_reply(&IpcMessage::new(fs_errors::IO_ERROR)), None);
        assert_eq!(
            endpoint_reply(&IpcMessage::new(crate::gate::REQUEST_REFUSED)),
            None
        );
        let worded = IpcMessage::builder(fs_errors::SUCCESS).word(0, 1).build();
        assert_eq!(endpoint_reply(&worded), None);
        let capped = IpcMessage::builder(fs_errors::SUCCESS).cap(0x31).build();
        assert_eq!(endpoint_reply(&capped), None);
    }
}
