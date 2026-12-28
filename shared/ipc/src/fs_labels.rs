// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/fs_labels.rs

//! IPC labels for filesystem drivers (FAT, ext4, etc.).
//!
//! A driver checks every request, on whichever of its endpoints it arrives,
//! against the request gate's `namespace_protocol::driver::TABLE`, which holds
//! these labels beside the `NS_*` ones, and reads each with the decoders of
//! that module. vfsd's per-session endpoint requests,
//! [`FS_ADD_SESSION_ENDPOINT`] and [`FS_END_SESSION_ENDPOINT`], are read by
//! [`decode_endpoint`] here, beside the encoder and the reply
//! ([`endpoint_message`], [`endpoint_reply`]) that vfsd uses
//! (`services/fs/docs/fs-driver-protocol.md` § Per-session endpoints). A client
//! reads the replies of the two reads with [`read_reply`] and
//! [`read_memory_reply`], and every other but a write's with
//! [`crate::reply::take`]. The reply to an `FS_WRITE` or an
//! [`FS_WRITE_MEMORY`] varies in shape too, and `take` would refuse it, deleting
//! a source cap it returns: an append's success carries a second word, an
//! `fs_errors::EXTENDED` the file's new length, and every reply of the
//! driver's to an [`FS_WRITE_MEMORY`] the source cap. A client reads it by
//! `services/fs/docs/fs-driver-protocol.md` § Label 4: `FS_WRITE` and § Label
//! 12: `FS_WRITE_MEMORY`.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;

/// How long a fatal service waits for a filesystem driver's answer to one
/// call (`docs/supervision.md` § Fatal Services, rule 2): far above what a
/// lookup, a listing or a page read takes on a driver whose disk answers. A
/// disk that stalls for longer fails the call, which the service takes as the
/// driver's failure and, where a later call can outlive it, makes again.
pub const FS_ANSWER_TIMEOUT_MS: u32 = 10_000;

/// Read from a file node cap or open cap (driver-side). Inline reply:
/// `data[0]` = bytes read, payload follows starting at word 1. Drivers
/// cap per-call payload at the IPC inline ceiling; callers iterate.
pub const FS_READ: u64 = 2;
/// Close an open cap ([`FS_OPEN`]): the driver revokes that open's outstanding
/// [`FS_READ_MEMORY`] pages, frees its record in its session's pages, and
/// retires the open, so the open cap answers `fs_errors::INVALID_BADGE` from
/// then on. Other opens of the file are untouched. A close that leaves its
/// session with no open, the session's liveness cap held nowhere outside the
/// driver, ends the session before the reply, its pages given back. Sent on an
/// open cap alone. The caller still cap-deletes the open cap to drop the
/// kernel-side reference. Specified in `services/fs/docs/fs-driver-protocol.md`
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
/// `bytes_written` (may be short on `NO_SPACE` or on partial-cluster failure;
/// callers iterate). Error labels per [`fs_errors`]. With [`WRITE_APPEND`] the
/// bytes go to the end of the file.
pub const FS_WRITE: u64 = 4;
/// [`FS_WRITE`] and [`FS_WRITE_MEMORY`] flag (label bit 32): write at the end
/// of the file, which the driver reads and writes at within the one request, so
/// no other writer's bytes are overwritten and no gap is left. `data[0]` names
/// no offset and is 0. A success reply carries `data[1]` = the file's end after
/// the write, past `data[0]` as without the flag. Specified in
/// `services/fs/docs/fs-driver-protocol.md` § Label 4: `FS_WRITE`.
pub const WRITE_APPEND: u64 = 1 << 32;
/// End-of-directory marker in `NS_READDIR` replies.
pub const END_OF_DIR: u64 = 6;
/// Read file content into a cached Memory cap returned in the reply.
///
/// Request: badge identifies the open ([`FS_OPEN`]'s open cap, which must
/// carry `READ`), `data[0]` = byte offset
/// (no alignment requirement), `data[1]` = client-chosen release cookie
/// (must be non-zero; one full data word the client picks per page, so
/// its width bounds no count). No caps. The page is the open's until released or the open
/// is closed (services/fs/docs/fs-driver-protocol.md § Label 7).
/// Reply: `data[0]` = bytes valid in the returned page starting at
/// the indicated page offset, `data[1]` = the same release cookie
/// echoed back, `data[2]` = byte offset within the returned page
/// where the file's content for the requested `offset` begins,
/// `caps[0]` = single-page Memory cap with `MAP` rights (read-only
/// mapping authority) covering a page the driver lends: a copy of the
/// file's bytes, zero elsewhere, charged to the session's node.
///
/// `bytes_valid` is bounded by file end, the current cluster
/// boundary on the underlying filesystem, and the page tail
/// (`PAGE_SIZE - memory_data_offset`); callers iterate forward from
/// `offset + bytes_valid` to read past those boundaries.
pub const FS_READ_MEMORY: u64 = 7;
/// Give back a page [`FS_READ_MEMORY`] lent, once the client has read it.
///
/// Sent on the open cap the page was read through; `data[0]` = the release
/// cookie from the [`FS_READ_MEMORY`] reply. The driver revokes the page's
/// derived caps and takes the page back. Reply: empty body on success (a cookie
/// matching no page of that open is a no-op success);
/// `fs_errors::INVALID_BADGE` on a closed open.
///
/// See `services/fs/docs/fs-driver-protocol.md` "Label 8:
/// `FS_RELEASE_MEMORY`" for the authoritative contract.
pub const FS_RELEASE_MEMORY: u64 = 8;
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
/// (short on `NO_SPACE` or cluster-boundary truncation; callers iterate).
/// Errors per [`fs_errors`], `EXTENDED` with the file's new length in
/// `data[0]`. In every reply of the driver's, an error included, `caps[0]` =
/// the source Memory cap moved back to the caller. With [`WRITE_APPEND`] the
/// bytes go to the end of the file.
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
/// request. `caps[0]` = a copy of the session cap ([`FS_SESSION`]), as
/// [`FS_OPEN`] takes it. The driver records the open in the session before it
/// writes the directory entry, so an open the session refuses (`LIMIT`,
/// `OUT_OF_MEMORY`) leaves no entry. Reply (label `fs_errors::SUCCESS`):
/// `data[0]` = entry kind (File), `data[1]` = the file's size, `caps[0]` = the
/// open cap, and no node cap. Specified in
/// `services/fs/docs/fs-driver-protocol.md` § Label 13: `FS_CREATE`.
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
/// `caps[0]` = a copy of the session cap ([`FS_SESSION`]), which the driver
/// reads and deletes: every open is made in a session. The open's records live
/// in the session's pages, charged to the session's node. Reply (label
/// `fs_errors::SUCCESS`): `caps[0]` = the open cap, carrying the node cap's
/// rights; its badge names the open (`namespace_protocol::OPEN_INSTANCE`). The
/// open lives until its [`FS_CLOSE`], its node's removal, or its session's end.
/// [`FS_READ_MEMORY`], [`FS_RELEASE_MEMORY`], and [`FS_CLOSE`] go to the open
/// cap; the stateless file labels accept either cap. Errors: `INVALID_ARGUMENT`
/// (no `caps[0]`, or one on another endpoint, or memmgr refuses the session's
/// handle), `INVALID_BADGE` (no such node, a directory, or a `caps[0]` on the
/// driver's endpoint that names no live session), `LIMIT` (the session needs a
/// page its node's max refuses), `OUT_OF_MEMORY` (the session needs a page
/// memmgr refuses for want of memory, or the driver's own memory for the open
/// is refused), `TOO_MANY_OPEN` (the driver's open ids are spent, its window
/// for session pages is full, or its `CSpace` takes no more capabilities),
/// `IO_ERROR` (the driver could not mint the open cap, memmgr's call fails or
/// its reply carries no usable page, or the kernel refuses the page's map
/// otherwise). Every refusal deletes the carried cap. Specified in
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
/// Errors: `INVALID_BADGE` (a node the driver no longer holds),
/// `INVALID_ARGUMENT` (no handle, or memmgr refuses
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
/// Request: un-badged, on the driver's service endpoint, as [`FS_MOUNT`],
/// with no data word; the [`UNMOUNT_FORCE`] flag in the label's flag bits. The driver ends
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
/// `data[0]` = vfsd's key for the endpoint, nonzero; `caps[0]` = the receive side,
/// `caps[1]` = an un-badged SEND with GRANT and IDENTIFY on the same
/// endpoint, from which the session caps the driver mints take IDENTIFY.
/// Reply:
/// `fs_errors::SUCCESS` with no data word and no cap. Errors:
/// `INVALID_ARGUMENT` (a zero key, a cap missing, or the two caps not a receive side and a SEND on one endpoint),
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
/// Request: un-badged, on the driver's service endpoint; `data[0]` = the
/// key [`FS_ADD_SESSION_ENDPOINT`] named. Reply: `fs_errors::SUCCESS` with
/// no data word and no cap. Errors: `INVALID_ARGUMENT` (a zero key), `NOT_FOUND` (no endpoint has the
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

/// The operation of a per-session endpoint request, as the
/// driver's table (`namespace_protocol::driver::TABLE`) admits it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointOp
{
    /// [`FS_ADD_SESSION_ENDPOINT`].
    Add,
    /// [`FS_END_SESSION_ENDPOINT`].
    End,
}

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

/// Read a per-session endpoint request of the operation `op` from the data
/// words and the capabilities of a request the driver's table admitted: the
/// key is the first word.
///
/// # Errors
///
/// The `fs_errors` code to reply: `INVALID_ARGUMENT` for a zero key or an
/// [`FS_ADD_SESSION_ENDPOINT`] without both caps. The caller deletes the
/// request's caps on a refusal.
pub fn decode_endpoint(op: EndpointOp, words: &[u64], caps: &[u64])
-> Result<EndpointRequest, u64>
{
    use crate::fs_errors::INVALID_ARGUMENT;
    let key = match words.first()
    {
        Some(&key) if key != 0 => key,
        _ => return Err(INVALID_ARGUMENT),
    };
    match op
    {
        EndpointOp::Add => match caps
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
    let mut msg = IpcMessage::builder(label).word(0, key);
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
pub const ENDPOINT_REFUSALS: [u64; 5] = [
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

/// The codes [`FS_MOUNT`] is refused with.
pub const MOUNT_REFUSALS: [u64; 3] = [
    crate::fs_errors::NOT_FOUND,
    crate::fs_errors::IO_ERROR,
    crate::fs_errors::LIMIT,
];

/// A driver's answer to [`FS_UNMOUNT`], as [`unmount_reply`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmountReply
{
    /// It released every open and exits.
    Done,
    /// It serves on: this many opens are live.
    Busy(u64),
}

/// Read a driver's reply to [`FS_UNMOUNT`]: `SUCCESS` with no data word, or
/// `BUSY` with the one word that counts the live opens. `None` for a reply
/// with a cap, another label or other words, which vfsd takes as the driver's
/// failure. The caller deletes any cap the reply carries.
#[must_use]
pub fn unmount_reply(reply: &IpcMessage) -> Option<UnmountReply>
{
    match (reply.label, reply.words(), reply.caps())
    {
        (crate::fs_errors::SUCCESS, [], []) => Some(UnmountReply::Done),
        (crate::fs_errors::BUSY, &[live], []) => Some(UnmountReply::Busy(live)),
        _ => None,
    }
}

/// Read a driver's reply to an [`FS_READ`] that asked for `asked` bytes: the
/// bytes of the file it carries, none at or past its end. `None` for a reply
/// that is no `SUCCESS`, carries a cap, counts more bytes than were asked for,
/// or carries other words than the count and those the bytes fill. The caller
/// deletes any cap of a reply not taken, and reads a refusal by its label.
#[must_use]
pub fn read_reply(reply: &IpcMessage, asked: usize) -> Option<&[u8]>
{
    let count = usize::try_from(*reply.words().first()?).ok()?;
    if reply.label != crate::fs_errors::SUCCESS
        || !reply.caps().is_empty()
        || count > asked
        || reply.word_count() != count.div_ceil(8).checked_add(1)?
    {
        return None;
    }
    reply.data_bytes().get(8..)?.get(..count)
}

/// What a driver's success reply to an [`FS_READ_MEMORY`] hands over, as
/// [`read_memory_reply`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryRead
{
    /// No byte of the file lies at or past the offset: no page is lent.
    End,
    /// A lent page.
    Page
    {
        /// The client's cap on the page.
        cap: u64,
        /// The offset in the page of the byte the read asked for.
        at: usize,
        /// The bytes of the file from there, at least one, all in the page.
        len: usize,
    },
}

/// Read a driver's reply to an [`FS_READ_MEMORY`] sent under `cookie`. `None`
/// for a reply that is no `SUCCESS`, echoes another cookie, or has neither
/// shape of `services/fs/docs/fs-driver-protocol.md` § Label 7: the count 0 and
/// the cookie with no cap, or a count, the cookie and an offset that name a run
/// of one page, with one cap. The caller deletes every cap of a reply not
/// taken, and reads a refusal by its label.
#[must_use]
pub fn read_memory_reply(reply: &IpcMessage, cookie: u64) -> Option<MemoryRead>
{
    if reply.label != crate::fs_errors::SUCCESS
    {
        return None;
    }
    match (reply.words(), reply.caps())
    {
        (&[0, echoed], []) if echoed == cookie => Some(MemoryRead::End),
        (&[len, echoed, at], &[cap])
            if echoed == cookie
                && len != 0
                && at
                    .checked_add(len)
                    .is_some_and(|end| end <= syscall_abi::PAGE_SIZE) =>
        {
            Some(MemoryRead::Page {
                cap,
                at: usize::try_from(at).ok()?,
                len: usize::try_from(len).ok()?,
            })
        }
        _ => None,
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a per-session endpoint's requests and replies, of the
    //! reply to an unmount, and of the replies to the two reads
    //! (`crate::property`).

    use crate::property;

    /// Every per-session endpoint request of up to 2 data words is read by
    /// `fs_labels::decode_endpoint` with its nonzero key and its caps, or
    /// refused, and read back as `fs_labels::endpoint_message` builds it
    /// (`property::fs::fs_endpoint_request_reads_back`). 2 words hold every
    /// request and one word past it. The longest loop is the walk of the 4
    /// capabilities, so an unwind bound of 8 covers it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_endpoint_request_reads_back()
    {
        property::fs::fs_endpoint_request_reads_back(&property::any_message::<2>());
    }

    /// Every message read as a driver's reply to a per-session endpoint
    /// request is done, refused or failed by its label, its data words and
    /// its caps alone (`property::fs::fs_endpoint_reply_reads_what_it_carries`).
    /// The longest loop is the search of the 5 refusal codes, so an unwind
    /// bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_endpoint_reply_reads_what_it_carries()
    {
        property::fs::fs_endpoint_reply_reads_what_it_carries(&property::any_message::<4>());
    }

    /// Every message of up to 2 data words read as a driver's reply to an
    /// unmount is done, busy or failed by its label, its words and its caps
    /// alone (`property::fs::fs_unmount_reply_reads_what_it_carries`). 2 words
    /// hold every reply and one word past it. The longest loop is the walk of
    /// the 4 capabilities, so an unwind bound of 8 covers it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_unmount_reply_reads_what_it_carries()
    {
        property::fs::fs_unmount_reply_reads_what_it_carries(&property::any_message::<2>());
    }

    /// Every message of up to 3 data words read as a driver's reply to an
    /// `FS_READ` gives the bytes it counts or nothing, by its label, counts and
    /// caps alone (`property::fs::fs_read_reply_reads_what_it_carries`). 3
    /// words hold every count of up to two words of bytes. The longest loop
    /// compares the 16 bytes, so an unwind bound of 18 covers it.
    #[kani::proof]
    #[kani::unwind(18)]
    fn every_read_reply_reads_what_it_carries()
    {
        let msg = property::any_message::<3>();
        property::fs::fs_read_reply_reads_what_it_carries(&msg, kani::any());
    }

    /// Every message of up to 4 data words read as a driver's reply to an
    /// `FS_READ_MEMORY` is an end, a page or nothing, by its label, words and
    /// caps alone (`property::fs::fs_read_memory_reply_reads_what_it_carries`).
    /// 4 words hold every reply and one word past it. The longest loop is the
    /// walk of the 4 capabilities, so an unwind bound of 8 covers it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_read_memory_reply_reads_what_it_carries()
    {
        let msg = property::any_message::<4>();
        property::fs::fs_read_memory_reply_reads_what_it_carries(&msg, kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::fs_errors;

    fn decode(op: EndpointOp, msg: &IpcMessage) -> Result<EndpointRequest, u64>
    {
        decode_endpoint(op, msg.words(), msg.caps())
    }

    // Defect caught: a request whose decode loses or alters a field.
    #[test]
    fn each_request_reads_back_as_built()
    {
        for (op, request) in [
            (
                EndpointOp::Add,
                EndpointRequest::Add {
                    key: 7,
                    receive: 0x31,
                    send: 0x32,
                },
            ),
            (EndpointOp::End, EndpointRequest::End { key: u64::MAX }),
        ]
        {
            assert_eq!(decode(op, &endpoint_message(&request)), Ok(request));
        }
    }

    // Defect caught: a zero key admitted, which names no endpoint, or an add
    // whose cap transfer failed read as one with caps it does not carry.
    #[test]
    fn a_zero_key_and_an_add_without_both_caps_are_refused()
    {
        let zero = endpoint_message(&EndpointRequest::End { key: 0 });
        assert_eq!(
            decode(EndpointOp::End, &zero),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        let none = IpcMessage::builder(FS_ADD_SESSION_ENDPOINT).word(0, 7);
        for msg in [none.build(), none.cap(0x31).build()]
        {
            assert_eq!(
                decode(EndpointOp::Add, &msg),
                Err(fs_errors::INVALID_ARGUMENT)
            );
        }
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

    // Defect caught: a driver's count taken past the bytes asked for or the
    // ones the reply carries, or a reply with a cap or a spare word taken, its
    // cap then left in the client's CSpace.
    #[test]
    fn a_read_reply_gives_exactly_the_bytes_it_counts()
    {
        let reply = |count: u64, bytes: &[u8]| {
            IpcMessage::builder(fs_errors::SUCCESS)
                .word(0, count)
                .bytes(1, bytes)
        };
        let nine = *b"ninebytes";
        assert_eq!(read_reply(&reply(9, &nine).build(), 504), Some(&nine[..]));
        assert_eq!(read_reply(&reply(9, &nine).build(), 9), Some(&nine[..]));
        assert_eq!(read_reply(&reply(0, &[]).build(), 504), Some(&[][..]));
        for refused in [
            reply(9, &nine).build(),
            reply(17, &nine).build(),
            reply(u64::MAX, &nine).build(),
        ]
        {
            assert_eq!(read_reply(&refused, 8), None);
        }
        assert_eq!(read_reply(&reply(8, &nine).build(), 504), None);
        assert_eq!(read_reply(&reply(9, &nine).cap(0x31).build(), 504), None);
        assert_eq!(read_reply(&IpcMessage::new(fs_errors::SUCCESS), 504), None);
        let refusal = IpcMessage::builder(fs_errors::IO_ERROR).word(0, 0).build();
        assert_eq!(read_reply(&refusal, 504), None);
    }

    // Defect caught: bytes read past the one page the client maps, or a cap
    // past the one the client owns taken with the reply and never deleted.
    #[test]
    fn a_memory_read_reply_is_an_end_or_one_page()
    {
        let page = syscall_abi::PAGE_SIZE;
        let reply = |words: &[u64], caps: &[u64]| {
            caps.iter()
                .fold(
                    IpcMessage::builder(fs_errors::SUCCESS).words(0, words),
                    |msg, &cap| msg.cap(cap),
                )
                .build()
        };
        let read = |words: &[u64], caps: &[u64]| read_memory_reply(&reply(words, caps), 7);
        assert_eq!(read(&[0, 7], &[]), Some(MemoryRead::End));
        assert_eq!(
            read(&[page - 512, 7, 512], &[0x31]),
            Some(MemoryRead::Page {
                cap: 0x31,
                at: 512,
                len: (page - 512) as usize
            })
        );
        for (words, caps) in [
            (&[0, 7][..], &[0x31][..]),
            (&[0, 7, 0], &[0x31]),
            (&[0, 8], &[]),
            (&[100, 7, 0], &[]),
            (&[100, 7, 0], &[0x31, 0x32]),
            (&[100, 7], &[0x31]),
            (&[100, 8, 0], &[0x31]),
            (&[page, 7, 1], &[0x31]),
            (&[1, 7, u64::MAX], &[0x31]),
        ]
        {
            assert_eq!(read(words, caps), None, "{words:?} {caps:?}");
        }
        assert_eq!(
            read_memory_reply(&IpcMessage::new(fs_errors::LIMIT), 7),
            None
        );
    }
}
