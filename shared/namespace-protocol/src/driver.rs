// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/namespace-protocol/src/driver.rs

//! The fs-driver protocol's request gate: [`TABLE`], the one table a
//! filesystem driver checks every request on its namespace endpoint against
//! (the `NS_*` labels and the `FS_*` labels of
//! `services/fs/docs/fs-driver-protocol.md`), read through [`DriverLayout`],
//! which decodes the namespace badge shape (`README.md` § Badge shape) into
//! the gate's kinds, and the typed decoders of its variable-length requests.
//!
//! A driver passes each received request to `ipc::gate::gate(&TABLE, msg)`
//! and matches the admitted request's [`DriverOp`]; [`holder`] names the
//! node or the open the badge carries. The table checks the label, the badge's
//! kind and rights, and the word and capability counts; the decoders check
//! the fields inside the words. What a request names (a live node, an open, a
//! session) stays the driver's to check. A `NS_*` request, [`DriverOp::Node`], goes to
//! the dispatcher ([`crate::dispatch_request`]) as a
//! [`crate::NodeRequest`]; a per-session endpoint request,
//! [`DriverOp::Endpoint`], is read by `ipc::fs_labels::decode_endpoint`.
//!
//! A server that keeps no opens and serves no `FS_*` label (vfsd's synthetic
//! tree) gates on this table too, and answers the operations it does not serve
//! from its match on the operation, and a `NS_*` request on an open cap from
//! its match on the [`holder`].
//!
//! A new label takes a [`DriverOp`], a row in `ROWS` for each kind of cap
//! it is sent on, and an entry in [`LABELS`]; the gate refuses a label with
//! no row.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use ipc::badge::{Kind, Rights};
use ipc::fs_labels::EndpointOp;
use ipc::gate::{Admitted, Count, Decoded, Layout, Need, Row, Table, WHOLE_LABEL};
use ipc::{fs_errors, fs_labels, ns_labels};
use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::NodeOp;
use crate::badge::{
    NODE_ID_BITS, NODE_ID_MASK, NodeId, OPEN_INSTANCE, OpenRef, SESSION, gather_id,
};
use crate::name::{MAX_NAME_LEN, validate_name};
use crate::rights::{self, NamespaceRights};

/// A node cap's kind: a badge with neither kind flag, its identity the
/// [`NodeId`] and its rights the namespace rights.
pub const NODE: Kind = Kind::CLIENT;
/// An open cap's kind: a badge with [`OPEN_INSTANCE`], its identity the open
/// id and its rights the namespace rights the open was made with.
pub const OPEN: Kind = Kind::new::<1>();
/// A session cap's kind: a badge with [`SESSION`], its identity the session
/// id. No request is sent on a session cap, so no row admits the kind.
pub const SESSION_CAP: Kind = Kind::new::<2>();
/// The un-badged SEND on the driver's service endpoint, badge 0, which only
/// vfsd holds: a node cap carries a non-empty rights mask, so no node cap's
/// badge is 0.
pub const SERVICE: Kind = Kind::new::<3>();
/// A badge carrying both kind flags, which names nothing: no row admits it.
pub const NAMELESS: Kind = Kind::new::<4>();

/// The namespace rights field of a badge: bits [`NODE_ID_BITS`] to
/// [`NODE_ID_BITS`] + 8, the defined rights (`README.md` § Rights).
const RIGHTS_FIELD: u64 = 0xFF;

/// The namespace badge shape, read as the gate's kind, rights and identity.
#[derive(Clone, Copy, Debug)]
pub struct DriverLayout;

impl Layout for DriverLayout
{
    fn decode(badge: u64) -> Decoded
    {
        // Masked to the eight defined rights bits, so the cast keeps them all.
        let raw = ((badge >> NODE_ID_BITS) & RIGHTS_FIELD) as u16;
        // Eight bits are within the gate's rights field, so the fallback is
        // never taken.
        let rights = Rights::from_raw(raw).unwrap_or(Rights::NONE);
        let (kind, rights, identity) = match badge & (OPEN_INSTANCE | SESSION)
        {
            _ if badge == 0 => (SERVICE, Rights::NONE, 0),
            0 => (NODE, rights, badge & NODE_ID_MASK),
            OPEN_INSTANCE => (OPEN, rights, gather_id(badge)),
            SESSION => (SESSION_CAP, Rights::NONE, gather_id(badge)),
            _ => (NAMELESS, Rights::NONE, 0),
        };
        Decoded {
            kind,
            rights,
            identity,
        }
    }
}

/// The fs-driver protocol's operations, one for each label [`TABLE`] serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverOp
{
    /// A `NS_*` label, which [`crate::dispatch_request`] serves.
    Node(NodeOp),
    /// `fs_labels::FS_MOUNT`.
    Mount,
    /// `fs_labels::FS_UNMOUNT`.
    Unmount,
    /// `fs_labels::FS_ADD_SESSION_ENDPOINT` or
    /// `fs_labels::FS_END_SESSION_ENDPOINT`.
    Endpoint(EndpointOp),
    /// `fs_labels::FS_SESSION`.
    Session,
    /// `fs_labels::FS_OPEN`.
    Open,
    /// `fs_labels::FS_CLOSE`.
    Close,
    /// `fs_labels::FS_READ`.
    Read,
    /// `fs_labels::FS_READ_MEMORY`.
    ReadMemory,
    /// `fs_labels::FS_RELEASE_MEMORY`.
    ReleaseMemory,
    /// `fs_labels::FS_WRITE`.
    Write,
    /// `fs_labels::FS_WRITE_MEMORY`.
    WriteMemory,
    /// `fs_labels::FS_TRUNCATE`.
    Truncate,
    /// `fs_labels::FS_CREATE`.
    Create,
    /// `fs_labels::FS_REMOVE`.
    Remove,
    /// `fs_labels::FS_MKDIR`.
    Mkdir,
    /// `fs_labels::FS_RENAME`.
    Rename,
    /// `fs_labels::FS_BIND`.
    Bind,
    /// `fs_labels::FS_CONNECT`.
    Connect,
    /// `fs_labels::FS_MKFIFO`.
    Mkfifo,
    /// `fs_labels::FS_OPEN_FIFO_READ`.
    OpenFifoRead,
    /// `fs_labels::FS_OPEN_FIFO_WRITE`.
    OpenFifoWrite,
}

/// A namespace right as the gate's rights field holds it: the same bit.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a defined namespace right is within the low eight bits"
)]
const fn right(bit: u32) -> Rights
{
    match Rights::from_raw(bit as u16)
    {
        Some(held) => held,
        None => Rights::NONE,
    }
}

/// Every defined namespace right: [`Need::Any`] of it is a non-empty mask.
const ANY_RIGHT: Need = Need::Any(right(rights::DEFINED_MASK));

/// The label bits outside an opcode that packs a length in bits 16 to 31.
const LENGTH_MASK: u64 = !(0xFFFF << 16);

/// The label bits outside `FS_CREATE`'s and `FS_MKDIR`'s opcode: the name's
/// length and the two create flags.
const CREATE_MASK: u64 = LENGTH_MASK & !(fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING);

/// The label bits outside `FS_WRITE`'s opcode: the payload's length and the
/// append flag.
const WRITE_MASK: u64 = LENGTH_MASK & !fs_labels::WRITE_APPEND;

/// The label bits outside `FS_WRITE_MEMORY`'s opcode: the append flag.
const WRITE_MEMORY_MASK: u64 = !fs_labels::WRITE_APPEND;

/// The label bits outside `FS_UNMOUNT`'s opcode: its force flag.
const UNMOUNT_MASK: u64 = !fs_labels::UNMOUNT_FORCE;

/// The most data words a name of [`MAX_NAME_LEN`] bytes fills.
#[expect(clippy::cast_possible_truncation, reason = "32 words, within u8")]
const NAME_WORDS: u8 = MAX_NAME_LEN.div_ceil(8) as u8;

/// A whole message's data words.
#[expect(
    clippy::cast_possible_truncation,
    reason = "MSG_DATA_WORDS_MAX is 64, within u8"
)]
const ALL_WORDS: u8 = MSG_DATA_WORDS_MAX as u8;

/// A row of `op` on the label `opcode` (with `mask`), for badges of `kind`.
const fn row(
    op: DriverOp,
    opcode: u64,
    mask: u64,
    kind: Kind,
    rights: Need,
    words: Count,
    caps: Count,
) -> Row<DriverOp>
{
    Row {
        op,
        opcode,
        mask,
        kind,
        rights,
        words,
        caps,
    }
}

/// The rows of [`TABLE`]. A request that carries capabilities admits fewer
/// than it takes, since the kernel delivers a request whose transfer failed
/// after the sender was committed with none (docs/ipc-design.md §
/// Receive-Failure Policy); its decoder or its handler refuses it then. The
/// stateless file labels and `NS_STAT` are served on a node cap and on an open
/// cap, with the rights the badge carries; `FS_CLOSE`, `FS_READ_MEMORY` and
/// `FS_RELEASE_MEMORY` only on an open cap. The driver resolves an open cap to
/// its open's node, never reading the open's id as a node's ([`holder`],
/// [`crate::NodeRequest::resolved`]).
///
/// The gate takes the first row of a request's label and kind, and no two
/// rows match one request, so the order decides only how many rows a request
/// passes: a program's reads come first, then its walks and opens, and
/// `FS_SESSION` and the un-badged service labels, sent once a session or a
/// mount, last.
const ROWS: [Row<DriverOp>; 31] = {
    use DriverOp as Op;
    let none = Count::exactly(0);
    let name = Count::between(0, NAME_WORDS);
    let walk = Count::between(1, ALL_WORDS);
    let mutate = Need::Every(right(rights::MUTATE_DIR));
    let read = Need::Every(right(rights::READ));
    let write = Need::Every(right(rights::WRITE));
    [
        row(
            Op::Read,
            fs_labels::FS_READ,
            WHOLE_LABEL,
            OPEN,
            read,
            Count::exactly(2),
            none,
        ),
        row(
            Op::Read,
            fs_labels::FS_READ,
            WHOLE_LABEL,
            NODE,
            read,
            Count::exactly(2),
            none,
        ),
        row(
            Op::ReadMemory,
            fs_labels::FS_READ_MEMORY,
            WHOLE_LABEL,
            OPEN,
            read,
            Count::exactly(2),
            none,
        ),
        row(
            Op::ReleaseMemory,
            fs_labels::FS_RELEASE_MEMORY,
            WHOLE_LABEL,
            OPEN,
            ANY_RIGHT,
            Count::exactly(1),
            none,
        ),
        row(
            Op::Node(NodeOp::Lookup),
            ns_labels::NS_LOOKUP,
            LENGTH_MASK,
            NODE,
            Need::Every(right(rights::LOOKUP)),
            walk,
            none,
        ),
        // The walk checks LOOKUP itself, within the request's bound.
        row(
            Op::Node(NodeOp::Forward),
            ns_labels::NS_FORWARD,
            LENGTH_MASK,
            NODE,
            ANY_RIGHT,
            walk,
            none,
        ),
        row(
            Op::Node(NodeOp::Stat),
            ns_labels::NS_STAT,
            WHOLE_LABEL,
            NODE,
            Need::Every(right(rights::STAT)),
            none,
            none,
        ),
        row(
            Op::Node(NodeOp::Stat),
            ns_labels::NS_STAT,
            WHOLE_LABEL,
            OPEN,
            Need::Every(right(rights::STAT)),
            none,
            none,
        ),
        row(
            Op::Node(NodeOp::Readdir),
            ns_labels::NS_READDIR,
            WHOLE_LABEL,
            NODE,
            Need::Every(right(rights::READDIR)),
            Count::exactly(1),
            none,
        ),
        row(
            Op::Open,
            fs_labels::FS_OPEN,
            WHOLE_LABEL,
            NODE,
            ANY_RIGHT,
            none,
            Count::between(0, 1),
        ),
        row(
            Op::Close,
            fs_labels::FS_CLOSE,
            WHOLE_LABEL,
            OPEN,
            ANY_RIGHT,
            none,
            none,
        ),
        row(
            Op::Write,
            fs_labels::FS_WRITE,
            WRITE_MASK,
            OPEN,
            write,
            walk,
            none,
        ),
        row(
            Op::Write,
            fs_labels::FS_WRITE,
            WRITE_MASK,
            NODE,
            write,
            walk,
            none,
        ),
        row(
            Op::WriteMemory,
            fs_labels::FS_WRITE_MEMORY,
            WRITE_MEMORY_MASK,
            OPEN,
            write,
            Count::exactly(3),
            Count::between(0, 1),
        ),
        row(
            Op::WriteMemory,
            fs_labels::FS_WRITE_MEMORY,
            WRITE_MEMORY_MASK,
            NODE,
            write,
            Count::exactly(3),
            Count::between(0, 1),
        ),
        row(
            Op::Truncate,
            fs_labels::FS_TRUNCATE,
            WHOLE_LABEL,
            OPEN,
            write,
            Count::exactly(1),
            none,
        ),
        row(
            Op::Truncate,
            fs_labels::FS_TRUNCATE,
            WHOLE_LABEL,
            NODE,
            write,
            Count::exactly(1),
            none,
        ),
        row(
            Op::Create,
            fs_labels::FS_CREATE,
            CREATE_MASK,
            NODE,
            mutate,
            name,
            Count::between(0, 1),
        ),
        row(
            Op::Remove,
            fs_labels::FS_REMOVE,
            LENGTH_MASK,
            NODE,
            mutate,
            name,
            none,
        ),
        row(
            Op::Mkdir,
            fs_labels::FS_MKDIR,
            CREATE_MASK,
            NODE,
            mutate,
            name,
            none,
        ),
        row(
            Op::Rename,
            fs_labels::FS_RENAME,
            WHOLE_LABEL,
            NODE,
            mutate,
            Count::between(2, ALL_WORDS),
            none,
        ),
        row(
            Op::Bind,
            fs_labels::FS_BIND,
            LENGTH_MASK,
            NODE,
            mutate,
            name,
            none,
        ),
        row(
            Op::Connect,
            fs_labels::FS_CONNECT,
            WHOLE_LABEL,
            NODE,
            write,
            none,
            none,
        ),
        row(
            Op::Mkfifo,
            fs_labels::FS_MKFIFO,
            LENGTH_MASK,
            NODE,
            mutate,
            name,
            none,
        ),
        row(
            Op::OpenFifoRead,
            fs_labels::FS_OPEN_FIFO_READ,
            WHOLE_LABEL,
            NODE,
            read,
            none,
            none,
        ),
        row(
            Op::OpenFifoWrite,
            fs_labels::FS_OPEN_FIFO_WRITE,
            WHOLE_LABEL,
            NODE,
            write,
            none,
            none,
        ),
        row(
            Op::Session,
            fs_labels::FS_SESSION,
            WHOLE_LABEL,
            NODE,
            ANY_RIGHT,
            none,
            Count::between(0, 1),
        ),
        row(
            Op::Mount,
            fs_labels::FS_MOUNT,
            WHOLE_LABEL,
            SERVICE,
            Need::Nothing,
            none,
            none,
        ),
        row(
            Op::Unmount,
            fs_labels::FS_UNMOUNT,
            UNMOUNT_MASK,
            SERVICE,
            Need::Nothing,
            none,
            none,
        ),
        row(
            Op::Endpoint(EndpointOp::Add),
            fs_labels::FS_ADD_SESSION_ENDPOINT,
            WHOLE_LABEL,
            SERVICE,
            Need::Nothing,
            Count::exactly(1),
            Count::between(0, 2),
        ),
        row(
            Op::Endpoint(EndpointOp::End),
            fs_labels::FS_END_SESSION_ENDPOINT,
            WHOLE_LABEL,
            SERVICE,
            Need::Nothing,
            Count::exactly(1),
            none,
        ),
    ]
};

/// The table a filesystem driver checks every request on its namespace
/// endpoint against.
pub const TABLE: Table<DriverOp, DriverLayout> = Table::new(&ROWS);

/// Every label [`TABLE`] serves: every request label a driver answers on its
/// namespace endpoint. `END_OF_DIR` is a reply label, never a driver's request.
pub const LABELS: [u64; 26] = [
    ns_labels::NS_LOOKUP,
    ns_labels::NS_STAT,
    ns_labels::NS_READDIR,
    ns_labels::NS_FORWARD,
    fs_labels::FS_MOUNT,
    fs_labels::FS_UNMOUNT,
    fs_labels::FS_ADD_SESSION_ENDPOINT,
    fs_labels::FS_END_SESSION_ENDPOINT,
    fs_labels::FS_SESSION,
    fs_labels::FS_OPEN,
    fs_labels::FS_CLOSE,
    fs_labels::FS_READ,
    fs_labels::FS_READ_MEMORY,
    fs_labels::FS_RELEASE_MEMORY,
    fs_labels::FS_WRITE,
    fs_labels::FS_WRITE_MEMORY,
    fs_labels::FS_TRUNCATE,
    fs_labels::FS_CREATE,
    fs_labels::FS_REMOVE,
    fs_labels::FS_MKDIR,
    fs_labels::FS_RENAME,
    fs_labels::FS_BIND,
    fs_labels::FS_CONNECT,
    fs_labels::FS_MKFIFO,
    fs_labels::FS_OPEN_FIFO_READ,
    fs_labels::FS_OPEN_FIFO_WRITE,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "an fs-driver label has no row, or a row no label"
);

/// What an admitted request's badge names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder
{
    /// A node cap: the node and its rights.
    Node(NodeId, NamespaceRights),
    /// An open cap: the open and the rights it was made with.
    Open(OpenRef, NamespaceRights),
    /// The un-badged service SEND.
    Service,
}

/// What the badge of `admitted` names. No row admits a session cap or a
/// badge with both kind flags, so every admitted request names one of these.
#[must_use]
pub fn holder(admitted: &Admitted<'_, DriverOp>) -> Holder
{
    let held = NamespaceRights::from_raw(u32::from(admitted.rights().raw()));
    let kind = admitted.kind();
    if kind == OPEN
    {
        Holder::Open(OpenRef(admitted.identity()), held)
    }
    else if kind == SERVICE
    {
        Holder::Service
    }
    else
    {
        Holder::Node(NodeId::from_raw_truncated(admitted.identity()), held)
    }
}

/// The code that answers a request of `label` on an open cap whose open is not
/// live: `NS_STAT`'s replies carry [`crate::NsError`] codes, among which
/// `INVALID_BADGE`'s number means another error. A server that keeps no opens
/// answers `NS_STAT` on any open cap so.
#[must_use]
pub const fn dead_open(label: u64) -> u64
{
    if label == ns_labels::NS_STAT
    {
        crate::NsError::NotFound.as_label()
    }
    else
    {
        fs_errors::INVALID_BADGE
    }
}

/// The most bytes one `FS_READ` reply carries: the data words after its
/// count word.
pub const READ_MAX: usize = (MSG_DATA_WORDS_MAX - 1) * 8;

/// The most bytes one `FS_WRITE` carries: the data words after its offset.
pub const WRITE_MAX: usize = (MSG_DATA_WORDS_MAX - 1) * 8;

/// The bytes of a page, the most one `FS_WRITE_MEMORY` moves.
pub const PAGE_BYTES: usize = 4096;

/// The most bytes of the two names of one `FS_RENAME`: the data words after
/// its two length words.
pub const RENAME_NAMES_MAX: usize = (MSG_DATA_WORDS_MAX - 2) * 8;

/// An `FS_READ`: the offset and the bytes asked for, clamped to [`READ_MAX`].
#[must_use]
pub fn decode_read(admitted: &Admitted<'_, DriverOp>) -> (u64, usize)
{
    let asked = usize::try_from(admitted.word(1)).unwrap_or(usize::MAX);
    (admitted.word(0), asked.min(READ_MAX))
}

/// An `FS_READ_MEMORY`: the offset and the release cookie.
///
/// # Errors
///
/// `fs_errors::BAD_MEMORY_OFFSET` for a zero cookie, which names no page.
pub fn decode_read_memory(admitted: &Admitted<'_, DriverOp>) -> Result<(u64, u64), u64>
{
    match admitted.word(1)
    {
        0 => Err(fs_errors::BAD_MEMORY_OFFSET),
        cookie => Ok((admitted.word(0), cookie)),
    }
}

/// Where a write's bytes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAt
{
    /// At this offset.
    Offset(u64),
    /// At the end of the file as the driver finds it when it serves the request
    /// (`fs_labels::WRITE_APPEND`).
    End,
}

impl WriteAt
{
    /// Where the bytes go in a file of `size` bytes.
    #[must_use]
    pub const fn offset(self, size: u64) -> u64
    {
        match self
        {
            Self::Offset(offset) => offset,
            Self::End => size,
        }
    }
}

/// Where a write of `label` goes, `offset` its first word: an append's word is
/// 0, since it names no offset.
fn write_at(label: u64, offset: u64) -> Result<WriteAt, u64>
{
    match (label & fs_labels::WRITE_APPEND != 0, offset)
    {
        (false, offset) => Ok(WriteAt::Offset(offset)),
        (true, 0) => Ok(WriteAt::End),
        (true, _) => Err(fs_errors::INVALID_ARGUMENT),
    }
}

/// The words of the success reply to a write of `count` bytes at `at` that left
/// them ending at `end`: the count, and for an append the end, which its client
/// did not know.
#[must_use]
pub fn written_reply(at: WriteAt, count: usize, end: u64) -> ipc::IpcMessageBuilder
{
    let reply = ipc::IpcMessage::builder(fs_errors::SUCCESS).word(0, count as u64);
    match at
    {
        WriteAt::Offset(_) => reply,
        WriteAt::End => reply.word(1, end),
    }
}

/// An `FS_WRITE`: where it writes and the payload, the label's bits 16 to 31
/// bytes from byte 8.
///
/// # Errors
///
/// `fs_errors::INVALID_ARGUMENT` for a length of zero, past [`WRITE_MAX`] or
/// past the words the request carries, and for an append that names an offset.
pub fn decode_write<'a>(admitted: &Admitted<'a, DriverOp>) -> Result<(WriteAt, &'a [u8]), u64>
{
    let payload = write_payload(admitted.label(), admitted.data_bytes())?;
    Ok((write_at(admitted.label(), admitted.word(0))?, payload))
}

/// [`decode_write`]'s payload of `label` in the request's data bytes `data`.
fn write_payload(label: u64, data: &[u8]) -> Result<&[u8], u64>
{
    let len = label_length(label);
    if len == 0 || len > WRITE_MAX
    {
        return Err(fs_errors::INVALID_ARGUMENT);
    }
    data.get(8..)
        .and_then(|rest| rest.get(..len))
        .ok_or(fs_errors::INVALID_ARGUMENT)
}

/// An `FS_WRITE_MEMORY`, as [`decode_write_memory`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteMemory
{
    /// Where in the file the bytes go.
    pub at: WriteAt,
    /// The bytes to write, 1 to the page's bytes after `page_offset`.
    pub count: usize,
    /// Where in the source page the bytes begin.
    pub page_offset: usize,
}

/// An `FS_WRITE_MEMORY`'s place in the file and the run of the source page it
/// writes. The source page is the request's cap, which the handler returns in
/// every reply.
///
/// # Errors
///
/// `fs_errors::BAD_MEMORY_OFFSET` for a zero count or a run past the page,
/// `fs_errors::INVALID_ARGUMENT` for an append that names an offset.
pub fn decode_write_memory(admitted: &Admitted<'_, DriverOp>) -> Result<WriteMemory, u64>
{
    let [offset, count, page_offset] = [0, 1, 2].map(|at| admitted.word(at));
    write_memory_of(admitted.label(), offset, count, page_offset)
}

/// [`decode_write_memory`] of the request's label and three words.
fn write_memory_of(
    label: u64,
    offset: u64,
    count: u64,
    page_offset: u64,
) -> Result<WriteMemory, u64>
{
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let page_offset = usize::try_from(page_offset).unwrap_or(usize::MAX);
    let fits = PAGE_BYTES
        .checked_sub(page_offset)
        .is_some_and(|left| count <= left);
    if count == 0 || !fits
    {
        return Err(fs_errors::BAD_MEMORY_OFFSET);
    }
    Ok(WriteMemory {
        at: write_at(label, offset)?,
        count,
        page_offset,
    })
}

/// How an `FS_CREATE` opens the file it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateOpen
{
    /// No open: the reply carries a node cap.
    No,
    /// Open the new file (`fs_labels::CREATE_OPEN`).
    New,
    /// Open the file, the one the directory holds under the name when it
    /// holds one (`fs_labels::CREATE_OPEN_EXISTING`).
    NewOrExisting,
}

/// The name of an `FS_CREATE`, `FS_REMOVE`, `FS_MKDIR`, `FS_BIND` or
/// `FS_MKFIFO`, the label's bits
/// 16 to 31 bytes from byte 0, and how an `FS_CREATE` opens its file.
///
/// # Errors
///
/// `fs_errors::INVALID_ARGUMENT` for a name `validate_name` refuses or the
/// words do not hold, `CREATE_OPEN_EXISTING` without `CREATE_OPEN`, or a
/// create flag on an `FS_MKDIR`.
pub fn decode_named<'a>(admitted: &Admitted<'a, DriverOp>) -> Result<(&'a [u8], CreateOpen), u64>
{
    named_of(admitted.op(), admitted.label(), admitted.data_bytes())
}

/// [`decode_named`] of a request of `op` with `label` and the data bytes
/// `data`.
fn named_of(op: DriverOp, label: u64, data: &[u8]) -> Result<(&[u8], CreateOpen), u64>
{
    let invalid = fs_errors::INVALID_ARGUMENT;
    let flags = label & (fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING);
    let open = match (op, flags)
    {
        (_, 0) => CreateOpen::No,
        (DriverOp::Create, fs_labels::CREATE_OPEN) => CreateOpen::New,
        (DriverOp::Create, both)
            if both == fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING =>
        {
            CreateOpen::NewOrExisting
        }
        _ => return Err(invalid),
    };
    let name = data.get(..label_length(label)).ok_or(invalid)?;
    validate_name(name).map_err(|_| invalid)?;
    Ok((name, open))
}

/// An `FS_RENAME`'s source and destination names: `data[0]` and `data[1]`
/// bytes, one after the other from byte 16.
///
/// # Errors
///
/// `fs_errors::INVALID_ARGUMENT` for names longer together than
/// [`RENAME_NAMES_MAX`] or than the words hold, or a name `validate_name`
/// refuses.
pub fn decode_rename<'a>(admitted: &Admitted<'a, DriverOp>) -> Result<(&'a [u8], &'a [u8]), u64>
{
    let names = admitted.data_bytes().get(16..).unwrap_or_default();
    rename_of(admitted.word(0), admitted.word(1), names)
}

/// [`decode_rename`] of the two length words and the bytes after them.
fn rename_of(from_len: u64, to_len: u64, names: &[u8]) -> Result<(&[u8], &[u8]), u64>
{
    let invalid = fs_errors::INVALID_ARGUMENT;
    let from_len = usize::try_from(from_len).map_err(|_| invalid)?;
    let to_len = usize::try_from(to_len).map_err(|_| invalid)?;
    let total = from_len.checked_add(to_len).ok_or(invalid)?;
    if total > RENAME_NAMES_MAX
    {
        return Err(invalid);
    }
    let (from, to) = names
        .get(..total)
        .ok_or(invalid)?
        .split_at_checked(from_len)
        .ok_or(invalid)?;
    validate_name(from).map_err(|_| invalid)?;
    validate_name(to).map_err(|_| invalid)?;
    Ok((from, to))
}

/// The length a label packs in its bits 16 to 31.
fn label_length(label: u64) -> usize
{
    usize::from(((label >> 16) & 0xFFFF) as u16)
}

#[cfg(test)]
mod tests
{
    use ipc::gate::Refusal;

    use super::*;
    use crate::badge::{pack, pack_open, pack_session};

    fn node(rights: u32) -> u64
    {
        pack(NodeId::new(7).unwrap(), NamespaceRights::from_raw(rights))
    }

    fn open(rights: u32) -> u64
    {
        pack_open(9, NamespaceRights::from_raw(rights)).unwrap()
    }

    fn admit(label: u64, badge: u64, words: usize, caps: usize) -> Result<DriverOp, Refusal>
    {
        TABLE.admit(label, badge, words, caps).map(|a| a.op)
    }

    #[test]
    fn the_layout_reads_each_kind()
    {
        let read = DriverLayout::decode(node(rights::READ));
        assert_eq!((read.kind, read.identity), (NODE, 7));
        assert_eq!(read.rights, right(rights::READ));
        let opened = DriverLayout::decode(open(rights::WRITE));
        assert_eq!((opened.kind, opened.identity), (OPEN, 9));
        assert_eq!(opened.rights, right(rights::WRITE));
        let session = DriverLayout::decode(pack_session(1 << 50).unwrap());
        assert_eq!((session.kind, session.identity), (SESSION_CAP, 1 << 50));
        assert_eq!(DriverLayout::decode(0).kind, SERVICE);
        assert_eq!(DriverLayout::decode(OPEN_INSTANCE | SESSION).kind, NAMELESS);
    }

    #[test]
    fn stateless_labels_take_either_cap_and_open_labels_only_an_open()
    {
        assert_eq!(
            admit(fs_labels::FS_READ, node(rights::READ), 2, 0),
            Ok(DriverOp::Read)
        );
        assert_eq!(
            admit(fs_labels::FS_READ, open(rights::READ), 2, 0),
            Ok(DriverOp::Read)
        );
        assert_eq!(
            admit(fs_labels::FS_READ_MEMORY, node(rights::READ), 2, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            admit(fs_labels::FS_CLOSE, open(rights::READ), 0, 0),
            Ok(DriverOp::Close)
        );
        assert_eq!(
            admit(fs_labels::FS_CLOSE, node(rights::READ), 0, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            admit(fs_labels::FS_OPEN, pack_session(3).unwrap(), 0, 1),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            admit(fs_labels::FS_READ, OPEN_INSTANCE | SESSION, 2, 0),
            Err(Refusal::WrongKind)
        );
    }

    #[test]
    fn rights_counts_and_packed_labels_are_checked()
    {
        assert_eq!(
            admit(fs_labels::FS_WRITE, node(rights::READ), 2, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            admit(fs_labels::FS_CREATE, node(rights::WRITE), 1, 0),
            Err(Refusal::MissingRight)
        );
        let create = fs_labels::FS_CREATE | (5 << 16) | fs_labels::CREATE_OPEN;
        assert_eq!(
            admit(create, node(rights::MUTATE_DIR), 1, 1),
            Ok(DriverOp::Create)
        );
        assert_eq!(
            admit(create, node(rights::MUTATE_DIR), 1, 2),
            Err(Refusal::CapCount)
        );
        // An open carries its session cap alone. One whose transfer failed
        // arrives with none, and its handler refuses it.
        for caps in [0, 1]
        {
            assert_eq!(
                admit(fs_labels::FS_OPEN, node(rights::READ), 0, caps),
                Ok(DriverOp::Open)
            );
        }
        assert_eq!(
            admit(fs_labels::FS_OPEN, node(rights::READ), 0, 2),
            Err(Refusal::CapCount)
        );
        assert_eq!(
            admit(fs_labels::FS_READ, node(rights::READ), 3, 0),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            admit(
                fs_labels::FS_REMOVE | (1 << 32),
                node(rights::MUTATE_DIR),
                1,
                0
            ),
            Err(Refusal::UnknownLabel)
        );
        assert_eq!(admit(fs_labels::FS_MOUNT, 0, 0, 0), Ok(DriverOp::Mount));
        assert_eq!(
            admit(fs_labels::FS_UNMOUNT | fs_labels::UNMOUNT_FORCE, 0, 0, 0),
            Ok(DriverOp::Unmount)
        );
        assert_eq!(
            admit(fs_labels::FS_MOUNT, node(rights::READ), 0, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            admit(fs_labels::END_OF_DIR, open(rights::READ), 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }

    #[test]
    fn the_node_labels_are_served_on_a_node_cap_with_their_right()
    {
        for (label, op, right, words) in [
            (
                ns_labels::NS_LOOKUP | (1 << 16),
                NodeOp::Lookup,
                rights::LOOKUP,
                2,
            ),
            (ns_labels::NS_STAT, NodeOp::Stat, rights::STAT, 0),
            (ns_labels::NS_READDIR, NodeOp::Readdir, rights::READDIR, 1),
        ]
        {
            assert_eq!(admit(label, node(right), words, 0), Ok(DriverOp::Node(op)));
            assert_eq!(
                admit(label, node(rights::DEFINED_MASK & !right), words, 0),
                Err(Refusal::MissingRight)
            );
            // An open's or a session's id read as a node would act on
            // whichever node shares the number.
            for badge in [open(right), pack_session(7).unwrap(), 0]
            {
                if op != NodeOp::Stat || badge != open(right)
                {
                    assert_eq!(admit(label, badge, words, 0), Err(Refusal::WrongKind));
                }
            }
            assert_eq!(admit(label, node(right), words, 1), Err(Refusal::CapCount));
        }
        // A forward's right is the walk's to check, within its bound.
        for right in [rights::STAT, rights::ADMIN]
        {
            assert_eq!(
                admit(ns_labels::NS_FORWARD, node(right), 1, 0),
                Ok(DriverOp::Node(NodeOp::Forward))
            );
        }
    }

    #[test]
    fn session_endpoint_labels_are_served_unbadged_only()
    {
        let add = fs_labels::FS_ADD_SESSION_ENDPOINT;
        let end = fs_labels::FS_END_SESSION_ENDPOINT;
        // A request whose transfer failed arrives with no capability.
        for caps in 0..=2
        {
            assert_eq!(
                admit(add, 0, 1, caps),
                Ok(DriverOp::Endpoint(EndpointOp::Add))
            );
        }
        assert_eq!(admit(add, 0, 1, 3), Err(Refusal::CapCount));
        assert_eq!(admit(end, 0, 1, 0), Ok(DriverOp::Endpoint(EndpointOp::End)));
        assert_eq!(admit(end, 0, 1, 1), Err(Refusal::CapCount));
        for label in [add, end]
        {
            assert_eq!(admit(label, 0, 0, 0), Err(Refusal::WordCount));
            assert_eq!(admit(label, 0, 2, 0), Err(Refusal::WordCount));
            for badge in [
                node(rights::DEFINED_MASK),
                open(rights::READ),
                pack_session(3).unwrap(),
            ]
            {
                assert_eq!(admit(label, badge, 1, 0), Err(Refusal::WrongKind));
            }
        }
    }

    #[test]
    fn rendezvous_labels_ask_their_rights_on_a_node_cap()
    {
        let bind = fs_labels::FS_BIND | (4 << 16);
        assert_eq!(
            admit(bind, node(rights::MUTATE_DIR), 1, 0),
            Ok(DriverOp::Bind)
        );
        assert_eq!(
            admit(bind, node(rights::WRITE), 1, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            admit(
                bind | fs_labels::CREATE_OPEN,
                node(rights::MUTATE_DIR),
                1,
                0
            ),
            Err(Refusal::UnknownLabel)
        );
        let mkfifo = fs_labels::FS_MKFIFO | (4 << 16);
        assert_eq!(
            admit(mkfifo, node(rights::MUTATE_DIR), 1, 0),
            Ok(DriverOp::Mkfifo)
        );
        assert_eq!(
            admit(fs_labels::FS_CONNECT, node(rights::WRITE), 0, 0),
            Ok(DriverOp::Connect)
        );
        assert_eq!(
            admit(fs_labels::FS_CONNECT, node(rights::READ), 0, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            admit(fs_labels::FS_CONNECT, open(rights::WRITE), 0, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            admit(fs_labels::FS_OPEN_FIFO_READ, node(rights::READ), 0, 0),
            Ok(DriverOp::OpenFifoRead)
        );
        assert_eq!(
            admit(fs_labels::FS_OPEN_FIFO_READ, node(rights::WRITE), 0, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            admit(fs_labels::FS_OPEN_FIFO_WRITE, node(rights::WRITE), 0, 0),
            Ok(DriverOp::OpenFifoWrite)
        );
        assert_eq!(
            admit(fs_labels::FS_OPEN_FIFO_WRITE, node(rights::WRITE), 1, 0),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            named_of(DriverOp::Bind, bind, b"sock"),
            Ok((&b"sock"[..], CreateOpen::No))
        );
    }

    #[test]
    fn names_take_their_flags_by_operation()
    {
        let label = |flags: u64| fs_labels::FS_CREATE | (3 << 16) | flags;
        let both = fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING;
        assert_eq!(
            named_of(DriverOp::Create, label(0), b"abcxx"),
            Ok((&b"abc"[..], CreateOpen::No))
        );
        assert_eq!(
            named_of(DriverOp::Create, label(both), b"abc"),
            Ok((&b"abc"[..], CreateOpen::NewOrExisting))
        );
        assert_eq!(
            named_of(
                DriverOp::Create,
                label(fs_labels::CREATE_OPEN_EXISTING),
                b"abc"
            ),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            named_of(DriverOp::Mkdir, label(fs_labels::CREATE_OPEN), b"abc"),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            named_of(DriverOp::Remove, label(0), b"ab"),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            named_of(DriverOp::Remove, label(0), b"a/c"),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            named_of(DriverOp::Remove, fs_labels::FS_REMOVE, b""),
            Err(fs_errors::INVALID_ARGUMENT)
        );
    }

    #[test]
    fn rename_write_and_write_memory_hold_to_their_bounds()
    {
        assert_eq!(rename_of(2, 3, b"abxyzq"), Ok((&b"ab"[..], &b"xyz"[..])));
        assert_eq!(rename_of(2, 3, b"abxy"), Err(fs_errors::INVALID_ARGUMENT));
        assert_eq!(rename_of(0, 3, b"xyz"), Err(fs_errors::INVALID_ARGUMENT));
        assert_eq!(
            rename_of(u64::MAX, 3, b"xyz"),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        let data = [7u8; 16];
        assert_eq!(
            write_payload(fs_labels::FS_WRITE | (8 << 16), &data),
            Ok(&data[8..])
        );
        assert_eq!(
            write_payload(fs_labels::FS_WRITE, &data),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            write_payload(fs_labels::FS_WRITE | (9 << 16), &data),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            write_payload(
                fs_labels::FS_WRITE | ((WRITE_MAX as u64 + 1) << 16),
                &[0; 600]
            ),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        let write_memory_of = |offset, count, page_offset| {
            write_memory_of(fs_labels::FS_WRITE_MEMORY, offset, count, page_offset)
        };
        write_memory_of(0, 4096, 0).unwrap();
        write_memory_of(0, 1, 4095).unwrap();
        assert_eq!(
            write_memory_of(0, 2, 4095),
            Err(fs_errors::BAD_MEMORY_OFFSET)
        );
        assert_eq!(write_memory_of(0, 0, 0), Err(fs_errors::BAD_MEMORY_OFFSET));
        assert_eq!(
            write_memory_of(0, 1, u64::MAX),
            Err(fs_errors::BAD_MEMORY_OFFSET)
        );
    }

    // Defect caught: an append served at the offset its first word holds, or
    // its reply without the end its client goes on from.
    #[test]
    fn an_append_names_no_offset_and_its_reply_names_the_end()
    {
        let append = fs_labels::WRITE_APPEND;
        for (label, words) in [
            (fs_labels::FS_WRITE | (8 << 16), 2),
            (fs_labels::FS_WRITE_MEMORY, 3),
        ]
        {
            for badge in [node(rights::WRITE), open(rights::WRITE)]
            {
                assert_eq!(
                    admit(label | append, badge, words, 0),
                    admit(label, badge, words, 0)
                );
                assert_eq!(
                    admit(label | (append << 1), badge, words, 0),
                    Err(Refusal::UnknownLabel)
                );
            }
        }
        // The other file labels carry no such flag.
        assert_eq!(
            admit(fs_labels::FS_TRUNCATE | append, open(rights::WRITE), 1, 0),
            Err(Refusal::UnknownLabel)
        );
        assert_eq!(write_at(0, 7), Ok(WriteAt::Offset(7)));
        assert_eq!(write_at(append, 0), Ok(WriteAt::End));
        assert_eq!(write_at(append, 7), Err(fs_errors::INVALID_ARGUMENT));
        assert_eq!(
            write_memory_of(append, 7, 1, 0),
            Err(fs_errors::INVALID_ARGUMENT)
        );
        assert_eq!(WriteAt::Offset(7).offset(100), 7);
        assert_eq!(WriteAt::End.offset(100), 100);
        let words = |at| written_reply(at, 5, 105).build().words().to_vec();
        assert_eq!(words(WriteAt::Offset(100)), [5]);
        assert_eq!(words(WriteAt::End), [5, 105]);
    }

    // Defect caught: an open cap's `NS_STAT` refused, or its open's id read as
    // the node of that number.
    #[test]
    fn a_stat_is_served_on_an_open_cap_by_the_opens_node()
    {
        let stat = ns_labels::NS_STAT;
        let op = DriverOp::Node(NodeOp::Stat);
        assert_eq!(admit(stat, open(rights::STAT), 0, 0), Ok(op));
        assert_eq!(
            admit(stat, open(rights::READ), 0, 0),
            Err(Refusal::MissingRight)
        );
        let mut msg = ipc::IpcMessage::new(stat);
        msg.badge = open(rights::STAT);
        let admitted = ipc::gate::gate(&TABLE, &msg).unwrap();
        let held = NamespaceRights::from_raw(rights::STAT);
        assert!(matches!(holder(&admitted), Holder::Open(_, rights) if rights == held));
        // As a node's request it holds nothing; as its open's, the open's
        // rights on the node the server gives.
        assert_eq!(
            crate::NodeRequest::new(NodeOp::Stat, &admitted).rights(),
            NamespaceRights::NONE
        );
        let node = NodeId::new(42).unwrap();
        let request = crate::NodeRequest::resolved(NodeOp::Stat, node, &admitted);
        assert_eq!((request.node(), request.rights()), (node, held));
        assert_eq!(dead_open(stat), crate::NsError::NotFound.as_label());
        assert_eq!(dead_open(fs_labels::FS_READ), fs_errors::INVALID_BADGE);
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;
    use crate::badge::{pack, pack_open, pack_session};
    use crate::property;

    /// Every request, of any label, badge and counts, is decided as README §
    /// Request gate says. The longest loop is the search of [`ROWS`], so an
    /// unwind bound of 32 covers it.
    #[kani::proof]
    #[kani::unwind(32)]
    fn every_request_is_gated_by_its_label_badge_and_counts()
    {
        const _: () = assert!(ROWS.len() < 32);
        property::gate_holds(kani::any(), kani::any(), kani::any(), kani::any());
    }

    /// A node cap's badge reads as its node and rights; badge 0, the
    /// un-badged SEND's, as the service kind.
    #[kani::proof]
    fn a_node_badge_reads_as_its_node()
    {
        let id: u64 = kani::any();
        let raw: u8 = kani::any();
        kani::assume(id <= NODE_ID_MASK && (id != 0 || raw != 0));
        let badge = pack(
            NodeId::new(id).unwrap(),
            NamespaceRights::from_raw(u32::from(raw)),
        );
        let read = DriverLayout::decode(badge);
        assert!(read.kind == NODE && read.identity == id && read.rights.raw() == u16::from(raw));
        assert!(DriverLayout::decode(0).kind == SERVICE);
    }

    /// An open's and a session's badges read as their kind and id.
    #[kani::proof]
    fn kind_flagged_badges_read_as_their_id()
    {
        let id: u64 = kani::any();
        let raw: u8 = kani::any();
        if let Some(badge) = pack_open(id, NamespaceRights::from_raw(u32::from(raw)))
        {
            let read = DriverLayout::decode(badge);
            assert!(
                read.kind == OPEN && read.identity == id && read.rights.raw() == u16::from(raw)
            );
        }
        if let Some(badge) = pack_session(id)
        {
            let read = DriverLayout::decode(badge);
            assert!(read.kind == SESSION_CAP && read.identity == id && read.rights == Rights::NONE);
        }
    }

    /// An admitted write-memory run lies within one page and is not empty, and
    /// goes to its offset, or, for an append, which names none, to the end.
    #[kani::proof]
    fn a_write_memory_run_lies_in_its_page()
    {
        let (offset, count, page_offset): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        let fits = count >= 1 && page_offset <= 4096 && count <= 4096 - page_offset;
        let label: u64 = kani::any();
        let append = label & fs_labels::WRITE_APPEND != 0;
        match write_memory_of(label, offset, count, page_offset)
        {
            Ok(run) =>
            {
                assert!(
                    fits && match run.at
                    {
                        WriteAt::Offset(at) => !append && at == offset,
                        WriteAt::End => append && offset == 0,
                    } && run.count as u64 == count
                        && run.page_offset as u64 == page_offset
                )
            }
            Err(code) => assert!(
                !fits && code == fs_errors::BAD_MEMORY_OFFSET
                    || fits && append && offset != 0 && code == fs_errors::INVALID_ARGUMENT
            ),
        }
    }

    /// A write's payload is the label's length of bytes after the offset
    /// word, at least one and no more than [`WRITE_MAX`].
    #[kani::proof]
    #[kani::unwind(20)]
    fn a_write_payload_is_its_labels_length()
    {
        let data: [u8; 16] = kani::any();
        let len: usize = kani::any::<u16>().into();
        let label = fs_labels::FS_WRITE | ((len as u64) << 16);
        match write_payload(label, &data)
        {
            Ok(payload) => assert!(payload.len() == len && (1..=8).contains(&len)),
            Err(_) => assert!(len == 0 || len > 8),
        }
    }

    /// A rename's names are the bytes its two lengths give, one after the
    /// other, exactly when the bytes hold both and each is a name, and it is
    /// refused `INVALID_ARGUMENT` otherwise.
    #[kani::proof]
    #[kani::unwind(10)]
    fn rename_names_are_their_lengths()
    {
        let names: [u8; 8] = kani::any();
        let (from_len, to_len): (u64, u64) = (kani::any(), kani::any());
        let held = (from_len <= 8 && to_len <= 8 - from_len)
            .then(|| {
                let (from_len, to_len) = (from_len as usize, to_len as usize);
                (&names[..from_len], &names[from_len..from_len + to_len])
            })
            .filter(|(from, to)| validate_name(from).is_ok() && validate_name(to).is_ok());
        match rename_of(from_len, to_len, &names)
        {
            Ok(read) => assert!(held == Some(read)),
            Err(code) => assert!(held.is_none() && code == fs_errors::INVALID_ARGUMENT),
        }
    }

    /// A create flag is taken only by `FS_CREATE`, and `CREATE_OPEN_EXISTING`
    /// only beside `CREATE_OPEN`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn create_flags_hold()
    {
        let data: [u8; 4] = kani::any();
        let label: u64 = kani::any();
        let op = if kani::any()
        {
            DriverOp::Create
        }
        else
        {
            DriverOp::Mkdir
        };
        if let Ok((name, open)) = named_of(op, label, &data)
        {
            let flags = label & (fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING);
            assert!(name.len() == label_length(label) && !name.is_empty());
            match open
            {
                CreateOpen::No => assert!(flags == 0),
                CreateOpen::New =>
                {
                    assert!(op == DriverOp::Create && flags == fs_labels::CREATE_OPEN)
                }
                CreateOpen::NewOrExisting => assert!(
                    op == DriverOp::Create
                        && flags == fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING
                ),
            }
        }
    }
}
