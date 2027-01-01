// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/vfsd_labels.rs

//! IPC labels for the VFS daemon (`vfsd`).
//!
//! The service endpoint's badges are in the kind and rights layout
//! (`crate::badge`): the mount, seed and swap authorities are rights of a
//! client badge ([`CLIENT_RIGHTS`]), and the session minter is a kind of its
//! own ([`SESSION_MINTER`]). Every label is a row of the request gate's
//! [`TABLE`] (`crate::gate`), and the requests of a variable length are read
//! by [`decode_mount`], [`decode_unmount`] and [`decode_minter`] before any
//! handler sees them.
//!
//! A session minter makes a session's endpoint, keeps its original and hands
//! vfsd the receive side ([`OPEN_SESSION`]); vfsd mints the session's roots on
//! it ([`PATH_ROOT`], [`OWNER_ROOT`]) and drops the session at
//! [`END_SESSION`] (`services/vfsd/docs/vfs-ipc-interface.md` § Session
//! minter). A minter also watches `/data/owners` ([`WATCH_OWNERS`]): vfsd sets
//! [`OWNERS_LOST`] or [`OWNERS_RETURNED`] on the minter's Notification, and
//! the minter reads the state behind them with [`OWNERS_STATE`].

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::IpcMessage;
use crate::badge::{Badge, Kind, Rights};
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
pub use crate::session_minter::{Minter, OwnerId, SessionId};

/// Mount a filesystem at a path, on a badge carrying [`MOUNT_AUTHORITY`].
///
/// Request: the low byte of `data[0]` = the [`MountRole`], which selects the
/// GPT type-GUID role to mount (vfsd looks the partition up itself),
/// `data[1]` = path length, `data[2..]` = path bytes ([`decode_mount`]).
/// The replies are in `services/vfsd/docs/vfs-ipc-interface.md` § Label 10.
pub const MOUNT: u64 = 10;
/// Unmount the filesystem mounted at a path, which then falls through
/// to the root filesystem's directory of the same name
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Label 11). `/data/owners`
/// alone does not: it is sealed, and stays an empty directory.
///
/// Request, on a badge carrying [`MOUNT_AUTHORITY`]: `data[0]` = path
/// length, `data[1..]` = path bytes ([`decode_unmount`]);
/// [`UNMOUNT_FORCE`] in the label. Reply: `SUCCESS` once the driver is
/// gone; `BUSY` with the driver's count of live opens in `data[0]`, the
/// mount kept, when the request lacks [`UNMOUNT_FORCE`] and a file is
/// open, or, with a count of 0 and the driver not asked, when a system sleep
/// holds the disk or other mounts and unmounts are under way, and vfsd kept its
/// last free service thread; `UNAUTHORIZED` for `/`, which is
/// never unmounted; `NOT_FOUND` for a path length the data words do not
/// carry; `NO_MOUNT` when no mount is at the path or its unmount is already
/// under way.
pub const UNMOUNT: u64 = 11;
/// [`UNMOUNT`] flag (label bit 16): unmount even while files are open.
/// The driver ends every session, with every open made in it, which
/// revokes each client's liveness and cache-page caps.
pub const UNMOUNT_FORCE: u64 = 1 << 16;
// Label 12 is reserved and MUST NOT be reused for an unrelated request
// (services/vfsd/docs/vfs-ipc-interface.md).
/// Mint a fresh badged SEND on vfsd's namespace endpoint addressing
/// the synthetic system root at full namespace rights and return it
/// to the caller.
///
/// Request, on a badge carrying [`SEED_AUTHORITY`]: no data word. Reply:
/// `SUCCESS` with `caps[0]` = the system-root cap; `NO_MOUNT` before
/// vfsd's own root mount completes; `IO_ERROR` when the derivation
/// fails. Init calls this once during bootstrap to obtain the seed cap
/// from which all later namespace-cap distribution flows.
pub const GET_SYSTEM_ROOT_CAP: u64 = 13;

/// Hand the caller a cap on the swap partition: a `SEND_GRANT` on the
/// block driver of the disk that holds the partition of
/// `boot_protocol::role_guids::SERAPH_SWAP` type, badged with that
/// partition's range. At most one cap vfsd handed out reaches the
/// partition: each hand-out revokes the one before it.
///
/// Request, on a badge carrying [`SWAP_AUTHORITY`]: no data word. Reply:
/// `SUCCESS` with `caps[0]` = the partition cap; `NO_MOUNT` when no held
/// disk carries a swap partition or two tie at the highest priority;
/// `IO_ERROR` when the registration, the revoke, or the derivation fails.
pub const GET_SWAP_PARTITION: u64 = 14;

/// Right of a client badge on vfsd's service endpoint, right 1 of kind 0,
/// authorising [`GET_SYSTEM_ROOT_CAP`]. Holding this cap is equivalent to holding the
/// system-root cap (the handler is a seed source), so it is only
/// distributed to init. Distributing it to svcmgr's restart path is
/// design intent; not yet implemented.
pub const SEED_AUTHORITY: Rights = Rights::bit::<1>();

/// Right of a client badge on vfsd's service endpoint, right 0 of kind 0,
/// gating [`MOUNT`] and [`UNMOUNT`]: who may mount may unmount. init mints
/// it, alone, onto the SEND it endows svcmgr with; svcmgr publishes that SEND
/// seed-only as [`crate::published_names::VFSD_MOUNT`], which svctest's recipe
/// and the hotplug-check disk fixture's seed. The cap is badged, so its holder
/// cannot add [`SEED_AUTHORITY`].
pub const MOUNT_AUTHORITY: Rights = Rights::bit::<0>();

/// Right of a client badge on vfsd's service endpoint, right 2 of kind 0,
/// gating [`GET_SWAP_PARTITION`]. init mints it, alone, onto a SEND it endows
/// svcmgr with; svcmgr publishes that SEND seed-only as
/// [`crate::published_names::VFSD_SWAP`], which swapd's recipe seeds
/// (svctest's recipe seeds it too, to drive only a refusal of the gate,
/// which hands nothing out). The cap is badged, so its holder cannot add
/// another right.
pub const SWAP_AUTHORITY: Rights = Rights::bit::<2>();

/// Every right a client badge on vfsd's service endpoint may carry:
/// [`MOUNT_AUTHORITY`], [`SEED_AUTHORITY`] and [`SWAP_AUTHORITY`]
/// (docs/capability-model.md § Kind and rights pattern).
pub const CLIENT_RIGHTS: Rights = MOUNT_AUTHORITY.union(SEED_AUTHORITY).union(SWAP_AUTHORITY);

/// Kind of vfsd's session minter on its service endpoint, kind 1 with no
/// rights. init mints two SENDs of it and endows svcmgr with both: the
/// seed-only `vfsd.sessions` capability
/// ([`crate::published_names::VFSD_SESSIONS`]) over identity 0
/// ([`SESSION_MINTER_BADGE`]), which sessiond's recipes seed, and the
/// seed-only `vfsd.sessions.test` capability
/// ([`crate::published_names::VFSD_SESSIONS_TEST`]) over identity 1
/// ([`SESSION_MINTER_TEST_BADGE`]), which svctest's recipe seeds. The badge's
/// identity names the [`Minter`], to which each session and watch belongs.
/// The labels served on it are [`MinterOp`]'s, and no other kind is served
/// them.
pub const SESSION_MINTER: Kind = Kind::new::<1>();

/// The badge init mints sessiond's session minter with: [`SESSION_MINTER`]
/// with no rights over identity 0 ([`Minter::Sessiond`]).
pub const SESSION_MINTER_BADGE: u64 =
    Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 0).raw();

/// The badge init mints the test images' session minter with:
/// [`SESSION_MINTER`] with no rights over identity 1 ([`Minter::Test`]).
pub const SESSION_MINTER_TEST_BADGE: u64 =
    Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, 1).raw();

/// The badge of a client badge on vfsd's service endpoint carrying `rights`
/// over identity 0: the badge init mints each of vfsd's authority SENDs with.
#[must_use]
pub const fn authority_badge(rights: Rights) -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, rights, 0).raw()
}

/// The badge init stamps on the no-authority SEND on vfsd's service
/// endpoint that svcmgr publishes seed-only as
/// [`crate::published_names::VFSD_DENY`]: a client badge with no rights over
/// the reserved identity 1, so the gate refuses it every label, and non-zero, since a holder may badge
/// an un-badged SEND itself (docs/capability-model.md § Kind and rights
/// pattern). svctest asserts the refusals of a missing right through it.
pub const DENY_BADGE: u64 = 1;
const _: () =
    core::assert!(DENY_BADGE == Badge::with_identity_bits(Kind::CLIENT, Rights::NONE, 1).raw());

// ── Session minter ─────────────────────────────────────────────────────────

/// Open a session: `caps[0]` the RECV side of the session's endpoint, `caps[1]`
/// a `SEND|GRANT` on it, derived from the minter's parent, from which vfsd
/// mints every capability of the session, `caps[2]` a charge-only handle to the
/// node the session's records are charged to; no data word. The minter keeps
/// the endpoint's original and the SEND's parent, whose revoke ends every
/// capability minted on the endpoint (docs/capability-model.md § Per-session
/// endpoint pattern). Replies `SUCCESS` with `data[0]` the session's id
/// ([`SessionId`]); `INVALID_ARGUMENT` when the request carries fewer than
/// three caps, a `caps[0]` that is no `RECEIVE` on an endpoint, a `caps[1]`
/// that is no `SEND|GRANT` on one, or a `caps[2]` that is no handle to a live
/// node; `TABLE_FULL` when vfsd holds its most sessions; `OUT_OF_MEMORY` when
/// memmgr refuses the session's record page for memory or a limit of the node,
/// the page cannot be mapped, the session's wait set or receive thread cannot be
/// made, or vfsd's `CSpace` cannot be topped up; `IO_ERROR` when the call to
/// memmgr fails or its reply carries no usable page, or the receive side does
/// not join a wait set. A refused request's caps are deleted.
pub const OPEN_SESSION: u64 = 20;

/// End the session `data[0]` names, after its minter revoked the SEND's
/// parent: vfsd takes the receive side out of its wait set and drops the
/// session's records, its anchors' held caps and its record page. Replies
/// `SUCCESS`; `NO_SESSION` when the id names no open session of the
/// calling minter.
pub const END_SESSION: u64 = 21;

/// Mint a root of session `data[0]` at the path `data[2]` bytes long from
/// `data[3]` on, at the namespace rights `data[1]`
/// (`namespace_protocol::NamespaceRights`): a capability on the session's
/// endpoint addressing that directory of vfsd's tree. Replies `SUCCESS`
/// with `caps[0]` the root; `NO_SESSION`; `INVALID_ARGUMENT` for rights
/// outside the namespace rights, an empty path, one longer than
/// [`MAX_ROOT_PATH`] or than the data words, or a path that is not absolute
/// or holds an invalid component; `UNAUTHORIZED` for a path at or below
/// `/data/owners`, which only [`OWNER_ROOT`] reaches; `NOT_FOUND` when no
/// directory is at the path, the walk or the narrowing to the rights goes
/// unanswered within vfsd's bound or fails otherwise than for want of
/// resources, or the session's endpoint to its driver cannot be made;
/// `TABLE_FULL` when the session holds [`MAX_ANCHORS`] anchors, reaches the
/// most drivers a session may and the path needs another, the driver serves its
/// most per-session endpoints or answers the walk or the narrowing
/// `OutOfResources`, or vfsd's `CSpace` cannot be topped up for the
/// anchor or that endpoint, or its reaper has no room for the endpoint's end;
/// `BUSY` when a system sleep holds the disks and vfsd keeps its last free
/// service thread, for the minter to send it again; `IO_ERROR` when the mint
/// fails.
pub const PATH_ROOT: u64 = 22;

/// Mint the owner directory of session `data[0]` at the namespace rights
/// `data[1]`: `/data/owners/<owner id>/`, the owner id the 16 bytes of
/// `data[2]` and `data[3]` ([`OwnerId`]). When the directory is absent vfsd
/// creates it with `files/` and `settings/` first, and a directory that
/// lacks either is given it (docs/filesystem-layout.md § Owners). Replies
/// `SUCCESS` with `caps[0]` the root; `NO_SESSION`; `INVALID_ARGUMENT` for
/// rights outside the namespace rights; `NO_MOUNT` while no mount is at
/// `/data/owners`; `TABLE_FULL` for the bounds of [`PATH_ROOT`], and
/// its `BUSY`, the directories made so far kept; `IO_ERROR` when the
/// session's endpoint to the driver cannot be made, the driver refuses or does
/// not answer a lookup or a creation within vfsd's bound, or the narrowing or
/// the mint fails.
pub const OWNER_ROOT: u64 = 23;

/// Drop every session and watch of the calling minter, as [`END_SESSION`]
/// drops one: a restarted minter's first request, since the sessions its
/// earlier instance made outlived it. No data word and no cap. Replies
/// `SUCCESS` with `data[0]` the sessions dropped.
pub const RESET_SESSIONS: u64 = 24;

/// Watch `/data/owners`: `caps[0]` a Notification on which vfsd sets
/// [`OWNERS_LOST`] when the mount there is torn down and
/// [`OWNERS_RETURNED`] when one is installed there again. Replies
/// `SUCCESS` with `data[0]` the watch's id; `INVALID_ARGUMENT` without a
/// cap; `TABLE_FULL` when vfsd holds [`MAX_OWNER_WATCHES`] watches. A
/// refused request's cap is deleted.
pub const WATCH_OWNERS: u64 = 25;

/// End the calling minter's watch `data[0]` names, deleting its
/// Notification. Replies `SUCCESS`; `NO_SESSION` when the id names no
/// watch of the calling minter.
pub const UNWATCH_OWNERS: u64 = 26;

/// Read the state behind the owners notices: replies `SUCCESS` with
/// `data[0]` 1 while a mount is at `/data/owners` and 0 otherwise, and
/// `data[1]` the losses since vfsd started ([`OwnersState`]). A watcher
/// reads it after each notice and once after its [`WATCH_OWNERS`], since the
/// bits coalesce.
pub const OWNERS_STATE: u64 = 27;

/// The bit vfsd sets on each watch's Notification when the mount at
/// `/data/owners` is torn down: unmounted, its disk withdrawn, or its
/// restart budget spent.
pub const OWNERS_LOST: u64 = 1 << 0;

/// The bit vfsd sets on each watch's Notification when a mount is installed
/// at `/data/owners` again.
pub const OWNERS_RETURNED: u64 = 1 << 1;

/// The longest root path [`PATH_ROOT`] takes, in bytes: the path an anchor
/// keeps in its record (`services/vfsd/docs/vfs-ipc-interface.md` § Session
/// minter).
pub const MAX_ROOT_PATH: usize = 240;

/// The most anchors one session holds: its roots that lie inside a
/// filesystem, the owner directory, the stores and the spaces granted to its
/// owner among them (docs/limits.md § vfsd and namespace).
pub const MAX_ANCHORS: usize = 16;

/// The most owners watches vfsd holds, across every minter.
pub const MAX_OWNER_WATCHES: usize = 4;

/// The most sessions vfsd holds open, across every minter: [`OPEN_SESSION`]
/// refuses `TABLE_FULL` beyond it (docs/limits.md § vfsd and namespace). A
/// minter that queues its ended sessions' [`END_SESSION`]s needs no more
/// room than this.
pub const MAX_SESSIONS: usize = 1024;

/// The operations of the session-minter kind, one per label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinterOp
{
    /// [`OPEN_SESSION`].
    Open,
    /// [`END_SESSION`].
    End,
    /// [`PATH_ROOT`].
    PathRoot,
    /// [`OWNER_ROOT`].
    OwnerRoot,
    /// [`RESET_SESSIONS`].
    Reset,
    /// [`WATCH_OWNERS`].
    Watch,
    /// [`UNWATCH_OWNERS`].
    Unwatch,
    /// [`OWNERS_STATE`].
    OwnersState,
}

/// The operations of vfsd's service endpoint, one per label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsdOp
{
    /// [`MOUNT`].
    Mount,
    /// [`UNMOUNT`].
    Unmount,
    /// [`GET_SYSTEM_ROOT_CAP`].
    GetSystemRootCap,
    /// [`GET_SWAP_PARTITION`].
    GetSwapPartition,
    /// A session-minter label.
    Minter(MinterOp),
}

/// The row of a label served on a client badge carrying `right`, which
/// takes no capability.
const fn client(op: VfsdOp, opcode: u64, mask: u64, right: Rights, words: Count) -> Row<VfsdOp>
{
    Row {
        op,
        opcode,
        mask,
        kind: Kind::CLIENT,
        rights: Need::Every(right),
        words,
        caps: Count::exactly(0),
    }
}

/// The row of a session-minter label.
const fn minter(op: MinterOp, opcode: u64, words: Count, caps: Count) -> Row<VfsdOp>
{
    Row {
        op: VfsdOp::Minter(op),
        opcode,
        mask: WHOLE_LABEL,
        kind: SESSION_MINTER,
        rights: Need::Nothing,
        words,
        caps,
    }
}

/// The longest mount path a [`MOUNT`] or an [`UNMOUNT`] names, in bytes: what
/// a [`MOUNT`]'s data words carry after its first two. Set by the message
/// size, not a table.
pub const MAX_MOUNT_PATH: usize = (MSG_DATA_WORDS_MAX - 2) * 8;

/// The data words of the longest [`MOUNT`]: two, then the path's.
const MOUNT_MAX_WORDS: u8 = 64;
/// The data words of the longest [`UNMOUNT`]: one, then the path's.
const UNMOUNT_MAX_WORDS: u8 = 63;
/// The data words of the longest [`PATH_ROOT`]: three, then the path's.
const PATH_ROOT_MAX_WORDS: u8 = 33;
const _: () = core::assert!(
    2 + MAX_MOUNT_PATH.div_ceil(8) == MOUNT_MAX_WORDS as usize
        && 1 + MAX_MOUNT_PATH.div_ceil(8) == UNMOUNT_MAX_WORDS as usize
        && 3 + MAX_ROOT_PATH.div_ceil(8) == PATH_ROOT_MAX_WORDS as usize
);

/// The rows of vfsd's service endpoint. [`OPEN_SESSION`] and
/// [`WATCH_OWNERS`] admit fewer caps than they take, since the kernel
/// delivers a request whose transfer failed after the sender was committed
/// with none (docs/ipc-design.md § Receive-Failure Policy):
/// [`decode_minter`] then refuses it `INVALID_ARGUMENT`.
const ROWS: [Row<VfsdOp>; 12] = [
    client(
        VfsdOp::Mount,
        MOUNT,
        WHOLE_LABEL,
        MOUNT_AUTHORITY,
        Count::between(3, MOUNT_MAX_WORDS),
    ),
    client(
        VfsdOp::Unmount,
        UNMOUNT,
        !UNMOUNT_FORCE,
        MOUNT_AUTHORITY,
        Count::between(2, UNMOUNT_MAX_WORDS),
    ),
    client(
        VfsdOp::GetSystemRootCap,
        GET_SYSTEM_ROOT_CAP,
        WHOLE_LABEL,
        SEED_AUTHORITY,
        Count::exactly(0),
    ),
    client(
        VfsdOp::GetSwapPartition,
        GET_SWAP_PARTITION,
        WHOLE_LABEL,
        SWAP_AUTHORITY,
        Count::exactly(0),
    ),
    minter(
        MinterOp::Open,
        OPEN_SESSION,
        Count::exactly(0),
        Count::between(0, 3),
    ),
    minter(
        MinterOp::End,
        END_SESSION,
        Count::exactly(1),
        Count::exactly(0),
    ),
    minter(
        MinterOp::PathRoot,
        PATH_ROOT,
        Count::between(4, PATH_ROOT_MAX_WORDS),
        Count::exactly(0),
    ),
    minter(
        MinterOp::OwnerRoot,
        OWNER_ROOT,
        Count::exactly(4),
        Count::exactly(0),
    ),
    minter(
        MinterOp::Reset,
        RESET_SESSIONS,
        Count::exactly(0),
        Count::exactly(0),
    ),
    minter(
        MinterOp::Watch,
        WATCH_OWNERS,
        Count::exactly(0),
        Count::between(0, 1),
    ),
    minter(
        MinterOp::Unwatch,
        UNWATCH_OWNERS,
        Count::exactly(1),
        Count::exactly(0),
    ),
    minter(
        MinterOp::OwnersState,
        OWNERS_STATE,
        Count::exactly(0),
        Count::exactly(0),
    ),
];

/// The table vfsd checks every request on its service endpoint against. A
/// session-minter label on a badge of any other kind, and a client label on a
/// session minter's, is refused `crate::gate::Refusal::WrongKind`.
pub const TABLE: Table<VfsdOp, BadgeLayout> = Table::new(&ROWS);

/// Every label of vfsd's service endpoint.
pub const LABELS: [u64; 12] = [
    MOUNT,
    UNMOUNT,
    GET_SYSTEM_ROOT_CAP,
    GET_SWAP_PARTITION,
    OPEN_SESSION,
    END_SESSION,
    PATH_ROOT,
    OWNER_ROOT,
    RESET_SESSIONS,
    WATCH_OWNERS,
    UNWATCH_OWNERS,
    OWNERS_STATE,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a label of vfsd's service endpoint has no row, or a row no label"
);

/// The partition role a [`MOUNT`] asks for, as the low byte of its
/// `data[0]` carries it (docs/storage.md § GPT Role-GUID Discovery).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MountRole
{
    /// The Seraph root partition (`role_guids::SERAPH_ROOT`), on the boot
    /// disk.
    Root = 0,
    /// A Seraph data partition (`role_guids::SERAPH_DATA`) at the request's
    /// path: the one the storage statement names for that path, else the
    /// boot disk's by type and priority.
    Data = 1,
}

impl MountRole
{
    /// The role the byte `byte` names, or `None` for any other value.
    #[must_use]
    pub const fn from_wire(byte: u8) -> Option<Self>
    {
        match byte
        {
            0 => Some(Self::Root),
            1 => Some(Self::Data),
            _ => None,
        }
    }
}

/// A [`MOUNT`] request, as [`decode_mount`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountRequest<'a>
{
    /// The partition role to mount.
    pub role: MountRole,
    /// The mount path, 1 to [`MAX_MOUNT_PATH`] bytes.
    pub path: &'a [u8],
}

/// Read a [`MOUNT`] request [`TABLE`] admitted.
///
/// # Errors
///
/// The `vfsd_errors` code to reply: `NOT_FOUND` for a role byte that names
/// no [`MountRole`], and for a path length of zero, above
/// [`MAX_MOUNT_PATH`] or longer than the data words carry, since acting on
/// the bytes that are there would name a different path.
pub fn decode_mount<'a>(admitted: &Admitted<'a, VfsdOp>) -> Result<MountRequest<'a>, u64>
{
    use crate::vfsd_errors::NOT_FOUND;
    let [byte, ..] = admitted.word(0).to_le_bytes();
    let role = MountRole::from_wire(byte).ok_or(NOT_FOUND)?;
    let path = admitted.name_block(1, MAX_MOUNT_PATH).ok_or(NOT_FOUND)?;
    Ok(MountRequest { role, path })
}

/// An [`UNMOUNT`] request, as [`decode_unmount`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnmountRequest<'a>
{
    /// Whether the request carries [`UNMOUNT_FORCE`].
    pub force: bool,
    /// The mount path, 1 to [`MAX_MOUNT_PATH`] bytes.
    pub path: &'a [u8],
}

/// Read an [`UNMOUNT`] request [`TABLE`] admitted.
///
/// # Errors
///
/// The `vfsd_errors` code to reply: `NOT_FOUND` for a path length
/// [`decode_mount`] refuses.
pub fn decode_unmount<'a>(admitted: &Admitted<'a, VfsdOp>) -> Result<UnmountRequest<'a>, u64>
{
    let path = admitted
        .name_block(0, MAX_MOUNT_PATH)
        .ok_or(crate::vfsd_errors::NOT_FOUND)?;
    Ok(UnmountRequest {
        force: admitted.label() & UNMOUNT_FORCE != 0,
        path,
    })
}

/// A root path, as [`PATH_ROOT`] carries it: at most [`MAX_ROOT_PATH`]
/// bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootPath
{
    bytes: [u8; MAX_ROOT_PATH],
    len: u8,
}

impl RootPath
{
    /// The path `path`, or `None` when it is empty or longer than
    /// [`MAX_ROOT_PATH`].
    #[must_use]
    pub fn new(path: &[u8]) -> Option<Self>
    {
        if path.is_empty() || path.len() > MAX_ROOT_PATH
        {
            return None;
        }
        let mut bytes = [0u8; MAX_ROOT_PATH];
        bytes.get_mut(..path.len())?.copy_from_slice(path);
        Some(Self {
            bytes,
            len: u8::try_from(path.len()).ok()?,
        })
    }

    /// The path of `len` bytes the data words `words` carry, each
    /// little-endian, or `None` when it is empty, longer than
    /// [`MAX_ROOT_PATH`], or longer than the words.
    #[must_use]
    pub fn from_words(words: &[u64], len: usize) -> Option<Self>
    {
        if len == 0 || len > MAX_ROOT_PATH || len > words.len().saturating_mul(8)
        {
            return None;
        }
        let mut path = Self {
            bytes: [0u8; MAX_ROOT_PATH],
            len: u8::try_from(len).ok()?,
        };
        for (chunk, word) in path.bytes.as_chunks_mut::<8>().0.iter_mut().zip(words)
        {
            *chunk = word.to_le_bytes();
        }
        path.bytes.get_mut(len..)?.fill(0);
        Some(path)
    }

    /// The path's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// A session-minter request, as [`decode_minter`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "the crate is no_std with no allocator to box the path in, and a request lives for \
              one handler, on a stack that already holds the message it was read from"
)]
pub enum MinterRequest
{
    /// [`OPEN_SESSION`]: the receive side, the mint source and the
    /// charge-only handle.
    Open
    {
        receive: u64,
        mint: u64,
        charge: u64,
    },
    /// [`END_SESSION`].
    End
    {
        session: SessionId
    },
    /// [`PATH_ROOT`]: the raw namespace rights and the path.
    PathRoot
    {
        session: SessionId,
        rights: u32,
        path: RootPath,
    },
    /// [`OWNER_ROOT`]: the raw namespace rights and the owner.
    OwnerRoot
    {
        session: SessionId,
        rights: u32,
        owner: OwnerId,
    },
    /// [`RESET_SESSIONS`].
    Reset,
    /// [`WATCH_OWNERS`]: the Notification.
    Watch
    {
        notification: u64
    },
    /// [`UNWATCH_OWNERS`]: the watch's id.
    Unwatch
    {
        watch: u64
    },
    /// [`OWNERS_STATE`].
    OwnersState,
}

/// Read a session-minter request of the operation `op` that [`TABLE`]
/// admitted: its minter, from the badge's identity, and its fields.
///
/// # Errors
///
/// The `vfsd_errors` code to reply: `UNAUTHORIZED` for an identity that
/// names no [`Minter`]; `INVALID_ARGUMENT` for an [`OPEN_SESSION`] with
/// fewer than three caps, a [`WATCH_OWNERS`] without its cap, rights above
/// bit 31, or a [`PATH_ROOT`] path that is empty, longer than
/// [`MAX_ROOT_PATH`] or longer than its data words; `NO_SESSION` for a
/// session id [`SessionId::from_word`] refuses. The caller deletes the
/// request's caps on a refusal.
pub fn decode_minter(
    op: MinterOp,
    admitted: &Admitted<'_, VfsdOp>,
) -> Result<(Minter, MinterRequest), u64>
{
    use crate::vfsd_errors::{INVALID_ARGUMENT, NO_SESSION, UNAUTHORIZED};
    let minter = Minter::from_identity(admitted.identity()).ok_or(UNAUTHORIZED)?;
    let session = || SessionId::from_word(admitted.word(0)).ok_or(NO_SESSION);
    let rights = || u32::try_from(admitted.word(1)).map_err(|_| INVALID_ARGUMENT);
    let request = match op
    {
        MinterOp::Open => match admitted.caps()
        {
            &[receive, mint, charge] => MinterRequest::Open {
                receive,
                mint,
                charge,
            },
            _ => return Err(INVALID_ARGUMENT),
        },
        MinterOp::End => MinterRequest::End {
            session: session()?,
        },
        MinterOp::PathRoot =>
        {
            let session = session()?;
            let rights = rights()?;
            let len = usize::try_from(admitted.word(2)).map_err(|_| INVALID_ARGUMENT)?;
            let path = RootPath::from_words(admitted.words().get(3..).unwrap_or_default(), len)
                .ok_or(INVALID_ARGUMENT)?;
            MinterRequest::PathRoot {
                session,
                rights,
                path,
            }
        }
        MinterOp::OwnerRoot => MinterRequest::OwnerRoot {
            session: session()?,
            rights: rights()?,
            owner: OwnerId::from_words(admitted.word(2), admitted.word(3)),
        },
        MinterOp::Reset => MinterRequest::Reset,
        MinterOp::Watch => match admitted.caps()
        {
            &[notification] => MinterRequest::Watch { notification },
            _ => return Err(INVALID_ARGUMENT),
        },
        MinterOp::Unwatch => MinterRequest::Unwatch {
            watch: admitted.word(0),
        },
        MinterOp::OwnersState => MinterRequest::OwnersState,
    };
    Ok((minter, request))
}

/// The message of a session-minter request, as a minter sends it:
/// [`decode_minter`] reads it back as `request`.
#[must_use]
pub fn minter_message(request: &MinterRequest) -> IpcMessage
{
    let mut words = [0u64; PATH_ROOT_MAX_WORDS as usize];
    let (label, count) = request_words(request, &mut words);
    let mut msg = IpcMessage::builder(label).words(0, words.get(..count).unwrap_or_default());
    for cap in request_caps(request)
    {
        msg = msg.cap(cap);
    }
    msg.build()
}

/// The label of `request` and its data words, written into `words`: returns
/// the label and the count.
fn request_words(
    request: &MinterRequest,
    words: &mut [u64; PATH_ROOT_MAX_WORDS as usize],
) -> (u64, usize)
{
    match *request
    {
        MinterRequest::Open { .. } => (OPEN_SESSION, 0),
        MinterRequest::End { session } =>
        {
            words[0] = session.word();
            (END_SESSION, 1)
        }
        MinterRequest::PathRoot {
            session,
            rights,
            ref path,
        } =>
        {
            let bytes = path.as_bytes();
            words[0] = session.word();
            words[1] = u64::from(rights);
            words[2] = bytes.len() as u64;
            for (word, chunk) in words.iter_mut().skip(3).zip(bytes.chunks(8))
            {
                let mut le = [0u8; 8];
                if let Some(head) = le.get_mut(..chunk.len())
                {
                    head.copy_from_slice(chunk);
                }
                *word = u64::from_le_bytes(le);
            }
            (PATH_ROOT, bytes.len().div_ceil(8).saturating_add(3))
        }
        MinterRequest::OwnerRoot {
            session,
            rights,
            owner,
        } =>
        {
            let [low, high] = owner.words();
            words[0] = session.word();
            words[1] = u64::from(rights);
            words[2] = low;
            words[3] = high;
            (OWNER_ROOT, 4)
        }
        MinterRequest::Reset => (RESET_SESSIONS, 0),
        MinterRequest::Watch { .. } => (WATCH_OWNERS, 0),
        MinterRequest::Unwatch { watch } =>
        {
            words[0] = watch;
            (UNWATCH_OWNERS, 1)
        }
        MinterRequest::OwnersState => (OWNERS_STATE, 0),
    }
}

/// The caps `request` carries.
fn request_caps(request: &MinterRequest) -> impl Iterator<Item = u64>
{
    let (caps, count) = match *request
    {
        MinterRequest::Open {
            receive,
            mint,
            charge,
        } => ([receive, mint, charge], 3),
        MinterRequest::Watch { notification } => ([notification, 0, 0], 1),
        MinterRequest::End { .. }
        | MinterRequest::PathRoot { .. }
        | MinterRequest::OwnerRoot { .. }
        | MinterRequest::Reset
        | MinterRequest::Unwatch { .. }
        | MinterRequest::OwnersState => ([0; 3], 0),
    };
    caps.into_iter().take(count)
}

/// What an owners notice's bits say: whether the mount at `/data/owners` was
/// torn down, installed again, or both, since the watcher last read its
/// Notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnersNotice
{
    /// [`OWNERS_LOST`] was set.
    pub lost: bool,
    /// [`OWNERS_RETURNED`] was set.
    pub returned: bool,
}

impl OwnersNotice
{
    /// The notice `bits` carry, or `None` when a bit other than
    /// [`OWNERS_LOST`] and [`OWNERS_RETURNED`] is set, or none is.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Option<Self>
    {
        if bits == 0 || bits & !(OWNERS_LOST | OWNERS_RETURNED) != 0
        {
            return None;
        }
        Some(Self {
            lost: bits & OWNERS_LOST != 0,
            returned: bits & OWNERS_RETURNED != 0,
        })
    }
}

/// The state [`OWNERS_STATE`] replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnersState
{
    /// A mount is at `/data/owners`.
    pub present: bool,
    /// The times the mount there was torn down since vfsd started; a watcher
    /// that finds it moved knows of a loss its coalesced bits hid.
    pub losses: u64,
}

impl OwnersState
{
    /// The reply vfsd sends.
    #[must_use]
    pub fn reply(self) -> IpcMessage
    {
        IpcMessage::builder(crate::vfsd_errors::SUCCESS)
            .word(0, u64::from(self.present))
            .word(1, self.losses)
            .build()
    }

    /// The state a reply carries, or `None` for a reply that is not
    /// `SUCCESS` with exactly two data words, the first 0 or 1, and no cap.
    #[must_use]
    pub fn from_reply(reply: &IpcMessage) -> Option<Self>
    {
        if reply.label != crate::vfsd_errors::SUCCESS
            || reply.word_count() != 2
            || !reply.caps().is_empty()
        {
            return None;
        }
        let present = match reply.word(0)
        {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Self {
            present,
            losses: reply.word(1),
        })
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of vfsd's service-endpoint table and decoders
    //! (`crate::property`) on every request up to the stated bounds.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of vfsd's table that fails
    /// (`property::request_gate_holds`). The longest loop is the byte compare
    /// of the admitted request's 6 data words with the message's, 48 bytes, so
    /// an unwind bound of 50 covers it, the search of the table's rows and the
    /// walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every `MOUNT` and `UNMOUNT` of up to 4 data words that the table
    /// admits is read as its role, its force flag and exactly its path's
    /// bytes, or refused (`property::vfsd::mount_request_decodes`). The
    /// longest loop is the search of the 12 rows, so an unwind bound of 14
    /// covers it.
    #[kani::proof]
    #[kani::unwind(14)]
    fn every_mount_and_unmount_is_read_as_sent()
    {
        property::vfsd::mount_request_decodes(&property::any_message::<4>(), kani::any());
    }

    /// Every session-minter request of up to 4 data words, on any badge, that
    /// the table admits is read by `vfsd_labels::decode_minter` as its badge's
    /// minter and the fields it carries, or refused with its first fault's code
    /// (`property::vfsd::minter_request_decodes`). 4 words hold every request
    /// but a `PATH_ROOT` path past its first word, whose longer paths, and the
    /// read-back of each request as it was built, the fuzz target and the host
    /// tests reach. The longest loop is the search of the 12 rows, so an unwind
    /// bound of 14 covers it.
    #[kani::proof]
    #[kani::unwind(14)]
    fn every_minter_request_is_read_as_its_minters()
    {
        let _ = property::vfsd::minter_request_decodes(&property::any_message::<4>(), kani::any());
    }

    /// An owner id's name, from any two words, is 32 lower-case hexadecimal
    /// digits that spell its bytes, and an owners notice and state read
    /// what they carry (`property::vfsd::owner_name_spells_its_bytes`,
    /// `property::vfsd::owners_wire_reads_what_it_carries`). The longest loop is
    /// the name's 32 digits, so an unwind bound of 40 covers it.
    #[kani::proof]
    #[kani::unwind(40)]
    fn every_owner_name_and_owners_word_reads_back()
    {
        let msg = property::any_message::<4>();
        property::vfsd::owner_name_spells_its_bytes(&msg);
        property::vfsd::owners_wire_reads_what_it_carries(&msg);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;

    /// The refusal of a request of `label` on `badge` with the least counts
    /// its row takes, or `None` when it is admitted.
    fn refusal(label: u64, badge: u64) -> Option<Refusal>
    {
        let row = TABLE.rows().iter().find(|row| row.matches(label)).unwrap();
        TABLE
            .admit(
                label,
                badge,
                usize::from(row.words.least()),
                usize::from(row.caps.least()),
            )
            .err()
    }

    // Defect caught: a table that serves a client label on the session minter,
    // on the deny badge or on a badge without the label's right, or refuses
    // one its right admits.
    #[test]
    fn the_table_serves_each_client_label_on_its_right_alone()
    {
        let mount = authority_badge(MOUNT_AUTHORITY);
        let seed = authority_badge(SEED_AUTHORITY);
        let swap = authority_badge(SWAP_AUTHORITY);
        let full = Badge::new(SESSION_MINTER, Rights::first::<12>(), 3)
            .unwrap()
            .raw();
        for (label, own) in [
            (MOUNT, mount),
            (UNMOUNT, mount),
            (UNMOUNT | UNMOUNT_FORCE, mount),
            (GET_SYSTEM_ROOT_CAP, seed),
            (GET_SWAP_PARTITION, swap),
        ]
        {
            for badge in [mount, seed, swap, DENY_BADGE, 0]
            {
                assert_eq!(
                    refusal(label, badge),
                    (badge != own).then_some(Refusal::MissingRight),
                    "label {label:#x} on badge {badge:#x}"
                );
            }
            for badge in [SESSION_MINTER_BADGE, full]
            {
                assert_eq!(
                    refusal(label, badge),
                    Some(Refusal::WrongKind),
                    "label {label:#x} on badge {badge:#x}"
                );
            }
        }
    }

    // Defect caught: a retired label, or a flag a label does not take,
    // admitted as a request.
    #[test]
    fn a_label_outside_the_table_is_refused_as_unknown()
    {
        let full = authority_badge(CLIENT_RIGHTS);
        for label in [
            12,
            MOUNT | UNMOUNT_FORCE,
            UNMOUNT | (UNMOUNT_FORCE << 1),
            GET_SYSTEM_ROOT_CAP | UNMOUNT_FORCE,
        ]
        {
            assert_eq!(
                TABLE.admit(label, full, 3, 0),
                Err(Refusal::UnknownLabel),
                "label {label:#x}"
            );
        }
    }

    // Defect caught: a mount or an unmount read at another word than the one
    // that carries the field, a path shorter than its stated length taken as
    // it stands, or an unknown role mounted as a known one.
    #[test]
    fn mounts_and_unmounts_read_their_role_flag_and_path()
    {
        use crate::vfsd_errors::NOT_FOUND;
        let badge = authority_badge(MOUNT_AUTHORITY);
        let mount = |role: u64, len: u64, path: &[u8]| {
            let msg = IpcMessage::builder(MOUNT)
                .word(0, role)
                .word(1, len)
                .bytes(2, path)
                .build();
            let msg = IpcMessage { badge, ..msg };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
            decode_mount(&admitted).map(|request| (request.role, request.path.to_vec()))
        };
        assert_eq!(mount(0, 1, b"/"), Ok((MountRole::Root, b"/".to_vec())));
        assert_eq!(
            mount(1, 12, b"/data/owners"),
            Ok((MountRole::Data, b"/data/owners".to_vec()))
        );
        assert_eq!(mount(2, 1, b"/"), Err(NOT_FOUND));
        assert_eq!(mount(1, 0, b"/short"), Err(NOT_FOUND));
        assert_eq!(mount(1, 9, b"/short"), Err(NOT_FOUND));
        assert_eq!(mount(1, u64::MAX, b"/short"), Err(NOT_FOUND));

        let unmount = |flags: u64, len: u64, path: &[u8]| {
            let msg = IpcMessage::builder(UNMOUNT | flags)
                .word(0, len)
                .bytes(1, path)
                .build();
            let msg = IpcMessage { badge, ..msg };
            let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {}).unwrap();
            decode_unmount(&admitted).map(|request| (request.force, request.path.to_vec()))
        };
        assert_eq!(unmount(0, 4, b"/esp"), Ok((false, b"/esp".to_vec())));
        let longest = [b'a'; MAX_MOUNT_PATH];
        assert_eq!(
            unmount(UNMOUNT_FORCE, MAX_MOUNT_PATH as u64, &longest),
            Ok((true, longest.to_vec()))
        );
        assert_eq!(unmount(0, 9, b"/esp"), Err(NOT_FOUND));
    }

    fn admit(msg: &IpcMessage, badge: u64) -> Result<(Minter, MinterRequest), u64>
    {
        let msg = IpcMessage { badge, ..*msg };
        let admitted = crate::gate::gate_with(&TABLE, &msg, |_| {})
            .map_err(|refused| refused.refusal().code())?;
        let VfsdOp::Minter(op) = admitted.op()
        else
        {
            panic!("a client label reached the minter's decoder");
        };
        decode_minter(op, &admitted)
    }

    fn session(slot: u16, generation: u32) -> SessionId
    {
        SessionId { slot, generation }
    }

    // Defect caught: a minter label served on a client badge, whatever rights
    // it carries.
    #[test]
    fn minter_labels_are_served_on_the_minter_kind_alone()
    {
        for row in TABLE.rows()
        {
            if !matches!(row.op, VfsdOp::Minter(_))
            {
                continue;
            }
            for badge in [authority_badge(CLIENT_RIGHTS), DENY_BADGE, 0]
            {
                assert_eq!(
                    refusal(row.opcode, badge),
                    Some(Refusal::WrongKind),
                    "label {}",
                    row.opcode
                );
            }
            assert_eq!(refusal(row.opcode, SESSION_MINTER_BADGE), None);
        }
    }

    // Defect caught: a request read as another minter's, or an identity
    // outside the closed set admitted as a minter.
    #[test]
    fn the_badge_identity_names_the_minter()
    {
        let msg = IpcMessage::new(RESET_SESSIONS);
        assert_eq!(
            admit(&msg, SESSION_MINTER_BADGE),
            Ok((Minter::Sessiond, MinterRequest::Reset))
        );
        assert_eq!(
            admit(&msg, SESSION_MINTER_TEST_BADGE),
            Ok((Minter::Test, MinterRequest::Reset))
        );
        for identity in [2, 3, 0xFFFF]
        {
            let badge = Badge::with_identity_bits(SESSION_MINTER, Rights::NONE, identity).raw();
            assert_eq!(
                admit(&msg, badge),
                Err(crate::vfsd_errors::UNAUTHORIZED),
                "identity {identity}"
            );
        }
    }

    // Defect caught: a request whose decode loses or alters a field.
    #[test]
    fn each_request_reads_back_as_built()
    {
        let path = RootPath::new(b"/srv/store/a-much-longer-directory-name").unwrap();
        let requests = [
            MinterRequest::Open {
                receive: 5,
                mint: 6,
                charge: 7,
            },
            MinterRequest::End {
                session: session(3, 1),
            },
            MinterRequest::PathRoot {
                session: session(1023, 9),
                rights: 0x1F,
                path,
            },
            MinterRequest::OwnerRoot {
                session: session(0, u32::MAX),
                rights: 1,
                owner: OwnerId(*b"0123456789abcdef"),
            },
            MinterRequest::Reset,
            MinterRequest::Watch { notification: 9 },
            MinterRequest::Unwatch { watch: 2 },
            MinterRequest::OwnersState,
        ];
        for request in requests
        {
            assert_eq!(
                admit(&minter_message(&request), SESSION_MINTER_TEST_BADGE),
                Ok((Minter::Test, request))
            );
        }
    }

    // Defect caught: a request missing its caps or carrying an out-of-range
    // field reaching a handler.
    #[test]
    fn malformed_requests_are_refused_before_a_handler()
    {
        use crate::vfsd_errors::{INVALID_ARGUMENT, NO_SESSION};
        let badge = SESSION_MINTER_BADGE;
        let open = IpcMessage::builder(OPEN_SESSION).cap(1).cap(2).build();
        assert_eq!(admit(&open, badge), Err(INVALID_ARGUMENT));
        assert_eq!(
            admit(&IpcMessage::new(WATCH_OWNERS), badge),
            Err(INVALID_ARGUMENT)
        );
        let zero_generation = IpcMessage::builder(END_SESSION).word(0, 7).build();
        assert_eq!(admit(&zero_generation, badge), Err(NO_SESSION));
        let high = IpcMessage::builder(END_SESSION)
            .word(0, (1 << 48) | (1 << 16))
            .build();
        assert_eq!(admit(&high, badge), Err(NO_SESSION));
        let wide_rights = IpcMessage::builder(OWNER_ROOT)
            .word(0, session(0, 1).word())
            .word(1, 1 << 32)
            .word(3, 0)
            .build();
        assert_eq!(admit(&wide_rights, badge), Err(INVALID_ARGUMENT));
        let long_len = IpcMessage::builder(PATH_ROOT)
            .word(0, session(0, 1).word())
            .word(2, 9)
            .word(3, u64::from_le_bytes(*b"/abcdefg"))
            .build();
        assert_eq!(admit(&long_len, badge), Err(INVALID_ARGUMENT));
        let empty = IpcMessage::builder(PATH_ROOT)
            .word(0, session(0, 1).word())
            .word(3, 0)
            .build();
        assert_eq!(admit(&empty, badge), Err(INVALID_ARGUMENT));
        let longest = IpcMessage::builder(PATH_ROOT)
            .word(0, session(0, 1).word())
            .word(2, (MAX_ROOT_PATH + 1) as u64)
            .word(33, 0)
            .build();
        assert_eq!(
            admit(&longest, badge),
            Err(crate::gate::Refusal::WordCount.code())
        );
        assert!(RootPath::new(&[b'a'; MAX_ROOT_PATH]).is_some());
        assert!(RootPath::new(&[b'a'; MAX_ROOT_PATH + 1]).is_none());
    }

    // Defect caught: an id that collides across a slot's generations, or an
    // owner directory named in another digit order or case.
    #[test]
    fn ids_and_owner_names_are_packed_as_documented()
    {
        let id = session(0x1234, 0x89AB_CDEF);
        assert_eq!(id.word(), 0x89AB_CDEF_1234);
        assert_eq!(SessionId::from_word(id.word()), Some(id));
        assert_ne!(session(5, 1).word(), session(5, 2).word());
        let mut bytes = [0u8; 16];
        for (i, b) in bytes.iter_mut().enumerate()
        {
            *b = u8::try_from(i * 17).unwrap();
        }
        let owner = OwnerId(bytes);
        assert_eq!(&owner.hex(), b"00112233445566778899aabbccddeeff");
        let [low, high] = owner.words();
        assert_eq!(OwnerId::from_words(low, high), owner);
    }

    // Defect caught: a notice or a state reply read as something it does not
    // carry.
    #[test]
    fn owners_notices_and_state_read_what_they_carry()
    {
        assert_eq!(
            OwnersNotice::from_bits(OWNERS_LOST | OWNERS_RETURNED),
            Some(OwnersNotice {
                lost: true,
                returned: true
            })
        );
        assert_eq!(OwnersNotice::from_bits(0), None);
        assert_eq!(OwnersNotice::from_bits(4), None);
        let state = OwnersState {
            present: true,
            losses: 3,
        };
        assert_eq!(OwnersState::from_reply(&state.reply()), Some(state));
        let bad = IpcMessage::builder(crate::vfsd_errors::SUCCESS)
            .word(0, 2)
            .word(1, 0)
            .build();
        assert_eq!(OwnersState::from_reply(&bad), None);
        let refused = IpcMessage::new(crate::vfsd_errors::UNAUTHORIZED);
        assert_eq!(OwnersState::from_reply(&refused), None);
    }
}
